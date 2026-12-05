"""/axiom command and approval-hook observers for the audit chain and bridge.

Hermes approval hooks are observers: they cannot approve, deny or delay a command.
So these hooks record each approval request and response in the audit chain and,
when a webhook is configured, queue the held action for the bridge. A bridge decision
is recorded and can be read back with decision_for(); it does not answer Hermes's
own approval prompt.
"""
import hashlib
import os
from pathlib import Path
import queue
import re
import shlex
import threading

from .audit_chain import AuditChain, AuditError, export
from .bridge import Bridge, BridgeError, TTL_SECONDS

USAGE = ('Usage: /axiom verify | export --format jsonl|csv|html [--verify] | '
         'bridge status | bridge init | bridge issue <action_id> <payload_sha256> | '
         'bridge decide <token> approve|reject [<payload_sha256>]')
_NAME = re.compile(r'[^A-Za-z0-9_.-]+')
QUEUE_SIZE = 32


def action_id_for(kwargs: dict) -> str:
    """Stable id for one approval prompt, from its session, turn, call and pattern."""
    parts = [str(kwargs.get(k) or '') for k in
             ('session_key', 'session_id', 'turn_id', 'tool_call_id', 'pattern_key', 'command')]
    return 'apr-' + hashlib.sha256('\x1f'.join(parts).encode('utf-8', 'replace')).hexdigest()[:20]


class Notifier:
    """One daemon worker and a bounded queue; a full queue drops the job (recorded)."""

    def __init__(self, size=QUEUE_SIZE):
        self.jobs = queue.Queue(maxsize=size)
        self.started = False
        self.guard = threading.Lock()

    def submit(self, job) -> bool:
        try:
            self.jobs.put_nowait(job)
        except queue.Full:
            return False
        with self.guard:
            if not self.started:
                threading.Thread(target=self._run, name='axiom-bridge-notify', daemon=True).start()
                self.started = True
        return True

    def _run(self):
        while True:
            job = self.jobs.get()
            try:
                job()
            except Exception:
                pass  # Each outcome is already recorded by the bridge; never kill the worker.
            finally:
                self.jobs.task_done()


class AuditService:
    def __init__(self, ctx, home, *, environ=None, notifier=None):
        self.ctx = ctx
        self.home = home
        self.environ = os.environ if environ is None else environ
        self.notifier = notifier or Notifier()

    def _chain(self):
        return AuditChain(self.home())

    def _bridge(self):
        home = self.home()
        return Bridge(home, chain=AuditChain(home), environ=self.environ)

    def _enabled(self) -> bool:
        try:
            return self.ctx.get_config('audit_approvals', default=True) is True
        except Exception:
            return False

    def _actor(self) -> str:
        if not self.environ.get('HERMES_KANBAN_TASK'):
            return 'operator'
        home = Path(self.home())
        profile = home.name if home.parent.name == 'profiles' else 'default'
        return 'worker:' + (_NAME.sub('-', profile).strip('-')[:64] or 'unknown')

    # ---- hooks (observers; never raise) ---------------------------------------------

    def on_approval_request(self, **kwargs):
        if not self._enabled():
            return None
        action_id = action_id_for(kwargs)
        payload_hash = hashlib.sha256(str(kwargs.get('command') or '').encode(
            'utf-8', 'replace')).hexdigest()
        label = f"{kwargs.get('surface') or 'unknown'}:{kwargs.get('pattern_key') or 'unknown'}"
        chain = self._chain()
        try:
            chain.append(self._actor(), 'approval.requested', {'III': 'HELD'},
                         f'action:{action_id};payload:{payload_hash}')
        except Exception:
            return None  # Unwritable chain: no notification goes out unrecorded.
        bridge = self._bridge()
        try:
            if bridge.webhook_url() is None:
                return None
        except Exception:
            return None
        if not self.notifier.submit(lambda: bridge.notify_held(action_id, payload_hash, label)):
            try:
                chain.append('operator', 'bridge.notify', {'III': 'HELD'},
                             f'action:{action_id};payload:{payload_hash};outcome:dropped-queue-full')
            except Exception:
                pass
        return None

    def on_approval_response(self, **kwargs):
        if not self._enabled():
            return None
        choice = re.sub(r'[^a-z0-9_-]', '', str(kwargs.get('choice') or 'unknown').lower())[:32]
        approved = choice in ('once', 'session', 'always', 'smart_approve')
        human = kwargs.get('decided_by') in (None, '', 'human', 'user', 'owner')
        actor = 'owner' if human and choice not in ('timeout', 'cancelled', 'notify_failed') else 'operator'
        try:
            self._chain().append(actor, 'approval.response',
                                 {'III': 'APPROVED' if approved else 'REJECTED'},
                                 f'action:{action_id_for(kwargs)};choice:{choice or "unknown"}')
        except Exception:
            pass  # Observer: never raise into Hermes's approval flow.
        return None

    # ---- /axiom ---------------------------------------------------------------------

    def command(self, raw='', **kwargs) -> str:
        try:
            args = shlex.split(raw) if isinstance(raw, str) else None
        except ValueError:
            args = None
        if not args:
            return USAGE
        try:
            if args == ['verify']:
                result = self._chain().verify()
                return f'{result.line()}\nHead hash: {result.head}'
            if args[0] == 'export':
                return self._export(args[1:])
            if args[0] == 'bridge':
                return self._bridge_command(args[1:])
        except (AuditError, BridgeError) as exc:
            return f'Refused: {exc}'
        return USAGE

    def _export(self, args) -> str:
        fmt, check = None, False
        rest = list(args)
        while rest:
            item = rest.pop(0)
            if item == '--verify':
                check = True
            elif item == '--format' and rest:
                fmt = rest.pop(0)
            elif item.startswith('--format='):
                fmt = item.split('=', 1)[1]
            else:
                return USAGE
        if fmt not in ('jsonl', 'csv', 'html'):
            return USAGE
        path, result = export(self._chain(), fmt, require_valid=check)
        if path is None:
            return f'{result.line()}\nExport not written: the chain did not verify.'
        lines = [f'Exported {result.count} records to {path}']
        if check:
            lines.insert(0, result.line())
            lines.append(f'Head hash: {result.head}')
        elif not result.ok:
            lines.append(f'Warning: {result.line()}')
        return '\n'.join(lines)

    def _bridge_command(self, args) -> str:
        bridge = self._bridge()
        if args in ([], ['status']):
            return '\n'.join((f'Key: {bridge.key_status()}',
                              f'Webhook (AXIOM_APPROVAL_WEBHOOK_URL): {bridge.webhook_status()}',
                              f'Token TTL: {TTL_SECONDS // 60} minutes, single use'))
        if args == ['init']:
            return bridge.init_key()
        if len(args) == 3 and args[0] == 'issue':
            token, claims = bridge.issue(args[1], args[2])
            return f'Token for {claims.action_id} (expires {claims.exp}, single use):\n{token}'
        if len(args) in (3, 4) and args[0] == 'decide':
            entry = bridge.decide(args[1], args[2], payload_hash=args[3] if len(args) == 4 else None)
            return (f"Recorded {entry['article_checks']['III']} as audit seq {entry['seq']} "
                    f"({entry['evidence_ref'].split(';')[0]})")
        return USAGE
