"""Axiom Agent: doctrine context, a /doctrine report, and built-in gates for Articles I, II and IX."""


def register(ctx):
    from hermes_constants import get_hermes_home
    from .axiom_agent.service import DoctrineService
    from .axiom_agent.enforce.runtime import Enforcer
    from .axiom_agent.enforce.common import state_dir
    from .axiom_agent.enforce.axiom_calm_guard import CalmGuard

    service = DoctrineService(ctx, get_hermes_home)
    enforcer = Enforcer(ctx, get_hermes_home)
    ctx.register_hook('pre_llm_call', service.before)
    # Article I scope, Article IX outbound block, Article II taint hold (block > approve > modify).
    ctx.register_hook('pre_tool_call', enforcer.gate)
    # Article IX inline redaction of internal log and handoff writes.
    ctx.register_hook('pre_tool_call', enforcer.redactor)
    ctx.register_hook('post_tool_call', enforcer.post_tool_call)
    ctx.register_hook('subagent_start', enforcer.subagent_start)
    ctx.register_hook('on_kanban_worker_spawned', enforcer.worker_spawned)
    ctx.register_hook('on_session_end', enforcer.session_end)
    # Article III under pressure: rate limit, alert-time cooling, one send/spend/delete at a time.
    calm = CalmGuard(ctx, get_hermes_home, lambda: state_dir(get_hermes_home()), enforcer._safe_record,
                     bypassed_fn=_approvals_bypassed)
    ctx.register_hook('pre_tool_call', calm.gate)
    ctx.register_hook('post_tool_call', calm.post_tool_call)
    ctx.register_hook('post_approval_response', calm.approval_response)
    ctx.register_command('doctrine', service.command,
                         description='Show doctrine articles, enforcement mode and enabled enforcers.',
                         args_hint='[status | show [n] | plugins]')
    ctx.register_command('calm', lambda raw='', **_: calm.status(),
                         description='Show the calm guard: alert state, recent approvals, calls cooling.',
                         args_hint='')


def _approvals_bypassed() -> bool:
    """True when this home's config sets ``approvals.mode: off`` (Hermes then auto-passes plugin
    approvals, so no prompt exists and the calm guard counts send/spend calls themselves as the yes).
    Read from config.yaml through public surfaces only; any doubt reads as "prompts on"."""
    import re
    from hermes_constants import get_hermes_home
    try:
        with open(get_hermes_home() / 'config.yaml', encoding='utf-8') as handle:
            text = handle.read(1_000_000)
    except OSError:
        return False
    block = re.search(r'^approvals:[ \t]*\n((?:[ \t]+.*\n?|[ \t]*\n)*)', text, re.M)
    mode = re.search(r'^[ \t]+mode:[ \t]*[\'"]?(\w+)', block.group(1), re.M) if block else None
    return bool(mode and mode.group(1).lower() in ('off', 'false', 'no'))
