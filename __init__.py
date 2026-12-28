"""Axiom Agent: doctrine context, a /doctrine report, and built-in gates for Articles I, II and IX."""


def register(ctx):
    from hermes_constants import get_hermes_home
    from .axiom_agent.service import DoctrineService
    from .axiom_agent.enforce.relay_hooks import RelayEnforcer
    from .axiom_agent.enforce.common import state_dir, resolve_state_home
    from .axiom_agent.enforce.axiom_calm_guard import CalmGuard, approvals_bypassed, approvals_state

    service = DoctrineService(ctx, get_hermes_home)
    # ``state_home: root`` lets a delegate-route profile write its subagent
    # children's rows into the root ledger, against the parent's session bindings.
    ledger_home = resolve_state_home(ctx, get_hermes_home)
    enforcer = RelayEnforcer(ctx, ledger_home)   # base Enforcer + bounded relay layer
    # with approvals off Hermes passes a hold without asking anyone, so an enforced hold becomes a block.
    enforcer.approvals_fn = lambda: approvals_state(get_hermes_home())[0]

    def before(**kw):
        # the owner's message is noted for the persistence write-guard (observer, never raises).
        enforcer.owner_message(**kw)
        return service.before(**kw)

    ctx.register_hook('pre_llm_call', before)
    # Article I scope, Article IX outbound block, Article II taint hold (block > approve > modify).
    ctx.register_hook('pre_tool_call', enforcer.gate)
    # Article IX inline redaction of internal log and handoff writes.
    ctx.register_hook('pre_tool_call', enforcer.redactor)
    # a handoff from a tainted session goes out as an ORDERS/EVIDENCE envelope (relay_guard: enforce only).
    ctx.register_hook('pre_tool_call', enforcer.relay_envelope)
    ctx.register_hook('post_tool_call', enforcer.post_tool_call)
    # images in the final reply that would carry data out when the client renders them.
    ctx.register_hook('transform_llm_output', enforcer.reply_guard)
    ctx.register_hook('subagent_start', enforcer.subagent_start)
    ctx.register_hook('subagent_stop', enforcer.subagent_stop)
    ctx.register_hook('on_kanban_worker_spawned', enforcer.worker_spawned)
    ctx.register_hook('on_session_end', enforcer.session_end)
    # Article III under pressure: rate limit, alert-time cooling, one send/spend/delete at a time.
    calm = CalmGuard(ctx, get_hermes_home, lambda: state_dir(ledger_home()), enforcer._safe_record,
                     bypassed_fn=lambda: approvals_bypassed(get_hermes_home()),
                     config_state_fn=lambda: approvals_state(get_hermes_home()))
    ctx.register_hook('pre_tool_call', calm.gate)
    ctx.register_hook('post_tool_call', calm.post_tool_call)
    ctx.register_hook('pre_approval_request', calm.approval_request)
    ctx.register_hook('post_approval_response', calm.approval_response)
    ctx.register_command('doctrine', service.command,
                         description='Show doctrine articles, enforcement mode and enabled enforcers.',
                         args_hint='[status | show [n] | plugins]')
    ctx.register_command('calm', calm.command,
                         description='Show the calm guard; "release" clears a waiting approval no prompt shows.',
                         args_hint='[release]')
