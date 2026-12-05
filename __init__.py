"""Axiom Agent: doctrine context, a /doctrine report, and built-in gates for Articles I, II and IX."""


def register(ctx):
    from hermes_constants import get_hermes_home
    from .axiom_agent.service import DoctrineService
    from .axiom_agent.enforce.runtime import Enforcer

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
    for hook in ('on_session_finalize', 'on_session_reset', 'on_session_delete'):
        ctx.register_hook(hook, enforcer.session_closed)
    ctx.register_command('doctrine', service.command,
                         description='Show doctrine articles, enforcement mode and enabled enforcers.',
                         args_hint='[status | show [n] | plugins]')
