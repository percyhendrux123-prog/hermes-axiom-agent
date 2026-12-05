"""Axiom Agent: doctrine context, /doctrine report, audit chain and approval bridge."""


def register(ctx):
    from hermes_constants import get_hermes_home
    from .axiom_agent.audit_service import AuditService
    from .axiom_agent.service import DoctrineService

    service = DoctrineService(ctx, get_hermes_home)
    ctx.register_hook('pre_llm_call', service.before)
    ctx.register_command('doctrine', service.command,
                         description='Show doctrine articles and which enforcers are enabled.',
                         args_hint='[status | show [n] | plugins]')
    audit = AuditService(ctx, get_hermes_home)
    ctx.register_hook('pre_approval_request', audit.on_approval_request)
    ctx.register_hook('post_approval_response', audit.on_approval_response)
    ctx.register_command('axiom', audit.command,
                         description='Verify or export the audit chain; manage the approval bridge.',
                         args_hint='[verify | export --format jsonl|csv|html [--verify] | bridge ...]')
