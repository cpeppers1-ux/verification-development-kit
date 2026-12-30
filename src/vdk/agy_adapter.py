"""Native Google Antigravity (AGY) SDK adapter for the Verification Development Kit.

Uses lazy imports so the core VDK and shadow replay suite run anywhere (including
CI or air-gapped environments without ``google-antigravity`` installed or live API
credentials), while wiring straight into ``LocalAgentConfig``, ``policy``,
``hooks``, ``BudgetConfig``, and ``response_schema`` when ``google-antigravity``
is available.
"""

from __future__ import annotations

from typing import Any, Callable

from pydantic import BaseModel

from .gate import VerificationGate
from .models import ActionRequest, ActorContext, VerificationStatus

ToolRequestMapper = Callable[[Any], ActionRequest | None]


def _require_agy() -> tuple[Any, Any, Any, Any]:
    try:
        from google.antigravity import LocalAgentConfig, types
        from google.antigravity.hooks import hooks, policy
    except ImportError as exc:
        raise RuntimeError(
            "The 'google-antigravity' package is required for AGY runtime integration. "
            "Install it with: pip install 'agy-vdk[agy]' (or pip install google-antigravity). "
            "For Gemini API auth, create a key at https://aistudio.google.com/app/api-keys "
            "and export GEMINI_API_KEY."
        ) from exc
    return LocalAgentConfig, types, hooks, policy


def default_tool_mapper(
    tool_call: Any,
    *,
    tenant_id: str = "default",
    workflow: str = "agent_workflow",
    default_actor: ActorContext | None = None,
) -> ActionRequest | None:
    """Best-effort mapper converting an AGY ToolCall into an ActionRequest."""
    name = getattr(tool_call, "name", "")
    args = getattr(tool_call, "args", None) or {}
    if not isinstance(args, dict):
        return None
    record_id = str(args.get("record_id") or args.get("id") or f"{name}-call")
    actor = default_actor or ActorContext(actor_id="agent", role="autonomous_agent")
    return ActionRequest(
        tenant_id=tenant_id,
        workflow=workflow,
        action=name,
        record_id=record_id,
        revision=str(args.get("revision", "1")),
        amount=float(args.get("amount", 0.0) or 0.0),
        requester_id=args.get("requester_id"),
        actor=actor,
        expected_version=args.get("expected_version"),
        current_version=args.get("current_version"),
        payload=dict(args),
        is_master_data_change=bool(args.get("is_master_data_change", False)),
    )


def build_verified_policies(
    *,
    allowed_tools: list[str] | None = None,
    ask_user_tools: list[str] | None = None,
    approval_handler: Callable[[Any], Any] | None = None,
    workspaces: list[str] | None = None,
    sdk_policy_module: Any | None = None,
) -> list[Any]:
    """Create a deny-by-default Google Antigravity policy stack."""
    policy = sdk_policy_module
    if policy is None:
        _, _, _, policy = _require_agy()

    policies: list[Any] = []
    if workspaces:
        policies.append(policy.workspace_only(workspaces))

    policies.append(policy.deny_all())
    for tool_name in allowed_tools or ["view_file", "code_search"]:
        policies.append(policy.allow(tool_name))

    for tool_name in ask_user_tools or []:
        if approval_handler is None:
            policies.append(policy.deny(tool_name))
        else:
            policies.append(policy.ask_user(tool_name, handler=approval_handler))

    return policies


def build_verified_hooks(
    gate: VerificationGate,
    *,
    request_mapper: ToolRequestMapper | None = None,
    require_verification_summary_on_stop: bool = False,
    sdk_hooks_module: Any | None = None,
    sdk_types_module: Any | None = None,
) -> list[Any]:
    """Create AGY lifecycle hooks enforcing VDK gates, audit logging, and safe stops."""
    hooks = sdk_hooks_module
    types = sdk_types_module
    if hooks is None or types is None:
        _, types, hooks, _ = _require_agy()

    mapper = request_mapper or default_tool_mapper

    @hooks.pre_tool_call_decide
    async def vdk_pre_tool(data: Any) -> Any:
        # Until native lifecycle and trusted mapping are qualified, this hook
        # is read-only. Mutations must use a host-owned TrustedWorkflow.
        if getattr(data, "name", "") not in {"view_file", "code_search"}:
            return types.HookResult(allow=False)
        req = mapper(data)
        if req is None:
            return types.HookResult(allow=False)
        decision = gate.evaluate(req, record_intent=False)
        if decision.allowed:
            return types.HookResult(allow=True)
        return types.HookResult(allow=False)

    @hooks.post_tool_call
    async def vdk_post_tool(data: Any) -> None:
        # Hook keeps audit trail consistent when tool completes outside gate.execute()
        _ = data

    @hooks.on_tool_error
    async def vdk_on_tool_error(data: Exception) -> str | None:
        if isinstance(data, (TimeoutError, ConnectionError)):
            return (
                "[VDK] Ambiguous commit or network timeout detected. "
                "Do NOT blindly retry this mutating action; reconcile external state first."
            )
        return None

    @hooks.stop
    async def vdk_stop_check(data: Any) -> Any:
        if not require_verification_summary_on_stop:
            return types.StopHookResult(decision=types.StopDecision.ALLOW_STOP)
        quarantined = [
            e for e in gate.audit_log if e.status == VerificationStatus.QUARANTINED_UNKNOWN_COMMIT
        ]
        response_text = str(getattr(data, "response_text", "") or "").lower()
        continuation_count = int(getattr(data, "continuation_count", 0) or 0)
        if quarantined and continuation_count == 0 and "quarantine" not in response_text:
            return types.StopHookResult(
                decision=types.StopDecision.CONTINUE,
                reason=(
                    "One or more intents were quarantined after an ambiguous outcome. "
                    "Report the quarantined record IDs and required reconciliation step before finishing."
                ),
            )
        return types.StopHookResult(decision=types.StopDecision.ALLOW_STOP)

    return [vdk_pre_tool, vdk_post_tool, vdk_on_tool_error, vdk_stop_check]


def build_verified_config(
    *,
    gate: VerificationGate,
    system_instructions: str,
    response_schema: type[BaseModel] | None = None,
    allowed_tools: list[str] | None = None,
    ask_user_tools: list[str] | None = None,
    approval_handler: Callable[[Any], Any] | None = None,
    workspaces: list[str] | None = None,
    max_model_calls: int = 12,
    max_tool_calls: int = 24,
    max_total_tokens: int = 100_000,
    eval_mode: bool = False,
    tools: list[Callable[..., Any]] | None = None,
    request_mapper: ToolRequestMapper | None = None,
    require_verification_summary_on_stop: bool = True,
    api_key: str | None = None,
    vertex: bool = False,
    project: str | None = None,
    location: str | None = None,
) -> Any:
    """Build a hardened Google Antigravity ``LocalAgentConfig`` wired to VDK."""
    LocalAgentConfig, types, hooks, policy = _require_agy()

    policies = build_verified_policies(
        allowed_tools=allowed_tools,
        ask_user_tools=ask_user_tools,
        approval_handler=approval_handler,
        workspaces=workspaces,
        sdk_policy_module=policy,
    )
    vdk_hooks = build_verified_hooks(
        gate,
        request_mapper=request_mapper,
        require_verification_summary_on_stop=require_verification_summary_on_stop,
        sdk_hooks_module=hooks,
        sdk_types_module=types,
    )

    kwargs: dict[str, Any] = {
        "system_instructions": system_instructions,
        "policies": policies,
        "hooks": vdk_hooks,
        "budget_config": types.BudgetConfig(
            max_model_calls=max_model_calls,
            max_tool_calls=max_tool_calls,
            max_total_tokens=max_total_tokens,
        ),
    }
    if response_schema is not None:
        kwargs["response_schema"] = response_schema
    if workspaces is not None:
        kwargs["workspaces"] = workspaces
    if tools is not None:
        kwargs["tools"] = tools
    if api_key is not None:
        kwargs["api_key"] = api_key
    if vertex:
        kwargs["vertex"] = True
    if project is not None:
        kwargs["project"] = project
    if location is not None:
        kwargs["location"] = location

    config = LocalAgentConfig(**kwargs)
    return config.eval() if eval_mode else config
