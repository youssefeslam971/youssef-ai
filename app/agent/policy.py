"""The policy engine: the single decision point for what may run.

It is deliberately dumb and deterministic. It does not know about tasks, plans
or the model. It answers one question: for this tool and these exact arguments,
is the action allowed, does it need human approval, or is it denied?
"""

from ..tools.base import RISK_CONFIRM, ToolError

ALLOW = "allow"
REQUIRE_APPROVAL = "require_approval"
DENY = "deny"


class PolicyEngine:
    def __init__(self, registry):
        self.registry = registry

    def decide(self, tool_name: str, args) -> tuple[str, str]:
        """Return (decision, reason). Anything unexpected is a DENY."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            return DENY, "tool name is empty"
        if not isinstance(args, dict):
            return DENY, "tool arguments must be an object"
        try:
            tool = self.registry.get(tool_name)
        except ToolError:
            return DENY, f"unknown tool: {tool_name}"
        try:
            tool.validate_args(args)
        except ToolError as exc:
            return DENY, str(exc)
        if tool.risk == RISK_CONFIRM:
            return REQUIRE_APPROVAL, "tool changes state and needs human approval"
        return ALLOW, "safe tool"
