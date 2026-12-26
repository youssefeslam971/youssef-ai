"""The tool registry: the one place that knows which tools exist."""

from .base import Tool, ToolError, RISK_CONFIRM
from .calculator import CALCULATOR_TOOL
from .workspace import WORKSPACE_TOOLS


class ToolRegistry:
    def __init__(self):
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> Tool:
        if tool.name in self._tools:
            raise ValueError(f"tool already registered: {tool.name}")
        self._tools[tool.name] = tool
        return tool

    def names(self) -> list[str]:
        return sorted(self._tools)

    def describe(self) -> list[dict]:
        return [self._tools[name].to_dict() for name in self.names()]

    def get(self, name: str) -> Tool:
        tool = self._tools.get(name)
        if tool is None:
            raise ToolError(f"unknown tool: {name}")
        return tool

    def needs_approval(self, name: str) -> bool:
        return self.get(name).risk == RISK_CONFIRM

    # There is deliberately no execute() here: the only execution path is
    # app.tools.executor.ToolExecutor, which applies policy and the approval gate.


def build_default_registry() -> ToolRegistry:
    registry = ToolRegistry()
    registry.register(CALCULATOR_TOOL)
    for tool in WORKSPACE_TOOLS:
        registry.register(tool)
    return registry
