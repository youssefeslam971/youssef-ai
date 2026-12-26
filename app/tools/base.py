"""Tool primitives shared by every tool in Phase 2."""

import inspect
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

# A safe tool may run immediately. A "confirm" tool changes something and must
# pass the human approval gate before it runs.
RISK_SAFE = "safe"
RISK_CONFIRM = "confirm"


_DEADLINE = threading.local()


def set_deadline(seconds: float | None) -> None:
    """Give the current tool run a wall-clock budget it can check itself."""
    _DEADLINE.value = None if seconds is None else time.monotonic() + float(seconds)


def deadline_passed() -> bool:
    """True when the tool has used up its budget and should stop working."""
    value = getattr(_DEADLINE, "value", None)
    return value is not None and time.monotonic() > value


class ToolError(Exception):
    """Raised by a tool for an expected, reportable failure (bad input, refused path)."""


@dataclass
class ToolResult:
    ok: bool
    output: Any = None
    error: str | None = None

    def to_dict(self) -> dict:
        return {"ok": self.ok, "output": self.output, "error": self.error}


@dataclass
class Tool:
    name: str
    description: str
    params: dict
    func: Callable[..., Any]
    risk: str = RISK_SAFE

    # ------------------------------------------------------------------ input
    def validate_args(self, args: dict) -> dict:
        """Strict argument check: unknown keys, missing keys and wrong types are refused.

        The tool's own function signature is the schema, so a caller cannot slip
        an extra parameter into a tool and hope it is ignored.
        """
        if not isinstance(args, dict):
            raise ToolError("tool arguments must be an object")
        signature = inspect.signature(self.func)
        allowed: dict[str, inspect.Parameter] = {}
        for param_name, param in signature.parameters.items():
            if param.kind in (inspect.Parameter.VAR_KEYWORD, inspect.Parameter.VAR_POSITIONAL):
                raise ToolError(f"tool {self.name} must not use *args or **kwargs")
            allowed[param_name] = param

        unknown = sorted(set(args) - set(allowed))
        if unknown:
            raise ToolError(f"unknown argument(s): {', '.join(unknown)}")

        cleaned: dict[str, Any] = {}
        for param_name, param in allowed.items():
            if param_name in args:
                cleaned[param_name] = self._check_type(param_name, args[param_name], param.annotation)
            elif param.default is inspect.Parameter.empty:
                raise ToolError(f"missing required argument: {param_name}")
        return cleaned

    @staticmethod
    def _check_type(name: str, value: Any, annotation: Any) -> Any:
        if annotation is inspect.Parameter.empty or annotation is Any:
            return value
        if annotation is bool:
            if not isinstance(value, bool):
                raise ToolError(f"argument {name} must be true or false")
            return value
        if annotation is int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise ToolError(f"argument {name} must be an integer")
            return value
        if annotation is float:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ToolError(f"argument {name} must be a number")
            return float(value)
        if annotation is str:
            if not isinstance(value, str):
                raise ToolError(f"argument {name} must be text")
            return value
        return value

    # --------------------------------------------------------------- execution
    def run(self, args: dict) -> ToolResult:
        try:
            cleaned = self.validate_args(args)
        except ToolError as exc:
            return ToolResult(ok=False, error=str(exc))
        try:
            return ToolResult(ok=True, output=self.func(**cleaned))
        except ToolError as exc:
            return ToolResult(ok=False, error=str(exc))
        except TypeError as exc:
            return ToolResult(ok=False, error=f"wrong arguments: {exc}")
        except Exception as exc:  # noqa: BLE001 - a tool must never crash the server
            return ToolResult(ok=False, error=f"{type(exc).__name__}: {exc}")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "description": self.description,
            "params": self.params,
            "risk": self.risk,
            "needs_approval": self.risk == RISK_CONFIRM,
        }
