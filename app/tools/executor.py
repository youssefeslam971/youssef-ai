"""The tool executor: the only place a tool is ever run.

Every caller — the orchestrator, an API endpoint, a future shell — goes through
execute(). Policy and the approval gate are enforced here, inside the execution
boundary, so a caller cannot reach a tool by another route. Anything unexpected
fails closed: nothing runs and the failure is audited.
"""

import json
import sqlite3
import threading
from dataclasses import dataclass, field
from typing import Any

from .. import config
from ..agent import approvals as approvals_store
from ..db import connect
from ..services import audit
from ..services.secrets import redact, redact_tree
from .base import ToolError, RISK_CONFIRM, set_deadline
from .isolation import run_isolated
from .registry import ToolRegistry, build_default_registry
from ..agent.policy import ALLOW, DENY, REQUIRE_APPROVAL, PolicyEngine


@dataclass
class ExecutionRequest:
    tool: str
    args: dict = field(default_factory=dict)
    approval_id: int | None = None
    task_id: int | None = None
    step_id: int | None = None
    actor: str = "api"


@dataclass
class ExecutionResult:
    ok: bool
    decision: str
    output: Any = None
    error: str | None = None
    approval: dict | None = None

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "decision": self.decision,
            "output": self.output,
            "error": self.error,
            "approval": self.approval,
        }


# Only tools the application actually ships can be moved into their own process;
# a tool that exists only in a caller's registry stays on the in-process path.
_DEFAULT_TOOLS = frozenset(build_default_registry().names())
_SLOTS_LOCK = threading.Lock()
_SLOTS: dict[int, threading.BoundedSemaphore] = {}


def _slot() -> threading.BoundedSemaphore:
    """The process-wide limit on how many tools may run at the same moment."""
    size = max(1, int(config.MAX_CONCURRENT_TOOL_RUNS))
    with _SLOTS_LOCK:
        if size not in _SLOTS:
            _SLOTS[size] = threading.BoundedSemaphore(size)
        return _SLOTS[size]


def _run_tool(tool, args, slot=None):
    """Run a tool with a wall-clock budget.

    The tool gets a deadline it can check while it works (the workspace reader
    does). A tool that ignores it is abandoned: the caller is told the call timed
    out and its result is thrown away, never returned late.
    """
    seconds = max(1, int(config.TOOL_TIMEOUT_SECONDS))
    box: dict = {}

    def worker():
        set_deadline(seconds)
        try:
            box["result"] = tool.run(args)
        except Exception as exc:  # noqa: BLE001 - reported to the caller below
            box["error"] = exc
        finally:
            set_deadline(None)
            if slot is not None:
                # The slot is released by the worker itself, so a tool that
                # outlives its deadline keeps occupying capacity until it really
                # ends. Capacity never overstates what is running.
                slot.release()

    thread = threading.Thread(target=worker, name="tool-run", daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        return None, "timeout"
    if "error" in box:
        raise box["error"]
    return box["result"], None


def _claim_execution(approval_id: int, tool: str, fingerprint: str) -> bool:
    """Reserve this approval's single execution before the tool runs.

    The row is written first so a crash between the action and its audit entry
    cannot lead to the action being repeated: a second attempt finds the row and
    is refused.
    """
    try:
        with connect() as c:
            c.execute(
                "INSERT INTO executions(approval_id, tool, args_hash, status) VALUES (?, ?, ?, 'started')",
                (approval_id, tool, fingerprint),
            )
        return True
    except sqlite3.IntegrityError:
        return False


def _finish_execution(approval_id: int, status: str) -> None:
    with connect() as c:
        c.execute(
            "UPDATE executions SET status=?, finished_at=CURRENT_TIMESTAMP WHERE approval_id=?",
            (status, approval_id),
        )


def _cap_output(output: Any) -> Any:
    """Redact and bound what a tool hands back to a caller.

    A tool is not a trusted producer of text: its output can carry a token it
    read from somewhere, so the value is scrubbed before it leaves the executor
    and before its size is measured.
    """
    output = redact_tree(output)
    try:
        size = len(json.dumps(output, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        size = len(str(output).encode("utf-8"))
    if size <= config.MAX_TOOL_OUTPUT_BYTES:
        return output
    text = str(output)
    return {
        "truncated": True,
        "limit_bytes": config.MAX_TOOL_OUTPUT_BYTES,
        "preview": text[:2000],
    }


class ToolExecutor:
    def __init__(self, registry: ToolRegistry, policy: PolicyEngine | None = None):
        self.registry = registry
        self.policy = policy or PolicyEngine(registry)

    # ------------------------------------------------------------------ public
    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        try:
            return self._execute(request)
        except Exception as exc:  # noqa: BLE001 - fail closed, never crash the caller
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=request.tool,
                task_id=request.task_id,
                step_id=request.step_id,
                approval_id=request.approval_id,
                decision=DENY,
                outcome="error",
                detail=f"{type(exc).__name__}: {exc}",
            )
            return ExecutionResult(
            ok=False, decision=DENY, error=redact("internal error while executing the tool")
        )

    # ----------------------------------------------------------------- internal
    def _execute(self, request: ExecutionRequest) -> ExecutionResult:
        tool_name = request.tool if isinstance(request.tool, str) else ""
        args = request.args if isinstance(request.args, dict) else None
        fingerprint = approvals_store.args_hash(tool_name, args or {})

        if args is None:
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=tool_name,
                task_id=request.task_id,
                step_id=request.step_id,
                decision=DENY,
                outcome="denied",
                detail="tool arguments must be an object",
            )
            return ExecutionResult(ok=False, decision=DENY, error="tool arguments must be an object")

        decision, reason = self.policy.decide(tool_name, args)

        if decision == DENY:
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=tool_name,
                task_id=request.task_id,
                step_id=request.step_id,
                args_hash=fingerprint,
                decision=DENY,
                outcome="denied",
                detail=reason,
            )
            return ExecutionResult(ok=False, decision=DENY, error=reason)

        if decision == REQUIRE_APPROVAL:
            if request.approval_id is None:
                approval = approvals_store.create(
                    request.task_id,
                    request.step_id,
                    tool_name,
                    args,
                    reason=reason,
                )
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=approval["id"],
                    args_hash=fingerprint,
                    decision=REQUIRE_APPROVAL,
                    outcome="approval_requested",
                    detail=reason,
                )
                return ExecutionResult(
                    ok=False,
                    decision=REQUIRE_APPROVAL,
                    error="approval required",
                    approval=approval,
                )
            # Take a slot before spending the approval: a busy refusal must not
            # use up the one approval the caller has.
            slot = _slot()
            if not slot.acquire(blocking=False):
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=DENY,
                    outcome="busy",
                    detail="too many tool runs are already in flight",
                )
                return ExecutionResult(
                    ok=False,
                    decision=DENY,
                    error="too many tool runs are already in flight; try again",
                )
            try:
                approvals_store.consume(
                    request.approval_id, tool_name, args,
                    task_id=request.task_id, step_id=request.step_id,
                    claim_execution=True,
                )
            except approvals_store.ApprovalError as exc:
                slot.release()  # nothing ran, so the capacity goes back
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=DENY,
                    outcome="approval_refused",
                    detail=redact(str(exc)),
                )
                return ExecutionResult(ok=False, decision=DENY, error=redact(str(exc)))
        # From here the action is authorised. Any failure is recorded and nothing
        # is retried behind the caller's back.
        tool = self.registry.get(tool_name)
        slot = locals().get("slot")
        if slot is None:
            slot = _slot()
            if not slot.acquire(blocking=False):
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=DENY,
                    outcome="busy",
                    detail="too many tool runs are already in flight",
                )
                return ExecutionResult(
                    ok=False,
                    decision=DENY,
                    error="too many tool runs are already in flight; try again",
                )
        if (
            config.ISOLATE_STATE_CHANGING_TOOLS
            and getattr(tool, "risk", None) == RISK_CONFIRM
            and tool_name in _DEFAULT_TOOLS
        ):
            try:
                isolated = run_isolated(tool_name, args, max(1, int(config.TOOL_TIMEOUT_SECONDS)))
            except Exception as exc:  # noqa: BLE001 - the slot must come back
                slot.release()
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=decision,
                    outcome="unconfirmed",
                    detail=f"the isolated run failed: {type(exc).__name__}",
                )
                if request.approval_id is not None:
                    _finish_execution(request.approval_id, "unconfirmed")
                return ExecutionResult(
                    ok=False,
                    decision=decision,
                    error="the tool run could not be confirmed; check before retrying",
                )
            if isolated["status"] == "stuck":
                # It is still running, so its capacity stays taken.
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=decision,
                    outcome="unconfirmed",
                    detail="the tool process could not be stopped and may still be running",
                )
                if request.approval_id is not None:
                    _finish_execution(request.approval_id, "unconfirmed")
                return ExecutionResult(
                    ok=False,
                    decision=decision,
                    error="the tool process could not be stopped and may still be running",
                )
            slot.release()
            if isolated["status"] == "killed":
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=decision,
                    outcome="unconfirmed",
                    detail="the tool process was stopped; whether the operation took effect is unknown",
                )
                if request.approval_id is not None:
                    _finish_execution(request.approval_id, "unconfirmed")
                return ExecutionResult(
                    ok=False,
                    decision=decision,
                    error=(
                        "the tool was stopped after its time budget and may or may not have "
                        "taken effect; check before retrying"
                    ),
                )
            if isolated["status"] == "error":
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=decision,
                    outcome="failed",
                    detail=isolated.get("error"),
                )
                if request.approval_id is not None:
                    _finish_execution(request.approval_id, "failed")
                return ExecutionResult(ok=False, decision=decision, error=redact(isolated.get("error")))
            if request.approval_id is not None:
                _finish_execution(request.approval_id, "ok" if isolated["status"] == "ok" else "failed")
            if isolated["status"] != "ok":
                audit.record(
                    "tool.execute",
                    actor=request.actor,
                    tool=tool_name,
                    task_id=request.task_id,
                    step_id=request.step_id,
                    approval_id=request.approval_id,
                    args_hash=fingerprint,
                    decision=decision,
                    outcome="failed",
                    detail=isolated.get("error"),
                )
                return ExecutionResult(ok=False, decision=decision, error=redact(isolated.get("error")))
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=tool_name,
                task_id=request.task_id,
                step_id=request.step_id,
                approval_id=request.approval_id,
                args_hash=fingerprint,
                decision=decision,
                outcome="ok",
            )
            return ExecutionResult(ok=True, decision=decision, output=_cap_output(isolated.get("output")))

        result, timed_out = _run_tool(tool, args, slot)

        if timed_out:
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=tool_name,
                task_id=request.task_id,
                step_id=request.step_id,
                approval_id=request.approval_id,
                args_hash=fingerprint,
                decision=decision,
                outcome="timeout",
                detail="the tool did not finish inside its time budget",
            )
            if request.approval_id is not None:
                _finish_execution(request.approval_id, "timeout")
            return ExecutionResult(
                ok=False,
                decision=decision,
                error="the tool did not finish inside its time budget and was stopped",
            )

        if request.approval_id is not None:
            _finish_execution(request.approval_id, "ok" if result.ok else "failed")
        if not result.ok:
            audit.record(
                "tool.execute",
                actor=request.actor,
                tool=tool_name,
                task_id=request.task_id,
                step_id=request.step_id,
                approval_id=request.approval_id,
                args_hash=fingerprint,
                decision=decision,
                outcome="failed",
                detail=result.error,
            )
            return ExecutionResult(ok=False, decision=decision, error=redact(result.error))

        audit.record(
            "tool.execute",
            actor=request.actor,
            tool=tool_name,
            task_id=request.task_id,
            step_id=request.step_id,
            approval_id=request.approval_id,
            args_hash=fingerprint,
            decision=decision,
            outcome="ok",
        )
        return ExecutionResult(ok=True, decision=decision, output=_cap_output(result.output))
