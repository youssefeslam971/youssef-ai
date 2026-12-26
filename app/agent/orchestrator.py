"""The agent orchestrator: plan, run tools, stop at the approval gate.

A task moves through these states:
    running -> completed | failed | awaiting_approval | rejected

When a step uses a tool that changes something (risk "confirm"), the task stops
at "awaiting_approval" and nothing else runs until a person approves or rejects
it through the approvals API. After an approval, resume() continues the plan.
"""

import json
import os
import re
import uuid

from .. import config
from ..db import connect
from ..memory import add_memory
from ..services import audit
from ..tools.executor import ExecutionRequest, ToolExecutor
from ..tools.registry import build_default_registry
from . import approvals as approvals_store
from . import leases
from .planner import BasicPlanner
from .verify import verify_result
from .policy import DENY, REQUIRE_APPROVAL

MAX_LIST_NAMES = 20
TOKEN_RE = re.compile(r"\{\{\s*(?:prev|steps?\.(\d+)\.output)\s*\}\}")
MAX_TOKEN_OUTPUT = 20_000

RUNNING = "running"
AWAITING = "awaiting_approval"
COMPLETED = "completed"
FAILED = "failed"
REJECTED = "rejected"


class Orchestrator:
    def __init__(self, registry=None, planner=None, executor=None):
        self.registry = registry if registry is not None else build_default_registry()
        self.planner = planner if planner is not None else self._build_planner()
        # The orchestrator never runs a tool itself: every call goes through the
        # executor, which enforces policy and the approval gate.
        self.executor = executor if executor is not None else ToolExecutor(self.registry)
        # The name this process is known by while it holds a task lease.
        self.owner = f"worker-{os.getpid()}-{uuid.uuid4().hex[:8]}"

    @staticmethod
    def _build_planner():
        """The planner chosen by configuration, never one that silently downgrades."""
        if (config.AGENT_PLANNER or "basic") == "llm":
            from .llm_planner import LLMPlanner

            return LLMPlanner()
        return BasicPlanner()

    # ------------------------------------------------------------------ tasks
    def run(self, goal: str, max_steps: int | None = None) -> dict:
        text = (goal or "").strip()
        if not text:
            raise ValueError("goal is empty")
        limit = max(1, min(int(max_steps or config.AGENT_MAX_STEPS), config.AGENT_MAX_STEPS))
        try:
            steps = self.planner.plan(text, max_steps=limit)[:limit]
        except Exception as exc:  # noqa: BLE001 - a planner that cannot plan fails the task
            # Fail closed: no silent fallback to another planner, because a task
            # that looks planned but was not is worse than a task that stops.
            reason = f"the planner could not produce a valid plan ({type(exc).__name__})"
            with connect() as c:
                cur = c.execute(
                    "INSERT INTO tasks(goal, status, plan, error) VALUES (?, ?, '[]', ?)",
                    (text, FAILED, reason),
                )
                task_id = cur.lastrowid
            audit.record(
                "plan.rejected",
                actor="agent",
                task_id=task_id,
                decision="deny",
                outcome="failed",
                detail=reason,
            )
            return self.get_task(task_id)
        with connect() as c:
            cur = c.execute(
                "INSERT INTO tasks(goal, status, plan) VALUES (?, ?, ?)",
                (text, RUNNING, json.dumps([s.to_dict() for s in steps], ensure_ascii=False)),
            )
            task_id = cur.lastrowid
            for step in steps:
                c.execute(
                    "INSERT INTO task_steps(task_id, step_index, action, tool, args, description, status) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'pending')",
                    (
                        task_id,
                        step.index,
                        step.action,
                        step.tool,
                        json.dumps(step.args, ensure_ascii=False),
                        step.description,
                    ),
                )
        return self._advance(task_id)

    def resume(self, task_id: int) -> dict:
        return self._advance(task_id)

    def get_task(self, task_id: int):
        with connect() as c:
            row = c.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                return None
            steps = c.execute(
                "SELECT * FROM task_steps WHERE task_id=? ORDER BY step_index", (task_id,)
            ).fetchall()
        task = dict(row)
        task["plan"] = self._load_json(task.get("plan"), [])
        task["steps"] = []
        for step in steps:
            item = dict(step)
            item["args"] = self._load_json(item.get("args"), {})
            task["steps"].append(item)
        task["approvals"] = [
            approval for approval in approvals_store.list_all(limit=500) if approval["task_id"] == task_id
        ]
        return task

    def list_tasks(self, limit: int = 20) -> list[dict]:
        with connect() as c:
            rows = c.execute(
                "SELECT id, goal, status, result, error, created_at, updated_at "
                "FROM tasks ORDER BY id DESC LIMIT ?",
                (max(1, min(int(limit), 200)),),
            ).fetchall()
        return [dict(row) for row in rows]

    # -------------------------------------------------------------- internals
    def _advance(self, task_id: int):
        task = self.get_task(task_id)
        if task is None:
            return None
        if task["status"] not in (RUNNING, AWAITING):
            return task

        lease = leases.acquire(task_id, self.owner)
        if lease is None:
            # Another worker owns this task right now; leave it entirely alone.
            return task
        try:
            self._lease = lease
            return self._advance_owned(task_id, lease)
        finally:
            self._lease = None
            leases.release(task_id, self.owner, lease["token"])

    def _advance_owned(self, task_id: int, lease: dict):
        task = self.get_task(task_id)

        outputs: dict[int, object] = {}
        for step in task["steps"]:
            if step["status"] == "done" and step["output"] is not None:
                outputs[step["step_index"]] = step["output"]

        for step in task["steps"]:
            if step["status"] in ("done", "failed", "rejected"):
                continue

            approved_args = None
            approval_id = None
            if step["status"] == "awaiting_approval":
                approval = approvals_store.for_step(step["id"])
                if approval is None or approval["status"] == approvals_store.PENDING:
                    return self.get_task(task_id)
                if approval["status"] != approvals_store.APPROVED:
                    reason = f"approval {approval['status']}"
                    self._set_step(step["id"], "rejected", error=reason)
                    self._finish(task_id, REJECTED, error=reason)
                    return self.get_task(task_id)
                approval_id = approval["id"]
                if isinstance(approval.get("args"), dict):
                    approved_args = approval["args"]

            if step["action"] == "answer":
                text = self._fill(str(step["description"] or ""), outputs)
                self._set_step(step["id"], "done", output=text)
                outputs[step["step_index"]] = text
                continue

            # The fencing token is checked before every step: a worker whose
            # lease was taken over cannot keep writing.
            if not leases.owns(task_id, self.owner, lease["token"]):
                return self.get_task(task_id)
            # Claim the step before doing any work: two runs that arrive at the
            # same step at the same moment cannot both execute it.
            if not self._claim_step(step["id"]):
                return self.get_task(task_id)

            tool_name = step["tool"] or ""
            raw_args = approved_args if approved_args is not None else (step["args"] or {})
            args = {
                key: (self._fill(value, outputs) if isinstance(value, str) else value)
                for key, value in raw_args.items()
            }

            result = self.executor.execute(
                ExecutionRequest(
                    tool=tool_name,
                    args=args,
                    approval_id=approval_id,
                    task_id=task_id,
                    step_id=step["id"],
                    actor="agent",
                )
            )

            if result.decision == REQUIRE_APPROVAL and result.approval is not None:
                self._set_step(step["id"], "awaiting_approval")
                self._set_status(task_id, AWAITING)
                return self.get_task(task_id)

            if not result.ok:
                # Fail closed: the task stops here, nothing continues after it.
                message = result.error or "tool failed"
                self._set_step(step["id"], "failed", error=message)
                self._finish(task_id, FAILED, error=message)
                return self.get_task(task_id)

            # A tool that returned without raising is not proof it worked.
            verified, why = verify_result(tool_name, args, result.output)
            if not verified:
                self._set_step(step["id"], "failed", error=why)
                audit.record(
                    "tool.unverified",
                    actor="agent",
                    tool=tool_name,
                    task_id=task_id,
                    step_id=step["id"],
                    decision="deny",
                    outcome="failed",
                    detail=why,
                )
                self._finish(task_id, FAILED, error=why)
                return self.get_task(task_id)

            self._set_step(step["id"], "done", output=result.output)
            outputs[step["step_index"]] = result.output

        finished = self.get_task(task_id)
        result_value = None
        for step in finished["steps"]:
            if step["status"] == "done" and step["output"] not in (None, ""):
                result_value = step["output"]
        self._finish(task_id, COMPLETED, result=result_value)
        if result_value is not None:
            add_memory(f"مهمة الوكيل: {finished['goal']} → {result_value}", kind="task")
        return self.get_task(task_id)

    def _still_owner(self) -> bool:
        """Every write checks this first: a worker that lost its lease stops.

        Without it a slow worker could finish a tool and then write the result
        over a task another worker has already taken over.
        """
        lease = getattr(self, "_lease", None)
        if lease is None:
            return True
        return leases.owns(lease["task_id"], self.owner, lease["token"])

    @staticmethod
    def _claim_step(step_id: int) -> bool:
        with connect() as c:
            cur = c.execute(
                "UPDATE task_steps SET status='running', updated_at=CURRENT_TIMESTAMP "
                "WHERE id=? AND status IN ('pending','awaiting_approval')",
                (step_id,),
            )
            return cur.rowcount == 1

    @staticmethod
    def _render(value) -> str:
        """Turn a step output into a short readable line."""
        if isinstance(value, str):
            return value[:MAX_TOKEN_OUTPUT]
        if isinstance(value, dict):
            if "path" in value and "bytes" in value:
                return f"{value['path']} ({value['bytes']} بايت)"
            if "count" in value and "entries" in value:
                # A listing is only useful if the user sees the names. The count
                # alone tells them nothing about what is actually in the folder.
                entries = [e for e in value["entries"] if isinstance(e, dict)]
                names = [str(e.get("name")) for e in entries if e.get("name")][:MAX_LIST_NAMES]
                if not names:
                    return "المجلد فارغ"
                listed = "، ".join(names)
                rest = len(entries) - len(names)
                return f"{value['count']} عنصر: {listed}" + (f" و{rest} غيرها" if rest > 0 else "")
            if "path" in value:
                return str(value["path"])
            if "expression" in value:
                return str(value["expression"])
        return json.dumps(value, ensure_ascii=False)[:MAX_TOKEN_OUTPUT]

    def _fill(self, value: str, outputs: dict[int, object]) -> str:
        def replace(match):
            index = int(match.group(1)) if match.group(1) else (max(outputs) if outputs else None)
            if index is None or index not in outputs:
                return ""
            return self._render(outputs[index])

        return TOKEN_RE.sub(replace, value)

    @staticmethod
    def _load_json(raw, default):
        try:
            return json.loads(raw) if raw else default
        except (TypeError, json.JSONDecodeError):
            return default

    def _set_step(self, step_id: int, status: str, output=None, error: str | None = None) -> None:
        if not self._still_owner():
            return
        with connect() as c:
            if output is not None:
                value = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
                if config.AUDIT_ENCRYPTION and value:
                    from ..services import envelope

                    value = envelope.seal(value, f"step:{step_id}".encode("utf-8"))
                c.execute(
                    "UPDATE task_steps SET status=?, output=?, error=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (status, value, error, step_id),
                )
            else:
                c.execute(
                    "UPDATE task_steps SET status=?, error=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                    (status, error, step_id),
                )

    def _set_status(self, task_id: int, status: str) -> None:
        if not self._still_owner():
            return
        with connect() as c:
            c.execute(
                "UPDATE tasks SET status=?, updated_at=CURRENT_TIMESTAMP WHERE id=?", (status, task_id)
            )

    def _finish(self, task_id: int, status: str, result=None, error: str | None = None) -> None:
        if not self._still_owner():
            return
        value = None
        if result is not None:
            value = self._render(result)
        with connect() as c:
            c.execute(
                "UPDATE tasks SET status=?, result=?, error=?, updated_at=CURRENT_TIMESTAMP WHERE id=?",
                (status, value, error, task_id),
            )
