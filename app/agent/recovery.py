"""What to do with work that a crash left half-done.

A crash can leave two kinds of doubt: a step that was running when the process
died, and an execution whose tool may or may not have finished. Neither is
retried automatically. Retrying a side effect that already happened is worse
than stopping and asking a person, so the state is marked and the task is left
for a human decision.
"""

from ..db import connect
from ..services import audit
from . import leases


def reconcile() -> dict:
    """Mark unfinished steps and executions as unresolved, once, at startup."""
    held = leases.live_task_ids()
    with connect() as c:
        steps = [
            step
            for step in c.execute("SELECT id, task_id FROM task_steps WHERE status='running'").fetchall()
            if step["task_id"] not in held
        ]
        for step in steps:
            c.execute(
                "UPDATE task_steps SET status='interrupted', "
                "error='the process stopped while this step was running', "
                "updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='running'",
                (step["id"],),
            )
            c.execute(
                "UPDATE tasks SET status='interrupted', error='a step was still running when the process stopped', "
                "updated_at=CURRENT_TIMESTAMP WHERE id=? AND status IN ('running','awaiting_approval')",
                (step["task_id"],),
            )
        executions = c.execute("SELECT approval_id FROM executions WHERE status='started'").fetchall()
        for execution in executions:
            c.execute(
                "UPDATE executions SET status='unresolved', finished_at=CURRENT_TIMESTAMP "
                "WHERE approval_id=? AND status='started'",
                (execution["approval_id"],),
            )
    if steps:
        audit.record(
            "recovery.reconcile",
            actor="system",
            decision="interrupted",
            outcome="unresolved",
            detail=f"{len(steps)} step(s) were still running when the process stopped",
        )
    return {"steps": len(steps), "executions": len(executions)}
