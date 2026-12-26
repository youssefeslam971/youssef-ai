"""The human approval gate.

A tool marked "confirm" never runs on its own. The executor writes a pending
approval, and nothing happens until a person approves it. An approval:

* is bound to one tool and one exact set of arguments (their hash),
* is single use (consuming it flips the row atomically, so a replay or a race
  finds nothing to consume),
* expires after APPROVAL_TTL_HOURS.

The gate is enforced inside the executor, not in the API layer, so calling a
tool endpoint directly does not bypass it.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone

from .. import config
from ..db import connect
from ..services import audit

PENDING = "pending"
APPROVED = "approved"
REJECTED = "rejected"
EXPIRED = "expired"
CONSUMED = "consumed"
_DECISIONS = (APPROVED, REJECTED)


class ApprovalError(Exception):
    """Raised when an approval cannot authorise the requested operation."""


def args_hash(tool: str, args: dict) -> str:
    """Stable fingerprint of a tool call. Changing any argument changes the hash."""
    payload = json.dumps(
        {"tool": tool or "", "args": args or {}},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _parse_time(value: str):
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _decorate(row):
    if row is None:
        return None
    data = dict(row)
    raw = data.get("args")
    try:
        data["args"] = json.loads(raw) if raw else {}
    except (TypeError, json.JSONDecodeError):
        data["args"] = {}
    created = _parse_time(data.get("created_at") or "")
    expired = False
    # An approval ages from the moment it was requested: a request approved days
    # ago is still expired, not a standing permission.
    if data.get("status") in (PENDING, APPROVED) and created is not None:
        expired = datetime.now(timezone.utc) - created > timedelta(hours=config.APPROVAL_TTL_HOURS)
    data["expired"] = expired
    data["used"] = bool(data.get("consumed_at"))
    return data


def create(task_id, step_id, tool, args, reason: str = "", requested_by: str = "agent"):
    fingerprint = args_hash(tool, args)
    with connect() as c:
        cur = c.execute(
            "INSERT INTO approvals(task_id, step_id, tool, args, args_hash, reason, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (task_id, step_id, tool, json.dumps(args or {}, ensure_ascii=False), fingerprint, reason or "", PENDING),
        )
        approval_id = cur.lastrowid
    audit.record(
        "approval.create",
        actor=requested_by,
        tool=tool,
        task_id=task_id,
        step_id=step_id,
        approval_id=approval_id,
        args_hash=fingerprint,
        decision=PENDING,
        outcome="requested",
        detail=reason,
    )
    return get(approval_id)


def get(approval_id):
    with connect() as c:
        row = c.execute("SELECT * FROM approvals WHERE id=?", (approval_id,)).fetchone()
    return _decorate(row)


def for_step(step_id):
    if step_id is None:
        return None
    with connect() as c:
        row = c.execute(
            "SELECT * FROM approvals WHERE step_id=? ORDER BY id DESC LIMIT 1", (step_id,)
        ).fetchone()
    return _decorate(row)


def list_all(status: str | None = None, limit: int = 50):
    query = "SELECT * FROM approvals"
    params: list = []
    if status:
        query += " WHERE status=?"
        params.append(status)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))
    with connect() as c:
        rows = c.execute(query, params).fetchall()
    return [_decorate(row) for row in rows]


def pending_for_task(task_id):
    with connect() as c:
        row = c.execute(
            "SELECT * FROM approvals WHERE task_id=? AND status=? ORDER BY id DESC LIMIT 1",
            (task_id, PENDING),
        ).fetchone()
    return _decorate(row)


def decide(approval_id, status: str, decided_by: str = "user", note: str = ""):
    """Approve or reject a pending approval. Returns the approval afterwards."""
    if status not in _DECISIONS:
        raise ValueError(f"status must be one of {_DECISIONS}")
    current = get(approval_id)
    if current is None:
        return None
    if current["status"] != PENDING:
        return current
    with connect() as c:
        cur = c.execute(
            "UPDATE approvals SET status=?, decided_by=?, note=?, decided_at=CURRENT_TIMESTAMP "
            "WHERE id=? AND status=?",
            (status, decided_by or "user", note or "", approval_id, PENDING),
        )
        won = cur.rowcount
    if won != 1:
        # Another decision (approve or reject) got there first, so do not log a
        # decision that did not happen.
        return get(approval_id)
    updated = get(approval_id)
    audit.record(
        "approval.decide",
        actor=decided_by or "user",
        tool=current["tool"],
        task_id=current["task_id"],
        step_id=current["step_id"],
        approval_id=approval_id,
        args_hash=current.get("args_hash"),
        decision=status,
        outcome="recorded",
        detail=note,
    )
    return updated


def consume(approval_id, tool: str, args: dict, task_id=None, step_id=None, claim_execution: bool = False):
    """Atomically spend an approval for exactly this tool call.

    Raises ApprovalError when the approval is missing, not approved, already
    used, expired, or was granted for a different tool or different arguments.
    Every refusal is audited, so the log shows one winner and why the others lost.
    """
    approval = get(approval_id)
    expected = args_hash(tool, args)

    def refuse(message: str):
        audit.record(
            "approval.consume",
            actor="executor",
            tool=tool,
            task_id=(approval or {}).get("task_id"),
            step_id=(approval or {}).get("step_id"),
            approval_id=approval_id,
            args_hash=expected,
            decision="deny",
            outcome="refused",
            detail=message,
        )
        raise ApprovalError(message)

    if approval is None:
        refuse("approval not found")
    if approval.get("used") or approval["status"] == CONSUMED:
        refuse("approval was already used")
    if approval["status"] != APPROVED:
        refuse(f"approval is {approval['status']}, not approved")
    if approval["expired"]:
        refuse("approval expired")
    if approval["tool"] != tool:
        refuse("approval is for a different tool")
    if approval.get("args_hash") != expected:
        refuse("approval is for different arguments")
    # Strict binding: the caller must name exactly the task and step the
    # approval was granted for. A caller that leaves them out does not match an
    # approval that has them, and vice versa.
    if approval.get("task_id") != task_id:
        refuse("approval belongs to a different task")
    if approval.get("step_id") != step_id:
        refuse("approval belongs to a different step")

    try:
        with connect() as c:
            # Expiry is part of the claim, so an approval cannot expire between
            # the check above and this update.
            cur = c.execute(
                "UPDATE approvals SET status=?, consumed_at=CURRENT_TIMESTAMP "
                "WHERE id=? AND status=? AND consumed_at IS NULL "
                "AND created_at > datetime('now', ?)",
                (CONSUMED, approval_id, APPROVED, f"-{config.APPROVAL_TTL_HOURS} hours"),
            )
            claimed = cur.rowcount
            if claimed == 1 and claim_execution:
                # Same transaction as the claim: either the approval is spent and
                # its execution has started, or neither happened. A duplicate
                # execution row rolls the claim back instead of burning the
                # approval.
                c.execute(
                    "INSERT INTO executions(approval_id, tool, args_hash, status) VALUES (?, ?, ?, 'started')",
                    (approval_id, tool, expected),
                )
    except sqlite3.IntegrityError:
        raise ApprovalError("this approval was already used to run the tool once") from None
    except sqlite3.Error as exc:
        # A locked database under contention is a refusal, never a retry loop.
        refuse(f"approval could not be claimed: {exc}")
        return None

    if claimed != 1:
        refuse("approval was already used")

    audit.record(
        "approval.consume",
        actor="executor",
        tool=tool,
        task_id=approval["task_id"],
        step_id=approval["step_id"],
        approval_id=approval_id,
        args_hash=expected,
        decision=CONSUMED,
        outcome="consumed",
    )
    return get(approval_id)


def expire_stale():
    """Mark pending approvals older than the TTL as expired. Returns the count."""
    count = 0
    for approval in list_all(status=PENDING, limit=500):
        if approval["expired"]:
            with connect() as c:
                c.execute(
                    "UPDATE approvals SET status=?, decided_at=CURRENT_TIMESTAMP WHERE id=? AND status=?",
                    (EXPIRED, approval["id"], PENDING),
                )
            audit.record(
                "approval.expire",
                actor="system",
                tool=approval["tool"],
                task_id=approval["task_id"],
                step_id=approval["step_id"],
                approval_id=approval["id"],
                decision=EXPIRED,
                outcome="expired",
            )
            count += 1
    return count
