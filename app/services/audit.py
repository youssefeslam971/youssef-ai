"""Append-only audit log.

Every decision the executor and the approval gate make is written here. There is
no update or delete path on purpose: the log is the record of what happened.

Writes are serialised and each row is chained to the row before it, so the log is
one straight line: a reader can tell that no row was inserted, removed or edited
after the fact.
"""

import contextlib
import hashlib
import json
import threading

from .. import config
from ..db import connect, database_id
from . import envelope
from .secrets import redact

MAX_DETAIL = 500


def _aad(action, actor, tool, task_id, step_id, approval_id) -> bytes:
    """Bind a sealed value to this database and to its own row's identity."""
    return f"{database_id()}|{action}|{actor}|{tool}|{task_id}|{step_id}|{approval_id}".encode("utf-8")
GENESIS = "genesis"

# One writer at a time inside this process; BEGIN IMMEDIATE keeps other
# processes out, so two writers can never chain to the same predecessor.
_WRITE_LOCK = threading.Lock()


class AuditChainError(Exception):
    """Raised when the log is not a valid chain, so a new row is refused."""


class WritesFrozen(Exception):
    """Raised when a write arrives while a redaction is in progress."""


class RecoveryRequired(Exception):
    """Raised when a redaction was left unresolved.

    An expired freeze never resumes writes on its own: the service stays in
    recovery until the erasure state has been checked and cleared.
    """


# The freeze has to hold across processes and connections, not only threads.
# Two mechanisms, each with its own job:
#   * an exclusive flock on a lock file, which is a real cross-process barrier;
#   * a single audit_freeze row, which is the visible state, carries the fence,
#     and survives a holder that dies before it can take the lock.
# An exclusive SQLite transaction is deliberately not used: it blocks the
# holder's own second connection too, and this code opens a connection per
# operation, so the holder would deadlock against itself.
_FREEZE = threading.Lock()
_freeze_depth = 0


def _now():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def _stamp(moment) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def _parse(text: str):
    from datetime import datetime

    return datetime.fromisoformat(text)


def lock_path() -> str:
    from pathlib import Path

    return config.AUDIT_LOCK_PATH or (str(config.DATABASE_PATH) + ".lock")


@contextlib.contextmanager
def _file_lock(exclusive: bool):
    """An OS-level lock on a file, held across processes."""
    import fcntl
    import os
    from pathlib import Path

    path = lock_path()
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise WritesFrozen("a redaction holds the audit lock") from None
    try:
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def freeze_row() -> dict | None:
    with connect() as c:
        row = c.execute("SELECT * FROM audit_freeze WHERE id=1").fetchone()
    return dict(row) if row else None


def _set_freeze(holder: str, fence: int, ttl: int) -> None:
    import os
    import socket

    now = _now()
    with connect() as c:
        c.execute("DELETE FROM audit_freeze WHERE id=1")
        c.execute(
            "INSERT INTO audit_freeze(id, holder, fence, pid, host, started_at, expires_at) VALUES (1,?,?,?,?,?,?)",
            (holder, fence, os.getpid(), socket.gethostname(), _stamp(now),
             _stamp(now + __import__("datetime").timedelta(seconds=ttl))),
        )


def _clear_freeze(fence: int) -> None:
    with connect() as c:
        c.execute("DELETE FROM audit_freeze WHERE id=1 AND fence=?", (fence,))


def _next_fence() -> int:
    row = freeze_row()
    previous = int(row["fence"]) if row else 0
    with connect() as c:
        meta = c.execute("SELECT value FROM meta WHERE key='audit_fence'").fetchone()
    stored = int(meta["value"]) if meta and meta["value"] else 0
    return max(previous, stored) + 1


def _store_fence(fence: int) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO meta(key, value) VALUES ('audit_fence', ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(fence),),
        )


class Freeze:
    """The handle a redaction holds while it runs."""

    def __init__(self, holder: str, fence: int):
        self.holder = holder
        self.fence = fence

    def renew(self) -> bool:
        """Extend the freeze, and report whether this holder still owns it."""
        ttl = max(1, int(config.AUDIT_FREEZE_TTL_SECONDS))
        expires = _stamp(_now() + __import__("datetime").timedelta(seconds=ttl))
        with connect() as c:
            cur = c.execute(
                "UPDATE audit_freeze SET expires_at=? WHERE id=1 AND fence=? AND holder=?",
                (expires, self.fence, self.holder),
            )
            return cur.rowcount == 1


@contextlib.contextmanager
def freeze_writes(holder: str = "maintenance"):
    """Stop audit writes, across processes, while a redaction is recorded."""
    global _freeze_depth
    with _FREEZE:
        _freeze_depth += 1
    try:
        with _file_lock(exclusive=True):
            fence = _next_fence()
            _store_fence(fence)
            _set_freeze(holder, fence, max(1, int(config.AUDIT_FREEZE_TTL_SECONDS)))
            handle = Freeze(holder, fence)
            try:
                yield handle
            finally:
                _clear_freeze(fence)
    finally:
        with _FREEZE:
            _freeze_depth -= 1


def recovery_pending() -> list[dict]:
    with connect() as c:
        rows = c.execute("SELECT * FROM audit_recovery WHERE cleared_at IS NULL ORDER BY id").fetchall()
    return [dict(row) for row in rows]


def require_recovery(reason: str, fence: int | None = None) -> None:
    with connect() as c:
        c.execute("INSERT INTO audit_recovery(reason, fence) VALUES (?, ?)", (reason, fence))


def clear_recovery() -> int:
    with connect() as c:
        cur = c.execute(
            "UPDATE audit_recovery SET cleared_at=? WHERE cleared_at IS NULL", (_stamp(_now()),)
        )
        return cur.rowcount


def _refuse_if_frozen() -> None:
    """Check the freeze state before a write. Never resumes on an expired freeze."""
    if recovery_pending():
        raise RecoveryRequired("a redaction is unresolved; run recovery before serving")
    row = freeze_row()
    if row is None:
        return
    if _parse(row["expires_at"]) > _now():
        raise WritesFrozen(f"a redaction is in progress (fence {row['fence']})")
    # The holder is gone and its freeze ran out. That is not permission to write:
    # record it, clear the row, and require recovery before anything is appended.
    fence = row["fence"]
    _clear_freeze(fence)
    require_recovery("the freeze expired while a redaction was unresolved", fence)
    try:
        from . import anchor

        anchor.record_transition(
            "freeze_expired",
            {"fence": fence, "holder": row["holder"], "pid": row["pid"], "started_at": row["started_at"]},
        )
    except Exception:  # noqa: BLE001 - the recovery marker is already written
        pass
    raise RecoveryRequired("a redaction froze the log and never finished; recovery is required")


def _check_tail(conn) -> None:
    """Refuse to append to a chain that is already broken.

    Adding a row to a broken chain would hide the break behind a new, valid link.
    """
    rows = conn.execute(
        "SELECT id, prev_hash, row_hash, actor, action, tool, task_id, step_id, "
        "approval_id, args_hash, decision, outcome, detail "
        "FROM audit_log ORDER BY id DESC LIMIT 2"
    ).fetchall()
    if not rows:
        return
    last = rows[0]
    if not last["row_hash"]:
        raise AuditChainError(f"audit row {last['id']} has no hash; refusing to append")
    expected = _row_hash(last["prev_hash"], last["actor"], last["action"], last["tool"], last["task_id"],
                         last["step_id"], last["approval_id"], last["args_hash"], last["decision"],
                         last["outcome"], last["detail"])
    if expected != last["row_hash"]:
        raise AuditChainError(f"audit row {last['id']} does not match its hash; refusing to append")
    if len(rows) > 1 and last["prev_hash"] != rows[1]["row_hash"]:
        raise AuditChainError(
            f"audit row {last['id']} does not follow row {rows[1]['id']}; refusing to append"
        )


def _row_hash(prev_hash, actor, action, tool, task_id, step_id, approval_id, args_hash, decision, outcome, detail) -> str:
    payload = json.dumps(
        [prev_hash, actor, action, tool, task_id, step_id, approval_id, args_hash, decision, outcome, detail],
        ensure_ascii=False,
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record(
    action: str,
    *,
    actor: str = "system",
    tool: str | None = None,
    task_id: int | None = None,
    step_id: int | None = None,
    approval_id: int | None = None,
    args_hash: str | None = None,
    decision: str | None = None,
    outcome: str | None = None,
    detail: str | None = None,
) -> int:
    text = redact((detail or "")[:MAX_DETAIL]) or None
    if text and config.AUDIT_ENCRYPTION:
        text = envelope.seal(text, _aad(action, actor, tool, task_id, step_id, approval_id))
    with _file_lock(exclusive=False):
        _refuse_if_frozen()
        return _append(
            action, actor, tool, task_id, step_id, approval_id, args_hash, decision, outcome, text
        )


def _append(action, actor, tool, task_id, step_id, approval_id, args_hash, decision, outcome, text) -> int:
    with _WRITE_LOCK:
        conn = connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            _check_tail(conn)
            last = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = (last["row_hash"] if last and last["row_hash"] else GENESIS)
            row_hash = _row_hash(
                prev_hash, actor, action, tool, task_id, step_id, approval_id, args_hash, decision, outcome, text
            )
            cur = conn.execute(
                "INSERT INTO audit_log(actor, action, tool, task_id, step_id, approval_id, args_hash, decision, outcome, detail, prev_hash, row_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (actor, action, tool, task_id, step_id, approval_id, args_hash, decision, outcome, text, prev_hash, row_hash),
            )
            row_id = cur.lastrowid
            conn.execute("COMMIT")
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001 - a failed rollback must not hide the error
                pass
            raise
        finally:
            conn.close()
    if config.AUDIT_ANCHOR_EVERY and row_id % config.AUDIT_ANCHOR_EVERY == 0:
        try:
            from . import anchor  # local import: anchor reads this module's table

            anchor.record_checkpoint()
        except Exception as exc:  # noqa: BLE001
            if config.ANCHOR_FAIL_CLOSED:
                # A checkpoint that cannot be written means the chain is no
                # longer anchored, so the write it belongs to does not stand.
                raise AuditChainError(f"the checkpoint could not be anchored: {exc}") from None
    return row_id


def backfill() -> int:
    """Give rows written before the chain existed their place in it.

    Only a leading run of rows without a hash is filled: those are the rows that
    predate the chain. A row without a hash that sits after a hashed row is not
    history, it is a hole — filling it would re-sign whatever was edited there,
    so it is left exactly as found and reported.
    """
    with _WRITE_LOCK:
        conn = connect()
        try:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
            if not rows:
                conn.execute("COMMIT")
                return 0
            hashed = [row["id"] for row in rows if row["row_hash"]]
            first_hashed_id = hashed[0] if hashed else None
            if first_hashed_id is not None:
                holes = [row["id"] for row in rows if not row["row_hash"] and row["id"] > first_hashed_id]
                if holes:
                    conn.execute("ROLLBACK")
                    return -1
            filled = 0
            prev = GENESIS
            for row in rows:
                if row["row_hash"]:
                    prev = row["row_hash"]
                    continue
                expected = _row_hash(
                    prev, row["actor"], row["action"], row["tool"], row["task_id"], row["step_id"],
                    row["approval_id"], row["args_hash"], row["decision"], row["outcome"], row["detail"],
                )
                conn.execute(
                    "UPDATE audit_log SET prev_hash=?, row_hash=? WHERE id=?",
                    (prev, expected, row["id"]),
                )
                prev = expected
                filled += 1
            conn.execute("COMMIT")
            return filled
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:  # noqa: BLE001
                pass
            raise
        finally:
            conn.close()


def list_entries(limit: int = 50, tool: str | None = None, decision: str | None = None) -> list[dict]:
    query = "SELECT * FROM audit_log"
    clauses = []
    params: list = []
    if tool:
        clauses.append("tool=?")
        params.append(tool)
    if decision:
        clauses.append("decision=?")
        params.append(decision)
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY id DESC LIMIT ?"
    params.append(max(1, min(int(limit), 500)))
    with connect() as c:
        rows = c.execute(query, params).fetchall()
    entries = []
    for row in rows:
        entry = dict(row)
        entry["erased"] = False
        if envelope.is_sealed(entry.get("detail")):
            try:
                entry["detail"] = envelope.open_sealed(
                    entry["detail"],
                    _aad(entry["action"], entry["actor"], entry["tool"], entry["task_id"],
                         entry["step_id"], entry["approval_id"]),
                )
            except Exception:  # noqa: BLE001 - a destroyed key is a normal state
                entry["detail"] = None
                entry["erased"] = True
        entries.append(entry)
    return entries


def verify_chain(limit: int | None = None):
    """Recompute the whole chain and require it to be one straight line.

    Every row must hash to its stored value and must name the hash of the row
    immediately before it. A fork, an insertion, a deletion or an edit all break
    one of those two rules.
    """
    with connect() as c:
        if limit is None:
            rows = c.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
        else:
            rows = c.execute("SELECT * FROM audit_log ORDER BY id ASC LIMIT ?", (int(limit),)).fetchall()
    prev = GENESIS
    previous_id = None
    for row in rows:
        if not row["row_hash"]:
            return False, f"audit row {row['id']} has no hash"
        expected = _row_hash(
            prev, row["actor"], row["action"], row["tool"], row["task_id"], row["step_id"],
            row["approval_id"], row["args_hash"], row["decision"], row["outcome"], row["detail"],
        )
        if row["row_hash"] != expected:
            return False, f"audit row {row['id']} does not match its own hash"
        if row["prev_hash"] != prev:
            return False, f"audit row {row['id']} does not follow row {previous_id}"
        prev = row["row_hash"]
        previous_id = row["id"]
    return True, f"{len(rows)} audit rows verified"


def count() -> int:
    with connect() as c:
        return c.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
