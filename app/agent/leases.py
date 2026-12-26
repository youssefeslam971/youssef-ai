"""Who is allowed to work on a task right now.

Two workers can pick up the same task (a second process, a retry after a slow
start). Without ownership they can both run the same step. A lease names one
owner for a window of time and carries a fencing token that goes up every time
ownership changes, so a worker that lost its lease cannot keep writing: its
token no longer matches.
"""

from datetime import datetime, timedelta, timezone

from .. import config
from ..db import connect


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def acquire(task_id: int, owner: str, ttl_seconds: int | None = None):
    """Take the lease for a task, or return None if a live one exists."""
    ttl = max(5, int(ttl_seconds or config.LEASE_TTL_SECONDS))
    expires = _stamp(_now() + timedelta(seconds=ttl))
    with connect() as c:
        row = c.execute("SELECT * FROM task_leases WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            c.execute(
                "INSERT INTO task_leases(task_id, owner, fencing_token, expires_at) VALUES (?, ?, 1, ?)",
                (task_id, owner, expires),
            )
            token = 1
        elif row["expires_at"] <= _stamp(_now()):
            token = int(row["fencing_token"]) + 1
            c.execute(
                "UPDATE task_leases SET owner=?, fencing_token=?, expires_at=?, updated_at=CURRENT_TIMESTAMP "
                "WHERE task_id=? AND fencing_token=?",
                (owner, token, expires, task_id, row["fencing_token"]),
            )
        else:
            return None
    return {"task_id": task_id, "owner": owner, "token": token, "expires_at": expires}


def renew(task_id: int, owner: str, token: int, ttl_seconds: int | None = None) -> bool:
    ttl = max(5, int(ttl_seconds or config.LEASE_TTL_SECONDS))
    expires = _stamp(_now() + timedelta(seconds=ttl))
    with connect() as c:
        cur = c.execute(
            "UPDATE task_leases SET expires_at=?, updated_at=CURRENT_TIMESTAMP "
            "WHERE task_id=? AND owner=? AND fencing_token=? AND expires_at > ?",
            (expires, task_id, owner, int(token), _stamp(_now())),
        )
        return cur.rowcount == 1


def owns(task_id: int, owner: str, token: int) -> bool:
    """True only for the live owner holding the current fencing token."""
    with connect() as c:
        row = c.execute(
            "SELECT owner, fencing_token, expires_at FROM task_leases WHERE task_id=?", (task_id,)
        ).fetchone()
    if row is None:
        return False
    return (
        row["owner"] == owner
        and int(row["fencing_token"]) == int(token)
        and row["expires_at"] > _stamp(_now())
    )


def release(task_id: int, owner: str, token: int) -> bool:
    """Give the lease up without losing the fencing token.

    The row stays with its token and an expiry in the past, so the next owner
    gets a higher token. Deleting it would let the counter restart at 1 and a
    stale worker could match it again.
    """
    with connect() as c:
        cur = c.execute(
            "UPDATE task_leases SET expires_at='2000-01-01 00:00:00', updated_at=CURRENT_TIMESTAMP "
            "WHERE task_id=? AND owner=? AND fencing_token=?",
            (task_id, owner, int(token)),
        )
        return cur.rowcount == 1


def current(task_id: int):
    with connect() as c:
        row = c.execute("SELECT * FROM task_leases WHERE task_id=?", (task_id,)).fetchone()
    return dict(row) if row else None


def live_task_ids() -> set[int]:
    with connect() as c:
        rows = c.execute("SELECT task_id FROM task_leases WHERE expires_at > ?", (_stamp(_now()),)).fetchall()
    return {row["task_id"] for row in rows}
