import sqlite3
from pathlib import Path
from .config import DATABASE_PATH

AGENT_SCHEMA = '''
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    goal TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'planning',
    plan TEXT NOT NULL DEFAULT '[]',
    result TEXT,
    error TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS task_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL,
    step_index INTEGER NOT NULL,
    action TEXT NOT NULL,
    tool TEXT,
    args TEXT NOT NULL DEFAULT '{}',
    description TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    output TEXT,
    error TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(task_id) REFERENCES tasks(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT,
    action TEXT NOT NULL,
    tool TEXT,
    task_id INTEGER,
    step_id INTEGER,
    approval_id INTEGER,
    args_hash TEXT,
    decision TEXT,
    outcome TEXT,
    detail TEXT,
    prev_hash TEXT,
    row_hash TEXT
);
CREATE TABLE IF NOT EXISTS audit_freeze (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    holder TEXT NOT NULL,
    fence INTEGER NOT NULL,
    pid INTEGER,
    host TEXT,
    started_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_recovery (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reason TEXT NOT NULL,
    fence INTEGER,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    cleared_at TEXT
);
CREATE TABLE IF NOT EXISTS audit_key_tombstones (
    key_id TEXT PRIMARY KEY,
    reason TEXT,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS task_leases (
    task_id INTEGER PRIMARY KEY,
    owner TEXT NOT NULL,
    fencing_token INTEGER NOT NULL DEFAULT 1,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_redactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL,
    old_row_hash TEXT,
    old_detail_hash TEXT,
    new_detail_hash TEXT,
    reason TEXT,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS executions (
    approval_id INTEGER PRIMARY KEY,
    tool TEXT NOT NULL,
    args_hash TEXT,
    status TEXT NOT NULL DEFAULT 'started',
    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER,
    step_id INTEGER,
    tool TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '{}',
    reason TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    decided_by TEXT,
    note TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_at TEXT
);
'''


def connect():
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def _ensure_column(conn, table: str, column: str, ddl: str) -> None:
    """Add a column only when it is missing, so existing databases keep working."""
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {ddl}")


def ensure_database_id() -> str:
    """A stable identity for this database.

    A file path changes when the database is moved or copied, so it cannot name
    an anchor's owner. A value written once inside the database does.
    """
    import uuid

    with connect() as c:
        row = c.execute("SELECT value FROM meta WHERE key='database_id'").fetchone()
        if row:
            return row["value"]
        value = uuid.uuid4().hex
        c.execute("INSERT INTO meta(key, value) VALUES ('database_id', ?)", (value,))
        return value


def database_id() -> str:
    with connect() as c:
        row = c.execute("SELECT value FROM meta WHERE key='database_id'").fetchone()
    return row["value"] if row else ""


def _backfill_approval_hashes() -> int:
    """Give approvals written before the fingerprint existed their real hash.

    Without this an old approval looks approved but can never be consumed,
    because its stored fingerprint is empty and the claim compares it with a
    freshly computed one. The hash is computed from the approval's own stored
    tool and arguments, so an old approval still authorises exactly what it was
    granted for — and nothing else.
    """
    import json

    from .agent.approvals import args_hash  # local import: approvals reads this module

    fixed = 0
    with connect() as c:
        rows = c.execute("SELECT id, tool, args FROM approvals WHERE args_hash IS NULL OR args_hash=''").fetchall()
        for row in rows:
            try:
                stored = json.loads(row["args"] or "{}")
            except (TypeError, ValueError):
                continue  # unreadable arguments stay refused
            c.execute("UPDATE approvals SET args_hash=? WHERE id=?", (args_hash(row["tool"], stored), row["id"]))
            fixed += 1
    return fixed


def init_db():
    with connect() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL DEFAULT 'محادثة جديدة',
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            conversation_id INTEGER NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(conversation_id) REFERENCES conversations(id)
        );
        CREATE TABLE IF NOT EXISTS memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            content TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        ''')
        # Phase 2 tables. Additive only: the Phase 1 tables above are untouched.
        c.executescript(AGENT_SCHEMA)
        _ensure_column(c, "memories", "kind", "kind TEXT NOT NULL DEFAULT 'note'")
        _ensure_column(c, "memories", "tags", "tags TEXT NOT NULL DEFAULT ''")
        # Phase 2.5: approvals are bound to exact arguments and are single use.
        _ensure_column(c, "approvals", "args_hash", "args_hash TEXT NOT NULL DEFAULT ''")
        _ensure_column(c, "approvals", "consumed_at", "consumed_at TEXT")
        # Phase 2.5: the audit log is a hash chain, so edits are detectable.
        _ensure_column(c, "audit_log", "prev_hash", "prev_hash TEXT")
        _ensure_column(c, "audit_log", "row_hash", "row_hash TEXT")
    # Rows written before the chain existed get their place in it, once. A row
    # that already has a hash is never rewritten.
    from .services import audit  # local import: audit reads this module

    audit.backfill()
    _backfill_approval_hashes()
    ensure_database_id()
    from .agent import recovery  # local import: recovery reads these tables

    recovery.reconcile()
