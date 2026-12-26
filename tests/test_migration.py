"""A Phase 1 database must keep its data when Phase 2/2.5 starts on top of it."""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

OLD_SCHEMA = """
CREATE TABLE conversations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT 'محادثة جديدة',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(conversation_id) REFERENCES conversations(id)
);
CREATE TABLE memories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

CHILD = '''
import os, sqlite3, sys

db = os.environ["DATABASE_PATH"]
conn = sqlite3.connect(db)
conn.executescript(os.environ["OLD_SCHEMA"])
conn.execute("INSERT INTO conversations (title) VALUES ('محادثة قديمة')")
conn.execute("INSERT INTO messages (conversation_id, role, content) VALUES (1, 'user', 'رسالة قديمة')")
conn.execute("INSERT INTO memories (content) VALUES ('ذكرى قديمة')")
conn.commit()
conn.close()

sys.path.insert(0, os.environ["ROOT"])
from app.db import connect, init_db

init_db()

c = connect()
tables = {row[0] for row in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
for needed in ("tasks", "task_steps", "approvals", "audit_log", "conversations", "messages", "memories"):
    assert needed in tables, (needed, sorted(tables))

assert c.execute("SELECT count(*) FROM conversations").fetchone()[0] == 1
assert c.execute("SELECT title FROM conversations").fetchone()[0] == "محادثة قديمة"
assert c.execute("SELECT content FROM messages").fetchone()[0] == "رسالة قديمة"
assert c.execute("SELECT content FROM memories").fetchone()[0] == "ذكرى قديمة"

columns = {row[1] for row in c.execute("PRAGMA table_info(memories)")}
assert {"kind", "tags"} <= columns, sorted(columns)

from fastapi.testclient import TestClient
from app.main import app

with TestClient(app) as client:
    listed = client.get("/api/conversations")
    assert listed.status_code == 200, listed.text
    body = listed.json()
    items = body if isinstance(body, list) else body.get("conversations", [])
    assert any(item["title"] == "محادثة قديمة" for item in items), listed.text

    memories = client.get("/api/memories")
    assert memories.status_code == 200, memories.text
    body = memories.json()
    items = body if isinstance(body, list) else body.get("memories", [])
    assert any("ذكرى قديمة" in str(item) for item in items), memories.text

    created = client.post("/api/memories", json={"content": "ذكرى بعد الترقية"})
    assert created.status_code == 200, created.text

print("MIGRATION_OK")
'''


def test_phase1_data_survives_the_phase2_migration():
    tmp = tempfile.mkdtemp(prefix="yai-migrate-")
    db_path = str(Path(tmp) / "phase1.db")
    script_path = Path(tmp) / "child.py"
    script_path.write_text(CHILD, encoding="utf-8")

    env = dict(os.environ)
    env.update(
        {
            "DATABASE_PATH": db_path,
            "OLD_SCHEMA": OLD_SCHEMA,
            "ROOT": str(ROOT),
            "AI_PROVIDER": "mock",
            "WORKSPACE_DIR": str(Path(tmp) / "workspace"),
        }
    )
    result = subprocess.run(
        [sys.executable, str(script_path)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    assert "MIGRATION_OK" in result.stdout
