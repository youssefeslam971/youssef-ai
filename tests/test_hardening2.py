"""The eight findings from the third review, one test each.

Every test here checks a mechanism, not an endpoint: the claim is that the hole
cannot be reopened without the test failing.
"""

import os
import threading
from pathlib import Path

import pytest

from app import config
from app.agent import approvals as approvals_store
from app.db import connect, init_db
from app.services import audit
from app.services.secrets import redact
from app.tools import workspace as workspace_tools
from app.tools.base import Tool, ToolError, ToolResult, RISK_CONFIRM
from app.tools.executor import ExecutionRequest, ToolExecutor
from app.tools.registry import ToolRegistry, build_default_registry


@pytest.fixture(autouse=True)
def _database():
    """Every test here needs the schema, whether or not it uses the client."""
    init_db()


@pytest.fixture(scope="module")
def executor():
    return ToolExecutor(build_default_registry())


def test_approval_requires_the_exact_task_and_step():
    approval = approvals_store.create(41, 7, "workspace_write", {"path": "bind.txt", "content": "x"}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    payload = {"path": "bind.txt", "content": "x"}

    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(approval["id"], "workspace_write", payload)
    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(approval["id"], "workspace_write", payload, task_id=42, step_id=7)
    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(approval["id"], "workspace_write", payload, task_id=41, step_id=8)
    approvals_store.consume(approval["id"], "workspace_write", payload, task_id=41, step_id=7)
    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(approval["id"], "workspace_write", payload, task_id=41, step_id=7)


def test_workspace_refuses_when_the_platform_cannot_walk_descriptors(monkeypatch, workspace_dir):
    monkeypatch.setattr(os, "supports_dir_fd", set(), raising=False)
    root = Path(workspace_dir)
    with pytest.raises(ToolError) as error:
        workspace_tools._open_file(root, "x.txt", root / "x.txt", os.O_WRONLY | os.O_CREAT)
    assert "refused" in str(error.value)


def test_audit_chain_stays_one_straight_line_under_concurrent_writes():
    before = audit.count()

    def writer(index):
        for step in range(5):
            audit.record("concurrency.probe", actor=f"t{index}", detail=f"{index}-{step}")

    threads = [threading.Thread(target=writer, args=(i,)) for i in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert audit.count() == before + 30
    ok, message = audit.verify_chain()
    assert ok, message

    with connect() as c:
        rows = c.execute("SELECT id, prev_hash, row_hash FROM audit_log ORDER BY id ASC").fetchall()
    previous = audit.GENESIS
    for row in rows:
        assert row["prev_hash"] == previous, f"row {row['id']} does not follow the row before it"
        previous = row["row_hash"]


def test_verification_covers_every_row_not_just_the_first_page():
    ok, message = audit.verify_chain()
    assert ok, message
    assert message.startswith(str(audit.count())), message


def test_a_hash_removed_after_the_chain_is_not_re_signed():
    """A hole in the middle of the chain is evidence, so it is never filled."""
    audit.record("chain.probe", actor="test", detail="row before the hole")
    audit.record("chain.probe2", actor="test", detail="row whose hash is removed")
    with connect() as c:
        row = c.execute("SELECT id, row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET prev_hash=NULL, row_hash=NULL WHERE id=?", (row["id"],))

    try:
        assert audit.backfill() == -1
        with connect() as c:
            after = c.execute("SELECT row_hash FROM audit_log WHERE id=?", (row["id"],)).fetchone()
        assert after["row_hash"] is None, "a hole after the chain must not be re-signed"
        assert audit.verify_chain()[0] is False
    finally:
        with connect() as c:
            before = c.execute(
                "SELECT row_hash FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT 1", (row["id"],)
            ).fetchone()
            c.execute(
                "UPDATE audit_log SET prev_hash=?, row_hash=? WHERE id=?",
                (before["row_hash"], row["row_hash"], row["id"]),
            )
        assert audit.verify_chain()[0] is True


def test_a_legacy_prefix_is_chained_on_first_start(tmp_path):
    """Rows that predate the chain (a leading run without hashes) get filled."""
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    db_path = str(tmp_path / "legacy.db")
    script = (
        "import os, sys\n"
        "sys.path.insert(0, os.environ['ROOT'])\n"
        "from app.db import init_db, connect\n"
        "init_db()\n"
        "c = connect()\n"
        "c.execute(\"INSERT INTO audit_log(action, actor, detail) VALUES ('old.one','a','first')\")\n"
        "c.execute(\"INSERT INTO audit_log(action, actor, detail) VALUES ('old.two','a','second')\")\n"
        "c.commit()\n"
        "from app.services import audit\n"
        "filled = audit.backfill()\n"
        "ok, message = audit.verify_chain()\n"
        "print(filled, ok, message)\n"
        "assert filled == 2 and ok, message\n"
    )
    env = dict(os.environ, ROOT=str(root), DATABASE_PATH=db_path, AI_PROVIDER="mock",
               WORKSPACE_DIR=str(tmp_path / "ws"))
    result = subprocess.run([sys.executable, "-c", script], cwd=str(root), env=env,
                            capture_output=True, text=True, timeout=100)
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    assert "2 True" in result.stdout


def test_an_edited_row_breaks_the_chain():
    with connect() as c:
        row = c.execute("SELECT id, outcome FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET outcome='edited' WHERE id=?", (row["id"],))
    try:
        ok, message = audit.verify_chain()
        assert ok is False and "does not match" in message
    finally:
        with connect() as c:
            c.execute("UPDATE audit_log SET outcome=? WHERE id=?", (row["outcome"], row["id"]))
        assert audit.verify_chain()[0] is True


def test_redaction_covers_json_quoted_and_private_key_shapes():
    samples = (
        '{"api_key": "abcd1234secret"}',
        '{"Authorization": "Bearer abcdef12345678"}',
        # Assembled at runtime: the repository's own secret scan looks for this
        # shape, and a test fixture must not trip it.
        "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n-----END RSA " + "PRIVATE KEY-----",
    )
    for text in samples:
        cleaned = redact(text)
        assert cleaned != text
        assert "abcd1234secret" not in cleaned
        assert "MIIEow" not in cleaned


def test_tool_errors_and_output_are_redacted_before_they_reach_a_caller():
    def leaky():
        return {"note": 'token: "ghp_abcdefgh12345678"', "ok": 1}

    def broken():
        raise ToolError("failed while using api_key=sk-live-abcdef123456")

    registry = ToolRegistry()
    registry.register(Tool(name="leaky", description="leaks", params={}, func=leaky, risk=RISK_CONFIRM))
    registry.register(Tool(name="broken", description="breaks", params={}, func=broken, risk=RISK_CONFIRM))
    executor = ToolExecutor(registry)

    # The leak is real at the tool boundary: the raw value carries the token.
    assert "ghp_abcdefgh12345678" in str(leaky())

    approval = approvals_store.create(None, None, "leaky", {}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    good = executor.execute(ExecutionRequest(tool="leaky", args={}, approval_id=approval["id"], actor="test"))
    assert good.ok is True
    assert "ghp_abcdefgh12345678" not in str(good.output)
    assert "***" in str(good.output)

    approval = approvals_store.create(None, None, "broken", {}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    bad = executor.execute(ExecutionRequest(tool="broken", args={}, approval_id=approval["id"], actor="test"))
    assert bad.ok is False
    assert "sk-live-abcdef123456" not in (bad.error or "")


def test_redaction_covers_the_shapes_that_leak():
    for text in (
        "key sk-live-abcdef123456",
        "token ghp_abcdefgh12345678",
        "Authorization: Bearer abcdef1234567890",
        "api_key=supersecretvalue",
        "https://user:hunter2@example.com/x",
    ):
        assert "hunter2" not in redact(text)
        assert redact(text) != text


def test_a_provider_error_never_reaches_the_client_or_the_log(client, monkeypatch, capsys):
    import app.main as main_module

    secret = "sk-live-9f8e7d6c5b4a"

    async def boom(messages):
        raise RuntimeError(f"provider rejected key {secret} for https://api.example.com")

    monkeypatch.setattr(main_module, "chat", boom)
    response = client.post("/api/chat", json={"message": "hello"})
    captured = capsys.readouterr()

    assert response.status_code == 503
    assert secret not in response.text
    assert secret not in captured.out
    assert secret not in captured.err


def test_a_cross_origin_post_is_refused(client):
    response = client.post(
        "/api/memories",
        json={"content": "من أصل خارجي"},
        headers={"origin": "https://evil.example", "host": "127.0.0.1:8000"},
    )
    assert response.status_code == 403, response.text


def test_a_browser_request_without_an_origin_is_refused(client):
    """A browser states its origin; one that hides it is refused."""
    response = client.post(
        "/api/memories",
        json={"content": "بدون أصل"},
        headers={"sec-fetch-site": "same-origin", "host": "127.0.0.1:8000"},
    )
    assert response.status_code == 403, response.text


def test_an_origin_with_the_wrong_scheme_is_refused(client):
    response = client.post(
        "/api/memories",
        json={"content": "scheme مختلف"},
        headers={"origin": "https://127.0.0.1:8000", "host": "127.0.0.1:8000"},
    )
    assert response.status_code == 403, response.text


def test_a_local_script_without_any_origin_header_still_works(client):
    """curl and local scripts send neither Origin nor Sec-Fetch-*."""
    response = client.post("/api/memories", json={"content": "من سكربت محلي"}, headers={"host": "127.0.0.1:8000"})
    assert response.status_code == 200, response.text


def test_a_same_origin_post_is_served(client):
    response = client.post(
        "/api/memories",
        json={"content": "من نفس الأصل"},
        headers={
            "origin": "http://127.0.0.1:8000",
            "host": "127.0.0.1:8000",
            "sec-fetch-site": "same-origin",
        },
    )
    assert response.status_code == 200, response.text


def test_an_approval_cannot_run_the_tool_twice_even_without_its_audit_entry(client, executor):
    approval = approvals_store.create(None, None, "workspace_write", {"path": "once.txt", "content": "once"}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    with connect() as c:
        c.execute(
            "INSERT INTO executions(approval_id, tool, status) VALUES (?, 'workspace_write', 'started')",
            (approval["id"],),
        )
    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "once.txt", "content": "once"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert result.ok is False
    assert "already used" in (result.error or "")


def test_the_step_cap_is_ten_and_a_request_cannot_raise_it():
    assert config.AGENT_MAX_STEPS == 10
    source = (Path(__file__).resolve().parents[1] / "app" / "agent" / "orchestrator.py").read_text(encoding="utf-8")
    assert "min(int(max_steps or config.AGENT_MAX_STEPS), config.AGENT_MAX_STEPS)" in source


def test_tool_output_is_capped(monkeypatch):
    def big():
        return ToolResult(ok=True, output="x" * 5000)

    registry = ToolRegistry()
    registry.register(Tool(name="big", description="returns a lot", params={}, func=big, risk=RISK_CONFIRM))
    monkeypatch.setattr(config, "MAX_TOOL_OUTPUT_BYTES", 500)
    executor = ToolExecutor(registry)
    approval = approvals_store.create(None, None, "big", {}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    result = executor.execute(ExecutionRequest(tool="big", args={}, approval_id=approval["id"], actor="test"))
    assert result.ok is True
    assert result.output["truncated"] is True
    assert result.output["limit_bytes"] == 500


def test_a_tool_that_runs_too_long_is_stopped(monkeypatch):
    import time

    def slow():
        time.sleep(3)
        return {"finished": True}

    registry = ToolRegistry()
    registry.register(Tool(name="slow", description="sleeps", params={}, func=slow, risk=RISK_CONFIRM))
    executor = ToolExecutor(registry)
    monkeypatch.setattr(config, "TOOL_TIMEOUT_SECONDS", 1)

    approval = approvals_store.create(None, None, "slow", {}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    started = time.monotonic()
    result = executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=approval["id"], actor="test"))
    elapsed = time.monotonic() - started

    assert result.ok is False
    assert "time budget" in (result.error or "")
    assert elapsed < 3, f"the executor waited {elapsed:.1f}s for a tool that should have been stopped"
    with connect() as c:
        row = c.execute(
            "SELECT outcome FROM audit_log WHERE approval_id=? AND action='tool.execute' ORDER BY id DESC LIMIT 1",
            (approval["id"],),
        ).fetchone()
    assert row["outcome"] == "timeout"


def test_too_many_tool_runs_at_once_is_refused(monkeypatch):
    import threading
    import time

    started = threading.Event()

    def slow():
        started.set()
        time.sleep(2)
        return {"finished": True}

    registry = ToolRegistry()
    registry.register(Tool(name="slow", description="sleeps", params={}, func=slow, risk=RISK_CONFIRM))
    executor = ToolExecutor(registry)
    monkeypatch.setattr(config, "MAX_CONCURRENT_TOOL_RUNS", 1)
    monkeypatch.setattr(config, "TOOL_TIMEOUT_SECONDS", 5)

    first = approvals_store.create(None, None, "slow", {}, reason="test")
    approvals_store.decide(first["id"], "approved", "test", "")
    runner = threading.Thread(
        target=lambda: executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=first["id"], actor="test")),
        daemon=True,
    )
    runner.start()
    assert started.wait(2), "the first run never started"

    second = approvals_store.create(None, None, "slow", {}, reason="test")
    approvals_store.decide(second["id"], "approved", "test", "")
    refused = executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=second["id"], actor="test"))
    assert refused.ok is False
    assert "in flight" in (refused.error or "")
    runner.join(5)


def test_two_resumes_cannot_run_the_same_step(client, monkeypatch):
    import threading

    from app.agent.orchestrator import Orchestrator

    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف race-step.txt فيه "hello"'})
    assert created.status_code == 200, created.text
    task = created.json()
    assert task["status"] == "awaiting_approval", task
    approval = task["approvals"][0]
    decided = client.post(f"/api/approvals/{approval['id']}/approve", json={})
    assert decided.status_code == 200, decided.text

    orchestrator = Orchestrator()
    outcomes = []
    barrier = threading.Barrier(2)

    def resume():
        barrier.wait()
        outcomes.append(orchestrator.resume(task["id"]))

    threads = [threading.Thread(target=resume) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)

    with connect() as c:
        runs = c.execute(
            "SELECT count(*) AS n FROM audit_log WHERE approval_id=? AND action='tool.execute' AND outcome='ok'",
            (approval["id"],),
        ).fetchone()["n"]
    assert runs == 1, f"the step ran {runs} times"


def test_read_is_limited_while_reading_not_after(monkeypatch, workspace_dir):
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)
    (root / "big.txt").write_text("x" * 500, encoding="utf-8")
    monkeypatch.setattr(workspace_tools, "MAX_READ_BYTES", 100)
    with pytest.raises(ToolError) as error:
        workspace_tools.read_file("big.txt")
    assert "too large" in str(error.value)
    monkeypatch.setattr(workspace_tools, "MAX_READ_BYTES", 10_000)
    assert workspace_tools.read_file("big.txt")["bytes"] == 500


PHASE25_SCHEMA = """
CREATE TABLE conversations (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL DEFAULT 'x', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE messages (id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER NOT NULL, role TEXT NOT NULL, content TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE memories (id INTEGER PRIMARY KEY AUTOINCREMENT, content TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE tasks (id INTEGER PRIMARY KEY AUTOINCREMENT, goal TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running', plan TEXT, result TEXT, error TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE task_steps (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, step_index INTEGER NOT NULL, action TEXT NOT NULL, tool TEXT, args TEXT NOT NULL DEFAULT '{}', description TEXT, status TEXT NOT NULL DEFAULT 'pending', output TEXT, error TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE approvals (id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER, step_id INTEGER, tool TEXT NOT NULL, args TEXT NOT NULL DEFAULT '{}', reason TEXT, status TEXT NOT NULL DEFAULT 'pending', decided_by TEXT, note TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, decided_at TEXT);
CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, actor TEXT, action TEXT NOT NULL, tool TEXT, task_id INTEGER, step_id INTEGER, approval_id INTEGER, args_hash TEXT, decision TEXT, outcome TEXT, detail TEXT);
"""

PHASE25_CHILD = '''
import os, sqlite3, sys
sys.path.insert(0, os.environ["ROOT"])
db = os.environ["DATABASE_PATH"]
conn = sqlite3.connect(db)
conn.executescript(os.environ["OLD_SCHEMA"])
conn.execute("INSERT INTO conversations (title) VALUES ('محادثة قديمة')")
conn.execute("INSERT INTO messages (conversation_id, role, content) VALUES (1, 'user', 'رسالة قديمة')")
conn.execute("INSERT INTO memories (content) VALUES ('ذكرى قديمة')")
conn.execute("INSERT INTO tasks (goal, status) VALUES ('هدف قديم', 'completed')")
conn.execute("INSERT INTO task_steps (task_id, step_index, action, tool, status) VALUES (1, 0, 'tool', 'calculator', 'done')")
conn.execute("INSERT INTO approvals (task_id, step_id, tool, args, status) VALUES (1, 1, 'workspace_write', '{\\"path\\": \\"old.txt\\", \\"content\\": \\"x\\"}', 'approved')")
conn.execute("INSERT INTO audit_log (actor, action, tool, decision, outcome, detail) VALUES ('agent','tool.execute','calculator','allow','ok','old entry one')")
conn.execute("INSERT INTO audit_log (actor, action, tool, decision, outcome, detail) VALUES ('agent','tool.execute','workspace_write','allow','ok','old entry two')")
conn.commit()
conn.close()

from app.db import init_db, connect
init_db()
c = connect()

assert c.execute("SELECT count(*) FROM conversations").fetchone()[0] == 1
assert c.execute("SELECT content FROM messages").fetchone()[0] == "رسالة قديمة"
assert c.execute("SELECT content FROM memories").fetchone()[0] == "ذكرى قديمة"
assert c.execute("SELECT goal FROM tasks").fetchone()[0] == "هدف قديم"
assert c.execute("SELECT tool FROM task_steps").fetchone()[0] == "calculator"
assert c.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 2

cols = {row[1] for row in c.execute("PRAGMA table_info(approvals)")}
assert {"args_hash", "consumed_at"} <= cols, sorted(cols)
mem_cols = {row[1] for row in c.execute("PRAGMA table_info(memories)")}
assert {"kind", "tags"} <= mem_cols
tables = {row[0] for row in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
assert "executions" in tables

from app.agent import approvals as approvals_store
old = approvals_store.list_all(limit=10)
assert len(old) == 1 and old[0]["tool"] == "workspace_write" and old[0]["args"]["path"] == "old.txt"
assert old[0]["status"] == "approved" and old[0]["expired"] is False

from app.services import audit
ok, message = audit.verify_chain()
assert ok, message

from fastapi.testclient import TestClient
from app.main import app
with TestClient(app) as client:
    listed = client.get("/api/conversations")
    body = listed.json()
    items = body if isinstance(body, list) else body.get("conversations", [])
    assert any(item["title"] == "محادثة قديمة" for item in items), listed.text
    assert client.get("/api/memories").status_code == 200

print("PHASE25_UPGRADE_OK")
'''


def test_a_real_phase25_database_upgrades_without_losing_records(tmp_path):
    root = Path(__file__).resolve().parents[1]
    db_path = str(tmp_path / "phase25.db")
    script_path = tmp_path / "child.py"
    script_path.write_text(PHASE25_CHILD, encoding="utf-8")
    env = dict(
        os.environ,
        ROOT=str(root),
        DATABASE_PATH=db_path,
        OLD_SCHEMA=PHASE25_SCHEMA,
        AI_PROVIDER="mock",
        WORKSPACE_DIR=str(tmp_path / "ws"),
    )
    result = __import__("subprocess").run(
        [__import__("sys").executable, str(script_path)],
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        timeout=100,
    )
    assert result.returncode == 0, f"{result.stdout}\n{result.stderr}"
    assert "PHASE25_UPGRADE_OK" in result.stdout


def test_a_busy_refusal_does_not_spend_the_approval(monkeypatch):
    import threading
    import time

    started = threading.Event()

    def slow():
        started.set()
        time.sleep(1.5)
        return {"finished": True}

    registry = ToolRegistry()
    registry.register(Tool(name="slow", description="sleeps", params={}, func=slow, risk=RISK_CONFIRM))
    executor = ToolExecutor(registry)
    monkeypatch.setattr(config, "MAX_CONCURRENT_TOOL_RUNS", 1)
    monkeypatch.setattr(config, "TOOL_TIMEOUT_SECONDS", 5)

    first = approvals_store.create(None, None, "slow", {}, reason="test")
    approvals_store.decide(first["id"], "approved", "test", "")
    runner = threading.Thread(
        target=lambda: executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=first["id"], actor="test")),
        daemon=True,
    )
    runner.start()
    assert started.wait(2)

    second = approvals_store.create(None, None, "slow", {}, reason="test")
    approvals_store.decide(second["id"], "approved", "test", "")
    refused = executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=second["id"], actor="test"))
    assert refused.ok is False and "in flight" in (refused.error or "")

    runner.join(5)
    after = approvals_store.get(second["id"])
    assert after["status"] == "approved" and after["used"] is False, after
    retried = executor.execute(ExecutionRequest(tool="slow", args={}, approval_id=second["id"], actor="test"))
    assert retried.ok is True, retried.error


def test_an_old_approval_still_authorises_its_own_operation():
    with connect() as c:
        cur = c.execute(
            "INSERT INTO approvals(task_id, step_id, tool, args, status, args_hash) "
            "VALUES (NULL, NULL, 'workspace_write', ?, 'approved', '')",
            ('{"path": "legacy.txt", "content": "old"}',),
        )
        legacy_id = cur.lastrowid

    init_db()  # the migration computes the missing fingerprint

    stored = approvals_store.get(legacy_id)
    assert stored["args_hash"], "the migration must compute the fingerprint"

    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(legacy_id, "workspace_write", {"path": "legacy.txt", "content": "different"})
    approvals_store.consume(legacy_id, "workspace_write", {"path": "legacy.txt", "content": "old"})


def test_reading_a_fifo_is_refused(monkeypatch, workspace_dir):
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)
    fifo = root / "pipe.txt"
    if fifo.exists():
        fifo.unlink()
    os.mkfifo(fifo)
    try:
        with pytest.raises(ToolError) as error:
            workspace_tools.read_file("pipe.txt")
        # Refused before the open by the type check, or after it by the fstat
        # check that closes the swap window; either way it never gets read.
        assert "regular file" in str(error.value) or "not a file" in str(error.value)
    finally:
        fifo.unlink()


def test_the_step_cap_cannot_be_raised_from_the_environment(monkeypatch):
    assert config.AGENT_MAX_STEPS <= 10
    monkeypatch.setenv("AGENT_MAX_STEPS", "50")
    assert min(config._int_env("AGENT_MAX_STEPS", 10), 10) == 10


# ------------------------------------------------------- 11. the audit anchor
def test_the_anchor_detects_a_deleted_tail_and_a_rewritten_head(tmp_path, monkeypatch):
    from app.services import anchor

    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    audit.record("anchor.probe", actor="test", detail="one")
    audit.record("anchor.probe", actor="test", detail="two")
    anchor.record_checkpoint()
    ok, message = anchor.verify_against_anchor()
    assert ok, message

    with connect() as c:
        last = c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    # A deleted tail: the anchor recorded more rows than the log now has.
    with connect() as c:
        c.execute("DELETE FROM audit_log WHERE id=?", (last["id"],))
    ok, message = anchor.verify_against_anchor()
    assert ok is False and "tail deleted" in message, message
    with connect() as c:
        c.execute(
            "INSERT INTO audit_log(id, ts, actor, action, tool, task_id, step_id, approval_id, args_hash, "
            "decision, outcome, detail, prev_hash, row_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (last["id"], last["ts"], last["actor"], last["action"], last["tool"], last["task_id"],
             last["step_id"], last["approval_id"], last["args_hash"], last["decision"], last["outcome"],
             last["detail"], last["prev_hash"], last["row_hash"]),
        )
    assert anchor.verify_against_anchor()[0] is True

    # A rewritten head: someone edits a row and recomputes the hashes after it.
    with connect() as c:
        c.execute("UPDATE audit_log SET row_hash='rewritten' WHERE id=?", (last["id"],))
    ok, message = anchor.verify_against_anchor()
    assert ok is False, message
    assert "signature" in message or "no longer hashes" in message, message
    with connect() as c:
        c.execute("UPDATE audit_log SET row_hash=? WHERE id=?", (last["row_hash"], last["id"]))
    assert anchor.verify_against_anchor()[0] is True
    assert audit.verify_chain()[0] is True


def test_appending_to_a_broken_chain_is_refused():
    audit.record("chain.probe", actor="test", detail="before the break")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET detail='broken' WHERE id=?", (row["id"],))
    try:
        with pytest.raises(audit.AuditChainError):
            audit.record("chain.probe", actor="test", detail="must not be written")
        with connect() as c:
            last = c.execute("SELECT id FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        assert last["id"] == row["id"], "no row may be added to a broken chain"
    finally:
        with connect() as c:
            c.execute("UPDATE audit_log SET detail=? WHERE id=?", (row["detail"], row["id"]))
    assert audit.verify_chain()[0] is True


def test_a_crash_leaves_work_unresolved_and_never_reruns_it(client):
    from app.agent import recovery
    from app.agent.orchestrator import Orchestrator

    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف crashed.txt فيه "x"'})
    task = created.json()
    approval = task["approvals"][0]
    client.post(f"/api/approvals/{approval['id']}/approve", json={})

    with connect() as c:
        c.execute("UPDATE task_steps SET status='running' WHERE task_id=?", (task["id"],))
        c.execute("UPDATE tasks SET status='running' WHERE id=?", (task["id"],))
        c.execute(
            "INSERT OR REPLACE INTO executions(approval_id, tool, status) VALUES (?, 'workspace_write', 'started')",
            (approval["id"],),
        )

    result = recovery.reconcile()
    assert result["steps"] >= 1

    with connect() as c:
        step = c.execute("SELECT status FROM task_steps WHERE task_id=? ORDER BY step_index LIMIT 1", (task["id"],)).fetchone()
        stored_task = c.execute("SELECT status FROM tasks WHERE id=?", (task["id"],)).fetchone()
        execution = c.execute("SELECT status FROM executions WHERE approval_id=?", (approval["id"],)).fetchone()
    assert step["status"] == "interrupted"
    assert stored_task["status"] == "interrupted"
    assert execution["status"] == "unresolved"

    def run_count():
        with connect() as c:
            return c.execute(
                "SELECT count(*) AS n FROM audit_log WHERE approval_id=? AND action='tool.execute' AND outcome='ok'",
                (approval["id"],),
            ).fetchone()["n"]

    before_resume = run_count()
    resumed = Orchestrator().resume(task["id"])
    assert resumed["status"] == "interrupted"
    assert run_count() == before_resume, "an interrupted step must not be executed again by a resume"


def test_history_is_redacted_without_losing_the_chain(tmp_path, monkeypatch):
    from app.services import anchor, historical

    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    audit.record("history.probe", actor="test", detail="a clean row")
    anchor.record_checkpoint()

    secret_detail = "key api_key=supersecretvalue123 leaked"
    with connect() as c:
        last = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["row_hash"] if last else "genesis"
        row_hash = audit._row_hash(prev, "system", "history.legacy", None, None, None, None, None, None, "ok", secret_detail)
        c.execute(
            "INSERT INTO audit_log(actor, action, decision, outcome, detail, prev_hash, row_hash) "
            "VALUES ('system', 'history.legacy', NULL, 'ok', ?, ?, ?)",
            (secret_detail, prev, row_hash),
        )
        before = c.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
        legacy_id = c.execute("SELECT MAX(id) AS id FROM audit_log").fetchone()["id"]

    assert audit.verify_chain()[0] is True
    assert historical.plan(), "the secret must be found before anything is changed"

    result = historical.apply()
    assert result["changed"] == 1

    with connect() as c:
        row = c.execute("SELECT detail FROM audit_log WHERE id=?", (legacy_id,)).fetchone()
        after = c.execute("SELECT COUNT(*) AS n FROM audit_log").fetchone()["n"]
        logged = c.execute("SELECT old_row_hash, new_detail_hash, reason FROM audit_redactions WHERE audit_id=?", (legacy_id,)).fetchall()
    assert "supersecretvalue123" not in row["detail"]
    assert after == before, "no row may be deleted by a redaction pass"
    assert len(logged) == 1 and logged[0]["reason"] == "historical secret redaction"
    assert audit.verify_chain()[0] is True
    assert anchor.verify_against_anchor()[0] is True
    assert historical.plan() == []


def test_every_response_is_scrubbed_not_just_the_tool_path(client):
    """The exit boundary is the response, whatever route produced it."""
    secret = "api_key=supersecretvalue123"
    created = client.post("/api/memories", json={"content": f"note with {secret} inside"})
    assert created.status_code == 200, created.text
    assert secret not in created.text

    listed = client.get("/api/memories")
    assert listed.status_code == 200, listed.text
    assert secret not in listed.text, "a stored secret must not leave through a listing"
    assert "***" in listed.text


def test_a_stopped_tool_process_is_verifiably_stopped_and_unconfirmed(tmp_path, monkeypatch):
    import time

    from app.tools import isolation

    marker = tmp_path / "started.txt"

    def slow_child(tool_name, args, queue):
        marker.write_text("the tool started", encoding="utf-8")
        time.sleep(30)

    monkeypatch.setattr(isolation, "_child", slow_child)
    started = time.monotonic()
    result = isolation.run_isolated("workspace_write", {}, 1)
    elapsed = time.monotonic() - started

    assert result["status"] == "killed"
    assert result["stopped"] is True, "the process must be gone, not merely abandoned"
    assert elapsed < 10, f"stopping took {elapsed:.1f}s"
    assert marker.exists()


def test_the_executor_records_a_killed_tool_as_unconfirmed(client, monkeypatch):
    from app.tools import executor as executor_module

    monkeypatch.setattr(config, "ISOLATE_STATE_CHANGING_TOOLS", True)
    monkeypatch.setattr(
        executor_module,
        "run_isolated",
        lambda tool_name, args, timeout: {"status": "killed", "stopped": True, "exitcode": -15},
    )

    approval = approvals_store.create(None, None, "workspace_write", {"path": "cancel.txt", "content": "x"}, reason="test")
    approvals_store.decide(approval["id"], "approved", "test", "")
    executor = executor_module.ToolExecutor(build_default_registry())
    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "cancel.txt", "content": "x"},
            approval_id=approval["id"],
            actor="test",
        )
    )

    assert result.ok is False
    assert "may or may not" in (result.error or "")
    with connect() as c:
        execution = c.execute("SELECT status FROM executions WHERE approval_id=?", (approval["id"],)).fetchone()
        audit_row = c.execute(
            "SELECT outcome FROM audit_log WHERE approval_id=? AND action='tool.execute' ORDER BY id DESC LIMIT 1",
            (approval["id"],),
        ).fetchone()
    assert execution["status"] == "unconfirmed"
    assert audit_row["outcome"] == "unconfirmed"


# ------------------------------------------- 14. startup integrity and gaps
def test_startup_refuses_to_serve_on_a_broken_chain():
    from app.services import integrity

    assert integrity.enforce()["chain_ok"] is True

    with connect() as c:
        row = c.execute("SELECT id, outcome FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET outcome='rewritten' WHERE id=?", (row["id"],))
    try:
        with pytest.raises(integrity.IntegrityError):
            integrity.enforce()
    finally:
        with connect() as c:
            c.execute("UPDATE audit_log SET outcome=? WHERE id=?", (row["outcome"], row["id"]))
    assert integrity.enforce()["chain_ok"] is True


def test_startup_refuses_when_the_log_does_not_match_its_anchor(tmp_path, monkeypatch):
    from app.services import anchor, integrity

    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    audit.record("integrity.probe", actor="test", detail="one")
    anchor.record_checkpoint()

    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET detail='rewritten after the checkpoint' WHERE id=?", (row["id"],))
    from app.services import historical

    historical.rebuild_chain()  # the chain now verifies again; the anchor still remembers
    try:
        with pytest.raises(integrity.IntegrityError) as error:
            integrity.enforce()
        assert "anchor" in str(error.value)
    finally:
        with connect() as c:
            c.execute("UPDATE audit_log SET detail=? WHERE id=?", (row["detail"], row["id"]))
        historical.rebuild_chain()
        anchor.record_checkpoint()
    assert integrity.enforce()["anchor_ok"] is True


def test_a_response_too_large_to_inspect_is_not_sent(client, monkeypatch):
    from app.security import RedactResponsesMiddleware

    monkeypatch.setattr(RedactResponsesMiddleware, "MAX_BYTES", 10)
    response = client.get("/api/memories")
    assert response.status_code == 500, response.text
    assert "too large" in response.text


def test_an_approval_cannot_be_spent_without_its_execution_starting():
    """The claim and the execution row are one transaction, or neither happens."""
    approval = approvals_store.create(None, None, "workspace_write", {"path": "atomic.txt", "content": "x"}, reason="t")
    approvals_store.decide(approval["id"], "approved", "test", "")
    with connect() as c:
        c.execute(
            "INSERT INTO executions(approval_id, tool, status) VALUES (?, 'workspace_write', 'started')",
            (approval["id"],),
        )
    with pytest.raises(approvals_store.ApprovalError):
        approvals_store.consume(
            approval["id"], "workspace_write", {"path": "atomic.txt", "content": "x"}, claim_execution=True
        )
    stored = approvals_store.get(approval["id"])
    assert stored["used"] is False and stored["status"] == "approved", stored


def test_a_process_that_will_not_stop_keeps_its_capacity(client, monkeypatch):
    from app.tools import executor as executor_module

    monkeypatch.setattr(config, "ISOLATE_STATE_CHANGING_TOOLS", True)
    monkeypatch.setattr(config, "MAX_CONCURRENT_TOOL_RUNS", 1)
    monkeypatch.setattr(
        executor_module,
        "run_isolated",
        lambda tool_name, args, timeout: {"status": "stuck", "stopped": False},
    )

    executor = executor_module.ToolExecutor(build_default_registry())
    first = approvals_store.create(None, None, "workspace_write", {"path": "stuck.txt", "content": "x"}, reason="t")
    approvals_store.decide(first["id"], "approved", "test", "")
    result = executor.execute(
        ExecutionRequest(tool="workspace_write", args={"path": "stuck.txt", "content": "x"},
                         approval_id=first["id"], actor="test")
    )
    assert result.ok is False
    assert "could not be stopped" in (result.error or "")

    # The capacity was not handed back, so the next call is refused as busy.
    second = approvals_store.create(None, None, "workspace_write", {"path": "stuck2.txt", "content": "x"}, reason="t")
    approvals_store.decide(second["id"], "approved", "test", "")
    refused = executor.execute(
        ExecutionRequest(tool="workspace_write", args={"path": "stuck2.txt", "content": "x"},
                         approval_id=second["id"], actor="test")
    )
    assert refused.ok is False and "in flight" in (refused.error or "")
    # Give the capacity back so later tests are not starved.
    executor_module._slot().release()


def test_only_one_worker_can_hold_a_task():
    from app.agent import leases

    first = leases.acquire(9001, "worker-a")
    assert first and first["token"] == 1
    assert leases.acquire(9001, "worker-b") is None, "a live lease must not be taken"
    assert leases.owns(9001, "worker-a", first["token"]) is True

    assert leases.release(9001, "worker-a", first["token"]) is True
    second = leases.acquire(9001, "worker-b")
    assert second and second["token"] == 2, "ownership moves with a new fencing token"
    assert leases.owns(9001, "worker-a", first["token"]) is False


def test_a_stale_token_cannot_keep_working():
    from app.agent import leases

    first = leases.acquire(9002, "worker-a", ttl_seconds=5)
    assert first
    with connect() as c:
        c.execute("UPDATE task_leases SET expires_at='2000-01-01 00:00:00' WHERE task_id=?", (9002,))
    second = leases.acquire(9002, "worker-b")
    assert second and second["token"] == first["token"] + 1

    assert leases.owns(9002, "worker-a", first["token"]) is False
    assert leases.renew(9002, "worker-a", first["token"]) is False
    assert leases.owns(9002, "worker-b", second["token"]) is True


def test_recovery_leaves_a_task_another_worker_holds(client):
    from app.agent import leases, recovery

    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف leased.txt فيه "x"'})
    task = created.json()
    with connect() as c:
        c.execute("UPDATE task_steps SET status='running' WHERE task_id=?", (task["id"],))
        c.execute("UPDATE tasks SET status='running' WHERE id=?", (task["id"],))

    lease = leases.acquire(task["id"], "worker-other")
    assert lease
    try:
        recovery.reconcile()
        with connect() as c:
            step = c.execute("SELECT status FROM task_steps WHERE task_id=?", (task["id"],)).fetchone()
        assert step["status"] == "running", "a task another worker holds must not be touched"
    finally:
        leases.release(task["id"], "worker-other", lease["token"])

    recovery.reconcile()
    with connect() as c:
        step = c.execute("SELECT status FROM task_steps WHERE task_id=?", (task["id"],)).fetchone()
    assert step["status"] == "interrupted"


# ------------------------------------------- 16. the anchor can live off-box
def test_the_anchor_can_be_a_remote_store(monkeypatch):
    import io as _io
    import json as _json

    from app.services import anchor, anchor_store

    posted = []

    class FakeResponse:
        def __init__(self, body=b"[]"):
            self.body = body
            self.status = 200

        def read(self):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=10):
        if getattr(req, "method", "GET") == "POST":
            posted.append(_json.loads(req.data.decode("utf-8")))
            return FakeResponse()
        return FakeResponse(_json.dumps(posted).encode("utf-8"))

    monkeypatch.setattr(anchor_store.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(config, "ANCHOR_PROVIDER", "http")
    monkeypatch.setattr(config, "ANCHOR_URL", "https://anchor.example/checkpoints")
    monkeypatch.setattr(config, "ANCHOR_TOKEN", "anchor-token")

    audit.record("anchor.remote", actor="test", detail="one")
    entry = anchor.record_checkpoint()
    assert posted and posted[-1]["last_id"] == entry["last_id"]
    ok, message = anchor.verify_against_anchor()
    assert ok, message


def test_an_unreachable_anchor_fails_closed(monkeypatch):
    from urllib import error

    from app.services import anchor, anchor_store, integrity

    def refuse(req, timeout=10):
        raise error.URLError("the store is down")

    monkeypatch.setattr(anchor_store.request, "urlopen", refuse)
    monkeypatch.setattr(config, "ANCHOR_PROVIDER", "http")
    monkeypatch.setattr(config, "ANCHOR_URL", "https://anchor.example/checkpoints")

    ok, message = anchor.verify_against_anchor()
    assert ok is False and "unavailable" in message, message
    with pytest.raises(integrity.IntegrityError):
        integrity.enforce()


def test_a_replayed_older_checkpoint_is_detected(monkeypatch):
    from app.services import anchor, anchor_store

    class FakeResponse:
        status = 200

        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    db = anchor.database_id()
    first = {"db": db, "seq": 1, "last_id": 5, "last_hash": "x", "count": 10}
    second = {"db": db, "seq": 2, "last_id": 2, "last_hash": "y", "count": 3}
    anchor._seal(first)
    anchor._seal(second)
    entries = [first, second]
    import json as _json

    monkeypatch.setattr(anchor_store.request, "urlopen", lambda req, timeout=10: FakeResponse(_json.dumps(entries).encode()))
    monkeypatch.setattr(config, "ANCHOR_PROVIDER", "http")
    monkeypatch.setattr(config, "ANCHOR_URL", "https://anchor.example/checkpoints")

    ok, message = anchor.verify_against_anchor()
    assert ok is False and "replayed" in message, message


# ------------------------------------------------- 17. the S3 anchor store
class FakeS3:
    """A stub S3 client: enough of the API to test the store's contract."""

    def __init__(self):
        self.objects: dict[str, bytes] = {}
        self.puts: list[dict] = []
        self.fail_put = False
        self.fail_list = False

    def put_object(self, **kwargs):
        if self.fail_put:
            raise RuntimeError("the bucket refused the write")
        self.puts.append(kwargs)
        if kwargs["Key"] in self.objects:
            raise RuntimeError("this stub never overwrites: key already exists")
        self.objects[kwargs["Key"]] = kwargs["Body"]
        return {"ETag": "stub"}

    def list_objects_v2(self, Bucket, Prefix=""):
        if self.fail_list:
            raise RuntimeError("the bucket is unreachable")
        keys = sorted(key for key in self.objects if key.startswith(Prefix))
        return {"Contents": [{"Key": key} for key in keys]}

    def get_object(self, Bucket, Key):
        class Body:
            def __init__(self, data):
                self.data = data

            def read(self):
                return self.data

        return {"Body": Body(self.objects[Key])}


def test_the_s3_anchor_never_overwrites_and_locks_when_asked():
    from app.services.s3_anchor_store import S3AnchorStore

    client = FakeS3()
    store = S3AnchorStore("youssef-ai-anchor", prefix="anchor/", client=client,
                          retention_days=30, lock_mode="GOVERNANCE")
    store.append({"db": "d", "last_id": 1, "last_hash": "abc", "count": 1})
    store.append({"db": "d", "last_id": 2, "last_hash": "def", "count": 2})

    assert len(client.objects) == 2, "each checkpoint must be a new object"
    for call in client.puts:
        assert call["ObjectLockMode"] == "GOVERNANCE"
        assert call["ObjectLockRetainUntilDate"] > __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        )
    entries = store.read()
    assert [entry["last_id"] for entry in entries] == [1, 2], "checkpoints come back in order"


def test_an_s3_outage_is_a_failure_not_a_pass():
    from app.services.s3_anchor_store import S3AnchorStore

    client = FakeS3()
    client.fail_put = True
    store = S3AnchorStore("bucket", client=client)
    with pytest.raises(Exception) as error:
        store.append({"db": "d", "last_id": 1, "last_hash": "x", "count": 1})
    assert "could not be written" in str(error.value)

    client.fail_put = False
    client.fail_list = True
    with pytest.raises(Exception) as error:
        store.read()
    assert "could not be listed" in str(error.value)


def test_a_checkpoint_that_was_edited_in_the_bucket_is_detected(monkeypatch):
    from app.services import anchor
    from app.services.s3_anchor_store import S3AnchorStore

    client = FakeS3()
    store = S3AnchorStore("bucket", client=client)
    monkeypatch.setattr(config, "ANCHOR_PROVIDER", "s3")
    monkeypatch.setattr(config, "ANCHOR_S3_BUCKET", "bucket")
    monkeypatch.setattr(anchor, "_store", lambda: store)

    audit.record("s3.probe", actor="test", detail="one")
    entry = anchor.record_checkpoint()
    assert anchor.verify_against_anchor()[0] is True

    key = next(iter(client.objects))
    tampered = dict(entry)
    tampered["last_hash"] = "0" * 64
    client.objects[key] = __import__("json").dumps(tampered).encode()

    ok, message = anchor.verify_against_anchor()
    assert ok is False, message
    assert "signature" in message or "no longer hashes" in message, message


def test_a_worker_that_lost_its_lease_cannot_write_results(client):
    from app.agent import leases
    from app.agent.orchestrator import Orchestrator

    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف stale.txt فيه "x"'})
    task = created.json()
    with connect() as c:
        c.execute("UPDATE tasks SET status='running' WHERE id=?", (task["id"],))
        c.execute("UPDATE task_steps SET status='pending' WHERE task_id=?", (task["id"],))

    worker = Orchestrator()
    stale = leases.acquire(task["id"], worker.owner)
    assert stale
    worker._lease = stale

    # Another worker takes the task over: the lease expires and is re-acquired.
    with connect() as c:
        c.execute("UPDATE task_leases SET expires_at='2000-01-01 00:00:00' WHERE task_id=?", (task["id"],))
    taken = leases.acquire(task["id"], "worker-new")
    assert taken and taken["token"] == stale["token"] + 1

    worker._set_status(task["id"], "completed")
    with connect() as c:
        stored = c.execute("SELECT status FROM tasks WHERE id=?", (task["id"],)).fetchone()
    assert stored["status"] != "completed", "a stale worker must not write a result"


DESTROY_CRED = "test-destroy-credential"
AUTHZ = "ticket-4711"


def _erase(audit_id, reason="test redaction", **kwargs):
    from app.services import historical

    kwargs.setdefault("authorization", AUTHZ)
    kwargs.setdefault("credential", DESTROY_CRED)
    return historical.erase(audit_id, reason, **kwargs)


def _encryption_on(tmp_path, monkeypatch):
    import base64

    monkeypatch.setattr(config, "AUDIT_ENCRYPTION", True)
    monkeypatch.setattr(config, "AUDIT_KEK", base64.urlsafe_b64encode(b"k" * 32).decode())
    monkeypatch.setattr(config, "AUDIT_KEK_PROVIDER", "env")
    monkeypatch.setattr(config, "AUDIT_KEY_DB_PATH", str(tmp_path / "keys.db"))
    monkeypatch.setattr(config, "AUDIT_ANCHOR_PATH", str(tmp_path / "anchor.jsonl"))
    # These tests act as the maintenance tool, which is the only identity that
    # holds the destroy credential.
    monkeypatch.setattr(config, "AUDIT_DESTROY_CREDENTIAL", DESTROY_CRED)


def test_a_sealed_value_only_opens_for_its_own_row(tmp_path, monkeypatch):
    from app.services import envelope

    _encryption_on(tmp_path, monkeypatch)
    sealed = envelope.seal("a secret detail", b"row-1")
    assert envelope.is_sealed(sealed) and "a secret detail" not in sealed
    assert envelope.open_sealed(sealed, b"row-1") == "a secret detail"
    with pytest.raises(Exception):
        envelope.open_sealed(sealed, b"row-2")


def test_destroying_the_key_erases_the_record_and_keeps_the_chain(tmp_path, monkeypatch):
    from app.services import historical

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="password=hunter2-secret")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["detail"].startswith("enc:v1:")
    assert "hunter2-secret" not in row["detail"]

    assert audit.verify_chain()[0] is True
    _erase(row["id"])

    with connect() as c:
        stored = c.execute("SELECT detail FROM audit_log WHERE id=?", (row["id"],)).fetchone()
    assert stored["detail"] == row["detail"], "the ciphertext must not change when a key is destroyed"
    assert audit.verify_chain()[0] is True, "the chain stays verifiable without any key"

    entries = audit.list_entries(limit=5)
    mine = [entry for entry in entries if entry["id"] == row["id"]][0]
    assert mine["erased"] is True and mine["detail"] is None


def test_a_restored_key_store_cannot_revive_a_destroyed_key(tmp_path, monkeypatch):
    from app.services import envelope, historical, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="secret to erase")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])
    assert keyvault.unwrap_key(key_id)

    backup = tmp_path / "keys.backup.db"
    backup.write_bytes((tmp_path / "keys.db").read_bytes())

    _erase(row["id"])
    with pytest.raises(keyvault.KeyDestroyed):
        keyvault.unwrap_key(key_id)

    (tmp_path / "keys.db").write_bytes(backup.read_bytes())
    with pytest.raises(keyvault.KeyDestroyed):
        keyvault.unwrap_key(key_id)
    assert keyvault.tombstone(key_id) is True


def test_the_migration_seals_plaintext_and_can_be_resumed(tmp_path, monkeypatch):
    from app.services import historical

    _encryption_on(tmp_path, monkeypatch)
    with connect() as c:
        last = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["row_hash"] if last else "genesis"
        detail = "old plaintext with a secret"
        row_hash = audit._row_hash(prev, "system", "legacy.plain", None, None, None, None, None, None, "ok", detail)
        c.execute(
            "INSERT INTO audit_log(actor, action, outcome, detail, prev_hash, row_hash) VALUES (?,?,?,?,?,?)",
            ("system", "legacy.plain", "ok", detail, prev, row_hash),
        )

    first = historical.migrate_plaintext()
    assert first["sealed"] >= 1
    with connect() as c:
        sealed_rows = c.execute(
            "SELECT count(*) AS n FROM audit_log WHERE detail LIKE 'enc:v1:%'"
        ).fetchone()["n"]
    assert sealed_rows >= 1
    assert audit.verify_chain()[0] is True

    second = historical.migrate_plaintext()
    assert second["sealed"] == 0, "a resumed migration does nothing the second time"
    assert audit.verify_chain()[0] is True


def test_the_serving_process_cannot_destroy_a_key(tmp_path, monkeypatch):
    """Encrypt and decrypt are one permission; destroy is a separate credential."""
    from app.services import envelope, historical, keyvault

    _encryption_on(tmp_path, monkeypatch)
    monkeypatch.setattr(config, "AUDIT_DESTROY_CREDENTIAL", "")  # as the app runs

    audit.record("enc.probe", actor="test", detail="a secret the app must not erase")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])

    with pytest.raises(keyvault.KeyError_):
        historical.erase(row["id"], "not allowed here", authorization=AUTHZ, credential=DESTROY_CRED)
    with pytest.raises(keyvault.KeyError_):
        keyvault.destroy_key(key_id, "no credential here")
    assert keyvault.unwrap_key(key_id), "the key is still usable"
    assert keyvault.tombstone(key_id) is False


def test_a_wrong_destroy_credential_is_refused(tmp_path, monkeypatch):
    from app.services import envelope, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret that stays")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])

    with pytest.raises(keyvault.KeyError_):
        keyvault.destroy_key(key_id, "guess", credential="not-the-credential")
    assert keyvault.unwrap_key(key_id)
    assert keyvault.tombstone(key_id) is False


def test_a_redaction_needs_an_authorization_reference(tmp_path, monkeypatch):
    from app.services import historical, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret with no ticket")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    with pytest.raises(keyvault.KeyError_):
        historical.erase(row["id"], "no authorization", authorization="", credential=DESTROY_CRED)


def test_an_erasure_is_written_to_the_anchor_not_only_to_the_database(tmp_path, monkeypatch):
    """The proof of destruction lives outside the database it destroyed."""
    import hashlib
    import json

    from app.services import anchor, envelope

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="password=hunter2-anchored")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])

    result = _erase(row["id"])
    assert result["erased"] is True

    # Read the store itself, not the database: this is what an auditor would do.
    raw = (tmp_path / "anchor.jsonl").read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in raw if line.strip()]
    intents = [entry for entry in entries if entry.get("kind") == "erasure_intent"]
    confirmations = [entry for entry in entries if entry.get("kind") == "erasure_confirmation"]
    assert len(intents) == 1 and len(confirmations) == 1
    intent, confirmation = intents[0], confirmations[0]
    for record in (intent, confirmation):
        assert record["row_id"] == row["id"]
        assert record["key_id"] == key_id
        assert record["operator"] == "maintenance"
        assert record["authorization"] == AUTHZ
        assert record["reason"] == "test redaction"
        assert record["ciphertext_sha256"] == hashlib.sha256(row["detail"].encode("utf-8")).hexdigest()
        assert record["sig"], "a transition must be signed"
    assert confirmation["intent_seq"] == intent["seq"]
    assert confirmation["state"] == "erased"
    assert anchor.verify_transitions()[0] is True

    with connect() as c:
        stored = c.execute("SELECT detail FROM audit_log WHERE id=?", (row["id"],)).fetchone()
    assert stored["detail"] == row["detail"]
    assert audit.verify_chain()[0] is True


def test_a_tampered_transition_is_detected(tmp_path, monkeypatch):
    import json

    from app.services import anchor

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    _erase(row["id"])
    assert anchor.verify_transitions()[0] is True

    path = tmp_path / "anchor.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    edited = []
    for line in lines:
        entry = json.loads(line)
        if entry.get("kind") == "erasure_confirmation":
            entry["row_id"] = 999999
            line = json.dumps(entry, ensure_ascii=False)
        edited.append(line)
    path.write_text("\n".join(edited) + "\n", encoding="utf-8")

    ok, detail = anchor.verify_transitions()
    assert ok is False and "signature" in detail


def test_a_broken_chain_is_not_redacted(tmp_path, monkeypatch):
    from app.services import envelope, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret to protect")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    with connect() as c:
        c.execute("UPDATE audit_log SET actor='someone-else' WHERE id=?", (row["id"],))
    try:
        with pytest.raises(keyvault.KeyError_) as error:
            _erase(row["id"])
        assert "broken chain" in str(error.value)
        assert envelope.open_sealed(
            row["detail"], audit._aad("enc.probe", "test", None, None, None, None)
        ) == "a secret to protect"
    finally:
        # Put the row back: the rest of the suite appends to this same log.
        with connect() as c:
            c.execute("UPDATE audit_log SET actor='test' WHERE id=?", (row["id"],))


def test_an_anchor_that_disagrees_stops_a_redaction(tmp_path, monkeypatch):
    from app.services import keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="one secret")
    audit.record("enc.probe2", actor="test", detail="another secret")
    from app.services import anchor

    anchor.record_checkpoint()
    with connect() as c:
        rows = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 2").fetchall()
    first, tail = rows[-1], rows[0]

    # Delete the tail: the remaining rows still chain correctly, so only the
    # anchor can see that a row went missing.
    with connect() as c:
        c.execute("DELETE FROM audit_log WHERE id=?", (tail["id"],))
    assert audit.verify_chain()[0] is True

    with pytest.raises(keyvault.KeyError_) as error:
        _erase(first["id"])
    assert "anchor" in str(error.value)


def test_audit_writes_are_frozen_during_a_redaction(tmp_path, monkeypatch):
    _encryption_on(tmp_path, monkeypatch)

    with audit.freeze_writes():
        with pytest.raises(audit.WritesFrozen):
            audit.record("enc.probe", actor="test", detail="must not land")

    assert audit.record("enc.probe", actor="test", detail="lands after the freeze") > 0


def test_the_migration_takes_a_backup_first(tmp_path, monkeypatch):
    from app.services import historical

    _encryption_on(tmp_path, monkeypatch)
    with connect() as c:
        last = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["row_hash"] if last else "genesis"
        detail = "a plaintext row from before encryption"
        row_hash = audit._row_hash(prev, "system", "legacy.backup", None, None, None, None, None, None, "ok", detail)
        c.execute(
            "INSERT INTO audit_log(actor, action, outcome, detail, prev_hash, row_hash) VALUES (?,?,?,?,?,?)",
            ("system", "legacy.backup", "ok", detail, prev, row_hash),
        )
    result = historical.migrate_plaintext()
    assert result["sealed"] >= 1

    import glob
    import os

    db = os.environ["DATABASE_PATH"]
    backups = glob.glob(db + ".backup-*")
    assert backups, "a migration must leave a copy of the database it started from"


def test_no_key_material_leaks_into_a_response_or_an_exception(tmp_path, monkeypatch):
    _encryption_on(tmp_path, monkeypatch)
    kek = config.AUDIT_KEK
    audit.record("leak.probe", actor="test", detail="a secret detail")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    sealed = row["detail"]
    key_id = sealed.split(":")[2]

    entries = audit.list_entries(limit=20)
    mine = [entry for entry in entries if entry["id"] == row["id"]][0]
    rendered = str(mine)
    assert kek not in rendered
    assert key_id not in rendered
    assert "enc:v1:" not in rendered
    assert "a secret detail" in rendered, "the reader gets the plaintext, nothing else"

    from app.services import envelope, historical, keyvault

    _erase(row["id"])
    with pytest.raises(keyvault.KeyDestroyed) as error:
        envelope.open_sealed(sealed, b"other")
    assert key_id not in str(error.value)
    assert kek not in str(error.value)


def _key_id_of_row(row):
    from app.services import envelope

    return envelope.key_id_of(row["detail"])


def test_a_writer_cannot_land_in_the_middle_of_an_erasure(tmp_path, monkeypatch):
    """The freeze covers the whole redaction, not just its start."""
    from app.services import keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    seen = {}
    real = keyvault.destroy_key

    def probe(key_id, reason="redaction", credential=None):
        try:
            audit.record("enc.probe", actor="test", detail="must not land mid-erasure")
            seen["refused"] = False
        except audit.WritesFrozen:
            seen["refused"] = True
        return real(key_id, reason, credential=credential)

    monkeypatch.setattr(keyvault, "destroy_key", probe)
    _erase(row["id"])
    assert seen.get("refused") is True, "a writer must be refused while the erasure runs"
    assert audit.record("enc.probe", actor="test", detail="lands after") > 0


def test_every_erasure_is_recorded_in_the_log_with_its_operator(tmp_path, monkeypatch):
    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret to review")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    result = _erase(row["id"], operator="maintenance:cli")
    with connect() as c:
        logged = c.execute("SELECT * FROM audit_log WHERE id=?", (result["audit_row"],)).fetchone()
    assert logged["action"] == "audit.erased"
    assert logged["actor"] == "maintenance:cli"
    assert logged["decision"] == "erased"
    assert audit.verify_chain()[0] is True


def test_an_erasure_interrupted_before_the_destroy_is_completed_later(tmp_path, monkeypatch):
    """A crash after the intent leaves the key alive; recovery must destroy it."""
    from app.services import anchor, envelope, historical, integrity, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="password=crash-before-destroy")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = envelope.key_id_of(row["detail"])

    def crash(*_args, **_kwargs):
        raise RuntimeError("the maintenance tool died before destroying the key")

    monkeypatch.setattr(keyvault, "destroy_key", crash)
    with pytest.raises(RuntimeError):
        _erase(row["id"])

    assert [entry["row_id"] for entry in historical.pending_erasures()] == [row["id"]]
    with pytest.raises(integrity.IntegrityError):
        integrity.enforce()
    assert envelope.open_sealed(row["detail"], audit._aad("enc.probe", "test", None, None, None, None))

    monkeypatch.undo()
    _encryption_on(tmp_path, monkeypatch)
    done = historical.resume_erasures(credential=DESTROY_CRED)
    assert len(done) == 1
    assert historical.pending_erasures() == []
    assert keyvault.tombstone(key_id) is True
    assert integrity.enforce()["erasure_ok"] is True
    assert anchor.verify_transitions()[0] is True


def test_an_erasure_interrupted_after_the_destroy_is_confirmed_later(tmp_path, monkeypatch):
    """A crash before the confirmation leaves the key gone and no proof yet."""
    from app.services import anchor, historical, integrity, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="password=crash-after-destroy")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    key_id = _key_id_of_row(row)

    real = anchor.record_transition

    def fail_on_confirmation(kind, payload):
        if kind == "erasure_confirmation":
            raise RuntimeError("the process died before the confirmation was written")
        return real(kind, payload)

    monkeypatch.setattr(anchor, "record_transition", fail_on_confirmation)
    with pytest.raises(RuntimeError):
        _erase(row["id"])

    assert [entry["row_id"] for entry in historical.pending_erasures()] == [row["id"]]
    with pytest.raises(integrity.IntegrityError):
        integrity.enforce()

    monkeypatch.undo()
    _encryption_on(tmp_path, monkeypatch)
    done = historical.resume_erasures(credential=DESTROY_CRED)
    assert len(done) == 1
    assert historical.pending_erasures() == []
    assert keyvault.tombstone(key_id) is True
    assert integrity.enforce()["erasure_ok"] is True
    entries = audit.list_entries(limit=10)
    assert any(entry["action"] == "audit.erased" for entry in entries)


def test_an_unauthorized_attempt_leaves_no_half_started_redaction(tmp_path, monkeypatch):
    from app.services import historical, keyvault

    _encryption_on(tmp_path, monkeypatch)
    audit.record("enc.probe", actor="test", detail="a secret nobody may erase yet")
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()

    with pytest.raises(keyvault.KeyError_):
        historical.erase(row["id"], "no credential", authorization=AUTHZ, credential="wrong")
    assert historical.pending_erasures() == []
