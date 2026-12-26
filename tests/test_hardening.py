"""Checks that came out of the second architecture review.

Each one tests a specific claim about the security boundary, not the existence
of an endpoint.
"""

from pathlib import Path

import pytest

from app.agent import approvals as approvals_store
from app.db import connect
from app.services import audit
from app.tools.base import Tool
from app.tools.executor import ExecutionRequest, ToolExecutor
from app.tools.registry import ToolRegistry, build_default_registry

APP_DIR = Path(__file__).resolve().parents[1] / "app"


@pytest.fixture(scope="module")
def executor():
    return ToolExecutor(build_default_registry())


def test_registry_has_no_execute_method():
    registry = build_default_registry()
    assert not hasattr(registry, "execute"), "the registry must not run tools"


def test_only_the_executor_calls_tool_run():
    offenders = []
    for path in APP_DIR.rglob("*.py"):
        # executor.py owns the boundary; isolation.py is the same boundary in a
        # child process, and base.py is where a tool runs its own function.
        if path.name in {"executor.py", "base.py", "isolation.py"}:
            continue
        source = path.read_text(encoding="utf-8")
        if "tool.run(" in source or ".run(args" in source or ".run(cleaned" in source:
            offenders.append(path.name)
    assert offenders == [], f"tool.run() reached outside the executor: {offenders}"


def test_registering_a_duplicate_tool_is_refused():
    registry = ToolRegistry()
    tool = Tool(name="probe", description="x", params={}, func=lambda: "ok")
    registry.register(tool)
    with pytest.raises(ValueError):
        registry.register(tool)


def test_approval_is_bound_to_its_task(client):
    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف task-bound.txt فيه "x"'}).json()
    approval = created["approvals"][0]
    approvals_store.decide(approval["id"], "approved", "test", "")

    with pytest.raises(approvals_store.ApprovalError) as excinfo:
        approvals_store.consume(
            approval["id"],
            "workspace_write",
            {"path": "task-bound.txt", "content": "x"},
            task_id=created["id"] + 999,
        )
    assert "different task" in str(excinfo.value)


def test_nested_directories_work_through_the_fd_walk(client, workspace_dir):
    root = Path(workspace_dir)
    pending = client.post(
        "/api/tools/workspace_write/run",
        json={"args": {"path": "a/b/c.txt", "content": "nested"}},
    )
    approval = pending.json()["approval"]
    client.post(f"/api/approvals/{approval['id']}/approve", json={})

    assert (root / "a" / "b" / "c.txt").read_text(encoding="utf-8") == "nested"
    read = client.post("/api/tools/workspace_read/run", json={"args": {"path": "a/b/c.txt"}})
    assert read.status_code == 200
    assert read.json()["output"]["content"] == "nested"


def test_audit_chain_verifies(client):
    client.post("/api/tools/calculator/run", json={"args": {"expression": "3*3"}})
    ok, message = audit.verify_chain()
    assert ok is True, message


def test_audit_tampering_is_detected(client):
    client.post("/api/tools/calculator/run", json={"args": {"expression": "4*4"}})
    with connect() as c:
        row = c.execute("SELECT id, detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        c.execute("UPDATE audit_log SET detail='tampered' WHERE id=?", (row["id"],))

    try:
        ok, message = audit.verify_chain()
        assert ok is False
        assert "does not match" in message
    finally:
        # Put the row back: the log is shared with the rest of the suite and a
        # deliberate edit here must not make later checks fail.
        with connect() as c:
            c.execute("UPDATE audit_log SET detail=? WHERE id=?", (row["detail"], row["id"]))
        assert audit.verify_chain()[0] is True


def test_audit_redacts_secret_looking_text():
    audit.record("tool.execute", actor="test", tool="probe", detail="api_key=sk-abcdef1234567890 leaked")
    with connect() as c:
        row = c.execute("SELECT detail FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    assert "sk-abcdef1234567890" not in row["detail"]
    assert "***" in row["detail"]


def test_approval_expiry_is_part_of_the_claim(client, executor):
    pending = client.post(
        "/api/tools/workspace_write/run", json={"args": {"path": "claim-expiry.txt", "content": "x"}}
    )
    approval = pending.json()["approval"]
    approvals_store.decide(approval["id"], "approved", "test", "")
    with connect() as c:
        c.execute(
            "UPDATE approvals SET created_at = datetime('now', '-48 hours') WHERE id=?",
            (approval["id"],),
        )

    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "claim-expiry.txt", "content": "x"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert result.ok is False
    assert "expired" in (result.error or "")
