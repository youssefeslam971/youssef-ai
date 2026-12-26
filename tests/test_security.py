"""Security tests for the Phase 2.5 boundaries.

These test the protection itself, not the existence of an endpoint: the approval
gate is exercised through the executor (the execution boundary) as well as
through the HTTP API.
"""

import os
from pathlib import Path

import pytest

from app.agent import approvals as approvals_store
from app.db import connect
from app.tools.executor import ExecutionRequest, ToolExecutor
from app.tools.registry import build_default_registry


@pytest.fixture(scope="module")
def executor():
    return ToolExecutor(build_default_registry())


@pytest.fixture(scope="module")
def workspace(workspace_dir):
    path = Path(workspace_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def _run_tool(client, name, args):
    return client.post(f"/api/tools/{name}/run", json={"args": args})


def _request_approval(client, path, content="x"):
    response = _run_tool(client, "workspace_write", {"path": path, "content": content})
    assert response.status_code == 409, response.text
    return response.json()["approval"]


def _approve_without_running(approval_id):
    """Approve at the store level, so the approval stays approved and unused."""
    approved = approvals_store.decide(approval_id, "approved", "test", "")
    assert approved["status"] == "approved"
    return approved


def _age_approval(approval_id, hours=48):
    with connect() as c:
        c.execute(
            "UPDATE approvals SET created_at = datetime('now', ?) WHERE id = ?",
            (f"-{hours} hours", approval_id),
        )


# 1 ---------------------------------------------------------------------------
def test_expired_approval_cannot_authorize_a_write(client, executor, workspace):
    approval = _request_approval(client, "expired-target.txt", "should not appear")
    _approve_without_running(approval["id"])
    _age_approval(approval["id"])

    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "expired-target.txt", "content": "should not appear"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert result.ok is False
    assert result.decision == "deny"
    assert "expired" in (result.error or "")
    assert not (workspace / "expired-target.txt").exists()


# 2 ---------------------------------------------------------------------------
def test_approval_for_one_file_cannot_authorize_another(client, executor, workspace):
    approval = _request_approval(client, "allowed.txt", "allowed content")
    _approve_without_running(approval["id"])

    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "other.txt", "content": "allowed content"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert result.ok is False
    assert "different arguments" in (result.error or "")
    assert not (workspace / "other.txt").exists()


# 3 ---------------------------------------------------------------------------
def test_approval_is_bound_to_one_tool(client):
    approval = _request_approval(client, "bound.txt", "bound")
    _approve_without_running(approval["id"])

    with pytest.raises(approvals_store.ApprovalError) as excinfo:
        approvals_store.consume(approval["id"], "workspace_list", {"path": ""})
    assert "different tool" in str(excinfo.value)


# 4 ---------------------------------------------------------------------------
def test_approval_cannot_be_used_twice(client, executor, workspace):
    approval = _request_approval(client, "once.txt", "once")
    approved = client.post(f"/api/approvals/{approval['id']}/approve", json={})
    assert approved.status_code == 200
    assert approved.json()["executed"]["ok"] is True

    second = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "once.txt", "content": "once"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert second.ok is False
    assert second.decision == "deny"
    assert "already" in (second.error or "")


# 5 ---------------------------------------------------------------------------
def test_task_cannot_resume_after_rejection(client):
    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف rejected-resume.txt فيه "x"'}).json()
    assert created["status"] == "awaiting_approval"
    approval = created["approvals"][0]
    rejected = client.post(f"/api/approvals/{approval['id']}/reject", json={"note": "no"})
    assert rejected.json()["task"]["status"] == "rejected"

    resume = client.post(f"/api/agent/tasks/{created['id']}/resume")
    assert resume.status_code == 409


# 6 ---------------------------------------------------------------------------
def test_malformed_arguments_never_reach_the_tool(client):
    wrong_type = _run_tool(client, "workspace_write", {"path": 123, "content": "x"})
    assert wrong_type.status_code == 400

    unknown_key = _run_tool(client, "workspace_write", {"path": "a.txt", "content": "x", "evil": True})
    assert unknown_key.status_code == 400

    missing = _run_tool(client, "workspace_read", {})
    assert missing.status_code == 400
    assert "missing required argument" in missing.json()["detail"]

    not_an_object = client.post("/api/tools/workspace_write/run", json={"args": "nope"})
    assert not_an_object.status_code in (400, 422)


# 7 ---------------------------------------------------------------------------
def test_symlink_cannot_escape_the_workspace(client, workspace):
    outside = workspace.parent / "outside-secret.txt"
    outside.write_text("secret", encoding="utf-8")
    link = workspace / "escape-link"
    try:
        if link.exists() or link.is_symlink():
            link.unlink()
        os.symlink(outside, link)
    except (OSError, NotImplementedError, AttributeError):
        pytest.skip("symlinks are not available on this platform")

    read = _run_tool(client, "workspace_read", {"path": "escape-link"})
    assert read.status_code == 400
    assert "symbolic links" in read.json()["detail"]

    pending = _run_tool(client, "workspace_write", {"path": "escape-link", "content": "overwritten"})
    assert pending.status_code == 409
    approved = client.post(f"/api/approvals/{pending.json()['approval']['id']}/approve", json={})
    assert approved.json()["executed"]["ok"] is False
    assert "symbolic links" in approved.json()["executed"]["error"]
    assert outside.read_text(encoding="utf-8") == "secret"


def test_symlinked_directory_cannot_be_used_as_a_way_out(client, workspace):
    outside_dir = workspace.parent / "outside-dir"
    outside_dir.mkdir(exist_ok=True)
    link = workspace / "escape-dir"
    try:
        if link.exists() or link.is_symlink():
            link.unlink()
        os.symlink(outside_dir, link)
    except (OSError, NotImplementedError, AttributeError):
        pytest.skip("symlinks are not available on this platform")

    pending = _run_tool(client, "workspace_write", {"path": "escape-dir/file.txt", "content": "x"})
    assert pending.status_code == 409
    approved = client.post(f"/api/approvals/{pending.json()['approval']['id']}/approve", json={})
    assert approved.json()["executed"]["ok"] is False
    assert not (outside_dir / "file.txt").exists()


# 8 ---------------------------------------------------------------------------
def test_failed_write_does_not_report_success(client, executor, workspace):
    target_dir = workspace / "a-directory"
    target_dir.mkdir(exist_ok=True)

    approval = _request_approval(client, "a-directory", "content")
    _approve_without_running(approval["id"])

    result = executor.execute(
        ExecutionRequest(
            tool="workspace_write",
            args={"path": "a-directory", "content": "content"},
            approval_id=approval["id"],
            actor="test",
        )
    )
    assert result.ok is False
    assert result.error
    assert target_dir.is_dir()


# 9 ---------------------------------------------------------------------------
def test_approval_state_survives_a_restart(client):
    approval = _request_approval(client, "restart.txt", "survives")
    from app.db import init_db

    init_db()  # what a fresh process does on startup
    stored = approvals_store.get(approval["id"])
    assert stored is not None
    assert stored["status"] == "pending"
    assert stored["used"] is False


# 10 --------------------------------------------------------------------------
def test_direct_tool_execution_cannot_bypass_the_approval_gate(client, workspace):
    response = _run_tool(client, "workspace_write", {"path": "bypass.txt", "content": "no"})
    assert response.status_code == 409
    assert not (workspace / "bypass.txt").exists()

    # The gate lives inside the executor: a caller that skips the API is refused too.
    executor = ToolExecutor(build_default_registry())
    result = executor.execute(
        ExecutionRequest(tool="workspace_write", args={"path": "bypass.txt", "content": "no"}, actor="test")
    )
    assert result.ok is False
    assert result.decision == "require_approval"
    assert not (workspace / "bypass.txt").exists()


# 11 --------------------------------------------------------------------------
def test_unknown_tool_is_denied_by_policy(executor):
    result = executor.execute(ExecutionRequest(tool="delete_everything", args={}, actor="test"))
    assert result.ok is False
    assert result.decision == "deny"
    assert "unknown tool" in (result.error or "")


# 12 --------------------------------------------------------------------------
def test_audit_log_records_decisions(client):
    _run_tool(client, "calculator", {"expression": "2+2"})
    _run_tool(client, "workspace_write", {"path": "audited.txt", "content": "x"})
    _run_tool(client, "no_such_tool", {})

    response = client.get("/api/audit")
    assert response.status_code == 200
    entries = response.json()["entries"]
    assert entries, "the audit log should not be empty"
    outcomes = {entry["outcome"] for entry in entries}
    assert "ok" in outcomes
    assert "approval_requested" in outcomes
    assert "denied" in outcomes


# 13 --------------------------------------------------------------------------
def test_planner_has_no_execution_authority():
    import app.agent.planner as planner_module

    source = Path(planner_module.__file__).read_text(encoding="utf-8")
    assert "executor" not in source
    assert "ToolRegistry" not in source
    assert "subprocess" not in source
    planner = planner_module.BasicPlanner()
    assert not hasattr(planner, "execute")
    assert not hasattr(planner, "registry")


# 14 --------------------------------------------------------------------------
def test_agent_task_fails_closed_when_the_write_fails(client, workspace):
    target_dir = workspace / "blocked-dir.txt"
    target_dir.mkdir(exist_ok=True)

    created = client.post("/api/agent/run", json={"goal": 'اكتب ملف blocked-dir.txt فيه "x"'}).json()
    assert created["status"] == "awaiting_approval"
    approval = created["approvals"][0]

    approved = client.post(f"/api/approvals/{approval['id']}/approve", json={})
    task = approved.json()["task"]
    assert task["status"] == "failed"
