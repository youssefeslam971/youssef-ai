"""Phase 2: tools, the approval gate and the agent orchestrator."""


def _run_tool(client, name, args):
    return client.post(f"/api/tools/{name}/run", json={"args": args})


def test_tool_list(client):
    response = client.get("/api/tools")
    assert response.status_code == 200
    body = response.json()
    names = {tool["name"] for tool in body["tools"]}
    assert {"calculator", "workspace_list", "workspace_read", "workspace_write"} <= names
    write_tool = next(tool for tool in body["tools"] if tool["name"] == "workspace_write")
    assert write_tool["needs_approval"] is True


def test_unknown_tool_returns_404(client):
    assert _run_tool(client, "rm_rf", {}).status_code == 404


def test_calculator(client):
    response = _run_tool(client, "calculator", {"expression": "12*(3+4)"})
    assert response.status_code == 200
    assert response.json()["output"] == 84


def test_calculator_refuses_python_code(client):
    response = _run_tool(client, "calculator", {"expression": "__import__('os').system('ls')"})
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "function not allowed" in detail or "not valid arithmetic" in detail


def test_calculator_refuses_division_by_zero(client):
    response = _run_tool(client, "calculator", {"expression": "1/0"})
    assert response.status_code == 400
    assert "division by zero" in response.json()["detail"]


def test_calculator_refuses_huge_power(client):
    response = _run_tool(client, "calculator", {"expression": "9**99999"})
    assert response.status_code == 400


def test_workspace_write_waits_for_approval(client):
    pending = _run_tool(client, "workspace_write", {"path": "approval-test.txt", "content": "hello"})
    assert pending.status_code == 409
    approval = pending.json()["approval"]
    assert approval["status"] == "pending"

    listing = _run_tool(client, "workspace_list", {"path": ""}).json()["output"]
    assert "approval-test.txt" not in [entry["name"] for entry in listing["entries"]]

    approved = client.post(f"/api/approvals/{approval['id']}/approve", json={})
    assert approved.status_code == 200
    assert approved.json()["executed"]["ok"] is True

    read = _run_tool(client, "workspace_read", {"path": "approval-test.txt"})
    assert read.status_code == 200
    assert read.json()["output"]["content"] == "hello"


def test_workspace_refuses_path_traversal(client):
    response = _run_tool(client, "workspace_read", {"path": "../../etc/passwd"})
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "escapes the workspace" in detail or "parent directory references" in detail


def test_workspace_refuses_absolute_path(client):
    response = _run_tool(client, "workspace_read", {"path": "/etc/passwd"})
    assert response.status_code == 400


def test_agent_completes_calculator_goal(client):
    response = client.post("/api/agent/run", json={"goal": "احسب 12*(3+4)"})
    assert response.status_code == 200
    task = response.json()
    assert task["status"] == "completed"
    assert "84" in (task["result"] or "")
    assert task["steps"][0]["tool"] == "calculator"


def test_agent_pauses_then_completes_after_approval(client):
    response = client.post("/api/agent/run", json={"goal": 'اكتب ملف note.txt فيه "مرحبا بالعالم"'})
    assert response.status_code == 200
    task = response.json()
    assert task["status"] == "awaiting_approval"
    assert task["approvals"], "expected a pending approval"
    approval = task["approvals"][0]
    assert approval["tool"] == "workspace_write"

    # Nothing was written while the approval was pending.
    assert _run_tool(client, "workspace_read", {"path": "note.txt"}).status_code == 400

    approved = client.post(f"/api/approvals/{approval['id']}/approve", json={})
    assert approved.status_code == 200
    finished = approved.json()["task"]
    assert finished["status"] == "completed"

    read = _run_tool(client, "workspace_read", {"path": "note.txt"})
    assert read.json()["output"]["content"] == "مرحبا بالعالم"


def test_agent_rejection_stops_the_task(client):
    response = client.post("/api/agent/run", json={"goal": 'اكتب ملف blocked.txt فيه "x"'})
    task = response.json()
    assert task["status"] == "awaiting_approval"
    approval = task["approvals"][0]

    rejected = client.post(f"/api/approvals/{approval['id']}/reject", json={"note": "مش عايز"})
    assert rejected.status_code == 200
    assert rejected.json()["task"]["status"] == "rejected"
    assert _run_tool(client, "workspace_read", {"path": "blocked.txt"}).status_code == 400


def test_agent_rejects_empty_goal(client):
    assert client.post("/api/agent/run", json={"goal": ""}).status_code == 422


def test_agent_task_endpoints(client):
    created = client.post("/api/agent/run", json={"goal": "احسب 2+2"}).json()
    task_id = created["id"]

    fetched = client.get(f"/api/agent/tasks/{task_id}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == task_id

    listing = client.get("/api/agent/tasks")
    assert listing.status_code == 200
    assert any(item["id"] == task_id for item in listing.json()["tasks"])

    assert client.get("/api/agent/tasks/999999").status_code == 404
    assert client.post("/api/agent/tasks/999999/resume").status_code == 404


def test_resume_on_finished_task_is_refused(client):
    created = client.post("/api/agent/run", json={"goal": "احسب 5*5"}).json()
    assert created["status"] == "completed"
    assert client.post(f"/api/agent/tasks/{created['id']}/resume").status_code == 409


def test_completed_task_is_saved_as_memory(client):
    client.post("/api/agent/run", json={"goal": "احسب 7*7"})
    memories = client.get("/api/memories").json()
    assert any("مهمة الوكيل" in item["content"] for item in memories)


def test_approvals_listing(client):
    response = client.get("/api/approvals")
    assert response.status_code == 200
    assert "approvals" in response.json()
