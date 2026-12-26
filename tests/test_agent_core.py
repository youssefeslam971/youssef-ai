"""Agent Core: the LLM planner inside the real loop, and result verification.

The model is mocked here, so nothing below proves a real model ran. What is
proven: the plan the model returns is validated before anything runs, the
executor stays the only execution path, the approval gate cannot be skipped, a
planner failure fails the task, and a tool that lies about its result is caught.
"""

import json

import pytest

from app import config
from app.agent.orchestrator import FAILED, Orchestrator
from app.agent.llm_planner import LLMPlanner
from app.agent.verify import verify_result
from app.tools.registry import build_default_registry


def _reply(steps) -> str:
    return json.dumps({"steps": steps}, ensure_ascii=False)


def _orchestrator(reply: str) -> Orchestrator:
    planner = LLMPlanner(client=lambda prompt: reply)
    return Orchestrator(planner=planner)


def test_the_llm_plan_runs_through_the_executor(client):
    orchestrator = _orchestrator(
        _reply(
            [
                {"action": "tool", "tool": "calculator", "args": {"expression": "7*6"}, "description": "احسب"},
                {"action": "answer", "description": "الناتج {{prev}}"},
            ]
        )
    )
    task = orchestrator.run("احسب 7*6")
    assert task["status"] == "completed", task
    assert task["steps"][0]["tool"] == "calculator"
    assert task["steps"][0]["status"] == "done"
    assert "42" in str(task["result"])


def test_a_write_from_the_llm_still_needs_approval(client):
    orchestrator = _orchestrator(
        _reply(
            [
                {
                    "action": "tool",
                    "tool": "workspace_write",
                    "args": {"path": "core-approval.txt", "content": "hello"},
                    "description": "اكتب الملف",
                }
            ]
        )
    )
    task = orchestrator.run('اكتب ملف core-approval.txt فيه "hello"')
    assert task["status"] == "awaiting_approval", task
    assert task["approvals"], "the approval gate must still be the only way to write"
    assert task["steps"][0]["status"] in ("pending", "awaiting_approval")


def test_a_planner_failure_fails_the_task_instead_of_falling_back(client):
    class Broken:
        def plan(self, goal, max_steps=None):
            raise RuntimeError("the model is down")

    task = Orchestrator(planner=Broken()).run("اعمل حاجة")
    assert task["status"] == FAILED
    assert "planner could not produce a valid plan" in (task["error"] or "")
    assert task["plan"] == []


def test_an_invalid_plan_fails_the_task(client):
    orchestrator = _orchestrator(_reply([{"action": "tool", "tool": "shell", "args": {"cmd": "id"}}]))
    task = orchestrator.run("نفذ أمر")
    assert task["status"] == FAILED


def test_a_write_that_did_not_land_is_caught():
    """The tool reports success; the verifier checks the file itself."""
    ok, why = verify_result(
        "workspace_write", {"path": "never-written.txt", "content": "x"}, {"path": "never-written.txt"}
    )
    assert ok is False
    assert "not there" in why


def test_the_verifier_accepts_a_real_write(workspace_dir):
    target = workspace_dir / "verified.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("hello", encoding="utf-8")
    ok, why = verify_result("workspace_write", {"path": "verified.txt", "content": "hello"}, {"path": "verified.txt"})
    assert ok is True, why


def test_the_verifier_refuses_a_mismatched_write(workspace_dir):
    target = workspace_dir / "mismatch.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("something else", encoding="utf-8")
    ok, why = verify_result("workspace_write", {"path": "mismatch.txt", "content": "hello"}, {"path": "mismatch.txt"})
    assert ok is False and "does not match" in why


def test_the_verifier_refuses_a_listing_that_is_not_a_list():
    ok, _ = verify_result("workspace_list", {"path": ""}, "a string")
    assert ok is False


def test_the_planner_choice_comes_from_configuration(monkeypatch):
    monkeypatch.setattr(config, "AGENT_PLANNER", "llm")
    assert isinstance(Orchestrator().planner, LLMPlanner)
    monkeypatch.setattr(config, "AGENT_PLANNER", "basic")
    assert not isinstance(Orchestrator().planner, LLMPlanner)


def test_the_executor_is_still_the_only_execution_path():
    """No planner and no registry can execute; only the executor can."""
    registry = build_default_registry()
    assert not hasattr(registry, "execute")
    assert not hasattr(LLMPlanner(registry=registry), "execute")


def test_the_runtime_status_says_what_is_running(client):
    response = client.get("/api/runtime/status")
    assert response.status_code == 200
    body = response.json()
    assert "provider" in body and "ok" in body and "reason" in body
    assert "models" in body
    # In the test environment the provider is the mock, so nothing pretends a
    # model is running.
    assert body["engine"] in {"none", "ollama"}


def test_a_refused_plan_gets_one_corrective_attempt():
    replies = [
        json.dumps({"steps": [{"action": "calculator", "args": {"expression": "1+1"}}]}),
        json.dumps({"steps": [{"action": "tool", "tool": "calculator", "args": {"expression": "1+1"}}]}),
    ]
    prompts = []

    def client(prompt):
        prompts.append(prompt)
        return replies[min(len(prompts), 2) - 1]

    steps = LLMPlanner(client=client).plan("احسب 1+1")
    assert steps[0].tool == "calculator"
    assert len(prompts) == 2, "exactly one corrective attempt, never a loop"
    assert "refused" in prompts[1]


def test_two_refusals_fail_the_plan():
    bad = json.dumps({"steps": [{"action": "calculator", "args": {"expression": "1+1"}}]})
    with pytest.raises(Exception):
        LLMPlanner(client=lambda prompt: bad).plan("احسب 1+1")


def test_a_write_with_no_content_is_refused_by_the_verifier(workspace_dir):
    target = workspace_dir / "empty.txt"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("", encoding="utf-8")
    ok, why = verify_result("workspace_write", {"path": "empty.txt", "content": ""}, {"path": "empty.txt"})
    assert ok is False
    assert "no content" in why


def test_the_prompt_marks_content_as_required_even_though_the_tool_defaults_it():
    planner = LLMPlanner(registry=build_default_registry(), client=lambda prompt: "{}")
    prompt = planner.prompt("اكتب ملف a.txt فيه hello", 5)
    write_block = prompt.split("- workspace_write")[1].split("- workspace_read")[0]
    assert "FILE_NAME_FROM_THE_REQUEST" in write_block
    assert "content" in write_block


def test_the_correction_carries_a_shape_the_model_can_copy():
    bad = json.dumps({"steps": [{"action": "workspace_write", "args": {"path": "a.txt"}}]})
    prompts = []

    def client(prompt):
        prompts.append(prompt)
        return bad

    with pytest.raises(Exception):
        LLMPlanner(client=client).plan('اكتب ملف a.txt فيه "hello"')
    assert len(prompts) == 2
    assert '"action": "tool"' in prompts[1], "the retry must show the accepted shape"
    assert "workspace_write" in prompts[1]


def test_the_page_shows_an_engine_state(client):
    """The interface must say what the engine is doing, not fail silently."""
    page = client.get("/").text
    assert 'id="engine"' in page
    assert "/api/runtime/status" in page
    assert "setInterval(engine" in page
    assert "لن يتم التحويل تلقائيًا" in page, "the page must say there is no silent fallback"


def test_the_engine_state_is_visible_to_the_interface(client):
    body = client.get("/api/runtime/status").json()
    assert set(body) >= {"provider", "engine", "model", "ok", "reason", "models"}
