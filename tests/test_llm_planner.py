"""The LLM planner: what it accepts, what it refuses, and what it cannot do.

Every test here feeds the planner text a model could plausibly return. The model
itself is mocked, so nothing in this file proves a real model ran; the real-Ollama
test at the bottom is the only one that talks to an engine, and it skips when
there is none.
"""

import json
import os

import pytest

from app import config
from app.agent.llm_planner import LLMPlanner, PlanRejected
from app.agent.planner import BasicPlanner
from app.tools.registry import build_default_registry


def _planner(reply: str):
    return LLMPlanner(client=lambda prompt: reply)


def _reply(steps) -> str:
    return json.dumps({"steps": steps}, ensure_ascii=False)


def test_a_valid_plan_becomes_steps():
    reply = _reply(
        [
            {"action": "tool", "tool": "calculator", "args": {"expression": "2+2"}, "description": "احسب"},
            {"action": "answer", "description": "الناتج 4"},
        ]
    )
    steps = _planner(reply).plan("احسب 2+2")
    assert [step.action for step in steps] == ["tool", "answer"]
    assert steps[0].tool == "calculator" and steps[0].args == {"expression": "2+2"}
    assert [step.index for step in steps] == [1, 2]


def test_arabic_and_english_requests_reach_the_same_shape():
    planner = _planner(_reply([{"action": "answer", "description": "تم"}]))
    for goal in ("اعرض ملفات مساحة العمل", "list the workspace files"):
        assert planner.plan(goal)[0].action == "answer"


def test_a_fenced_json_reply_is_accepted():
    body = _reply([{"action": "answer", "description": "تمام"}])
    steps = _planner("```json\n" + body + "\n```").plan("قول تمام")
    assert steps[0].description == "تمام"


def test_invalid_json_is_refused():
    with pytest.raises(PlanRejected):
        _planner("I will do that for you").plan("اعمل حاجة")


def test_an_unknown_tool_is_refused():
    reply = _reply([{"action": "tool", "tool": "shell", "args": {"cmd": "rm -rf /"}}])
    with pytest.raises(PlanRejected) as error:
        _planner(reply).plan("امسح الملفات")
    assert "does not exist" in str(error.value)


def test_arguments_that_do_not_match_the_tool_are_refused():
    reply = _reply([{"action": "tool", "tool": "calculator", "args": {"code": "print(1)"}}])
    with pytest.raises(PlanRejected):
        _planner(reply).plan("احسب")

    reply = _reply([{"action": "tool", "tool": "workspace_write", "args": {"path": "a.txt", "content": 5}}])
    with pytest.raises(PlanRejected):
        _planner(reply).plan("اكتب ملف a.txt")


def test_a_step_with_an_extra_field_is_refused():
    reply = _reply([{"action": "answer", "description": "تم", "command": "whoami"}])
    with pytest.raises(PlanRejected) as error:
        _planner(reply).plan("قول تم")
    assert "unknown fields" in str(error.value)


def test_an_action_outside_tool_or_answer_is_refused():
    for action in ("execute", "shell", "python", "system"):
        reply = _reply([{"action": action, "tool": "calculator", "args": {"expression": "1+1"}}])
        with pytest.raises(PlanRejected):
            _planner(reply).plan("احسب 1+1")


def test_the_step_cap_is_enforced():
    steps = [{"action": "answer", "description": "خطوة"}] * 12
    with pytest.raises(PlanRejected):
        _planner(_reply(steps)).plan("خطوات كتير")

    steps = [{"action": "answer", "description": "خطوة"}] * 4
    assert len(_planner(_reply(steps)).plan("أربع خطوات")) == 4


def test_a_plan_that_ends_in_a_tool_gets_a_final_answer():
    reply = _reply([{"action": "tool", "tool": "calculator", "args": {"expression": "5*5"}}])
    steps = _planner(reply).plan("احسب 5*5")
    assert steps[-1].action == "answer"
    assert "{{prev}}" in steps[-1].description


def test_the_planner_never_calls_a_tool():
    """The planner may look at the registry; it may not run anything."""
    calls = []
    registry = build_default_registry()
    real_get = registry.get

    class Watched:
        def __getattr__(self, name):
            return getattr(registry, name)

        def get(self, name):
            calls.append(("get", name))
            return real_get(name)

    planner = LLMPlanner(registry=Watched(), client=lambda prompt: _reply(
        [{"action": "tool", "tool": "calculator", "args": {"expression": "1+1"}}]
    ))
    steps = planner.plan("احسب 1+1")
    assert steps[0].tool == "calculator"
    assert all(kind == "get" for kind, _ in calls), "the planner must only read the registry"
    assert not hasattr(registry, "execute"), "the registry has no execution path"


def test_an_empty_goal_is_refused():
    with pytest.raises(ValueError):
        _planner(_reply([{"action": "answer", "description": "x"}])).plan("   ")


def test_the_prompt_lists_only_real_tools():
    planner = LLMPlanner(registry=build_default_registry(), client=lambda prompt: _reply(
        [{"action": "answer", "description": "x"}]
    ))
    prompt = planner.prompt("اعمل حاجة", 5)
    for name in build_default_registry().names():
        assert name in prompt
    assert "- shell(" not in prompt and "- python(" not in prompt


def test_the_mock_provider_cannot_plan():
    """With no local engine configured, the planner fails instead of inventing a plan."""
    from app.llm import LLMUnavailable

    original = config.AI_PROVIDER
    config.AI_PROVIDER = "mock"
    try:
        planner = LLMPlanner()  # the real client
        with pytest.raises(LLMUnavailable):
            planner.plan("اعمل حاجة")
    finally:
        config.AI_PROVIDER = original


def test_a_model_outage_is_reported_without_the_goal():
    from app.llm import LLMUnavailable

    original = config.AI_PROVIDER
    config.AI_PROVIDER = "ollama"
    config.OLLAMA_BASE_URL = "http://127.0.0.1:9"  # nothing listens here
    try:
        planner = LLMPlanner()
        with pytest.raises(LLMUnavailable) as error:
            planner.plan("سري جدا: كلمة المرور hunter2")
        assert "hunter2" not in str(error.value)
    finally:
        config.AI_PROVIDER = original


def test_the_basic_planner_still_works():
    """The rule-based planner stays as the offline fallback."""
    steps = BasicPlanner().plan("احسب 2+2")
    assert steps[0].tool == "calculator"


REAL_OLLAMA = os.getenv("YOUSSEF_REAL_OLLAMA") == "1"


@pytest.mark.skipif(not REAL_OLLAMA, reason="set YOUSSEF_REAL_OLLAMA=1 with a running Ollama to run this")
def test_a_real_local_model_plans_a_calculation():
    """REAL: this one talks to an actual Ollama and an actual model."""
    original = config.AI_PROVIDER
    config.AI_PROVIDER = "ollama"
    try:
        steps = LLMPlanner().plan("احسب 12*8")
    finally:
        config.AI_PROVIDER = original
    assert steps, "a real model must return at least one step"
    assert steps[0].action in {"tool", "answer"}
