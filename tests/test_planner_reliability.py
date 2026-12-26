"""The planner against the mistake small models actually make, and what a listing shows.

The model is mocked here: each test feeds the exact shape a real small model
returned in a measured run, so the regression stays pinned without an engine.
Nothing here proves a real model runs; the real runs are recorded separately.

What is proven: a listing that puts the workspace's own name in path is refused
before anything executes, the refusal tells the model what to change, a refused
plan leaves no side effect, and a listing shows the real file names instead of a
count.
"""

import json
from pathlib import Path

import pytest

from app.agent.llm_planner import LLMPlanner, PlanRejected
from app.agent.orchestrator import Orchestrator


def _reply(steps) -> str:
    return json.dumps({"steps": steps}, ensure_ascii=False)


# This is the plan qwen2.5:1.5b produced for "اعرض ملفات مساحة العمل" every time
# in the measured runs: it copied the phrase "مساحة العمل" into path, so the tool
# looked for a folder named workspace inside the workspace and the task died with
# "folder does not exist".
BAD_LISTING = _reply(
    [
        {
            "action": "tool",
            "tool": "workspace_list",
            "args": {"path": "workspace"},
            "description": "عرض محتويات مساحة العمل",
        },
        {"action": "answer", "description": "النتيجة: {{prev}}"},
    ]
)


def _ws(workspace_dir) -> Path:
    """The session workspace, created on demand: conftest names it but does not make it."""
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _orchestrator(reply: str) -> Orchestrator:
    return Orchestrator(planner=LLMPlanner(client=lambda prompt: reply))


def test_the_workspace_name_in_path_is_refused_and_the_model_is_told_what_to_change():
    prompts: list[str] = []

    def client(prompt: str) -> str:
        prompts.append(prompt)
        return BAD_LISTING

    with pytest.raises(PlanRejected) as refusal:
        LLMPlanner(client=client).plan("اعرض ملفات مساحة العمل")

    assert "omit path" in str(refusal.value)
    assert len(prompts) == 2, "a refusal must earn exactly one corrective attempt"
    assert "omit path" in prompts[1], "the correction prompt must carry the fix, not only the fault"


def test_a_dot_or_an_empty_path_is_refused_the_same_way():
    for value in (".", "", "/"):
        reply = _reply(
            [{"action": "tool", "tool": "workspace_list", "args": {"path": value}, "description": "اعرض"}]
        )
        with pytest.raises(PlanRejected) as refusal:
            LLMPlanner(client=lambda prompt: reply).plan("اعرض الملفات")
        assert "omit path" in str(refusal.value)


def test_a_subfolder_path_is_still_allowed():
    reply = _reply(
        [
            {"action": "tool", "tool": "workspace_list", "args": {"path": "docs"}, "description": "اعرض"},
            {"action": "answer", "description": "النتيجة: {{prev}}"},
        ]
    )
    steps = LLMPlanner(client=lambda prompt: reply).plan("اعرض ملفات مجلد docs")
    assert steps[0].args == {"path": "docs"}


def test_a_refused_plan_never_reaches_the_executor(client, workspace_dir):
    root = _ws(workspace_dir)
    before = sorted(path.name for path in root.iterdir())

    task = _orchestrator(BAD_LISTING).run("اعرض ملفات مساحة العمل")

    assert task["status"] == "failed"
    assert not [step for step in task["steps"] if step["status"] == "completed"], "no step may run"
    assert not task["approvals"], "a refused plan must not create an approval"
    after = sorted(path.name for path in root.iterdir())
    assert after == before, "a refused plan must leave the workspace exactly as it was"


def test_the_prompt_carries_a_complete_listing_example_with_empty_args():
    prompt = LLMPlanner().prompt("اعرض ملفات مساحة العمل", 5)
    assert "Complete examples of accepted plans" in prompt
    assert '"tool": "workspace_list", "args": {}' in prompt
    assert "workspace_write" in prompt and '"content":' in prompt


def test_a_listing_shows_the_real_file_names(client, workspace_dir):
    root = _ws(workspace_dir)
    for name in ("alpha.txt", "beta.txt", "gamma.txt"):
        (root / name).write_text("x", encoding="utf-8")
    reply = _reply(
        [
            {"action": "tool", "tool": "workspace_list", "args": {}, "description": "اعرض"},
            {"action": "answer", "description": "النتيجة: {{prev}}"},
        ]
    )
    task = _orchestrator(reply).run("اعرض ملفات مساحة العمل")

    assert task["status"] == "completed", task
    for name in ("alpha.txt", "beta.txt", "gamma.txt"):
        assert name in task["result"], f"{name} must appear in the answer, not only in the count"


def test_an_empty_folder_says_it_is_empty(client, workspace_dir):
    empty = _ws(workspace_dir) / "empty-folder"
    empty.mkdir(exist_ok=True)
    reply = _reply(
        [
            {"action": "tool", "tool": "workspace_list", "args": {"path": "empty-folder"}, "description": "اعرض"},
            {"action": "answer", "description": "النتيجة: {{prev}}"},
        ]
    )
    task = _orchestrator(reply).run("اعرض ملفات مجلد empty-folder")

    assert task["status"] == "completed", task
    assert "فارغ" in task["result"]


def test_a_folder_with_many_files_names_them_and_says_how_many_more(client, workspace_dir):
    crowded = _ws(workspace_dir) / "crowded"
    crowded.mkdir(exist_ok=True)
    for index in range(23):
        (crowded / f"file-{index:02d}.txt").write_text("x", encoding="utf-8")
    reply = _reply(
        [
            {"action": "tool", "tool": "workspace_list", "args": {"path": "crowded"}, "description": "اعرض"},
            {"action": "answer", "description": "النتيجة: {{prev}}"},
        ]
    )
    task = _orchestrator(reply).run("اعرض ملفات مجلد crowded")

    assert task["status"] == "completed", task
    assert "file-00.txt" in task["result"]
    assert "23" in task["result"]
    assert "غيرها" in task["result"], "past the cap the answer must say how many more there are"
