"""A planner backed by the local model, behind a gate it cannot talk its way past.

The model is asked for a JSON plan and nothing else. What comes back is treated
as untrusted text: it is parsed strictly, every step is checked against the tool
registry, and every argument is validated against the tool's own signature. A
plan that names an unknown tool, carries an extra field, or tries to add a step
type that is not "tool" or "answer" is refused whole rather than repaired.

The planner has no execution authority: it never calls a tool, and the only path
to a tool is the executor, which is where the approval gate lives.
"""

import json

from .. import config
from ..llm import complete_json
from ..tools.base import ToolError
from ..tools.registry import build_default_registry
from .planner import PlanStep

MAX_PLAN_STEPS = 10

STEP_KEYS = {"action", "tool", "args", "description"}

# Arguments a tool will accept a default for, but that a real request always
# supplies. Leaving them out produces an empty file, which is worse than a refusal.
SEMANTICALLY_REQUIRED = {"path", "content", "expression"}

PLANNER_SYSTEM = """You are the planner inside YOUSSEF AI.
You do not answer the user directly and you do not execute anything. You turn one
request into an ordered plan, as JSON, using only the tools listed below.

Rules you must follow:
- Reply with JSON only. No prose, no markdown, no code fences.
- The shape is {"steps": [{"action": "tool"|"answer", "tool": name, "args": {...}, "description": text}]}.
- A tool step uses exactly one tool from the list, with every argument from its "arguments" line and nothing extra.
- Never put a tool name in the action field: action is always "tool" or "answer", and the tool name goes in "tool".
- Copy the shape of the example given for the tool you use, and leave optional arguments out unless the request needs them.
- Match the intent: list files -> workspace_list, read a file -> workspace_read, create or write a file -> workspace_write, arithmetic -> calculator.
- Use the exact file name and the exact text the user gave. Never copy the file name from the example.
- Booleans are JSON true/false, never the strings "true"/"false".
- An answer step has no tool and no args; its description is the text to show the user.
- Use "answer" alone when no tool is needed, and never attach a tool or args to an answer step.
- You cannot run shell commands, python code, or anything that is not in the list.
- Keep the plan to the smallest number of steps that does the job, never more than <<LIMIT>>.
- Write descriptions in the language the user used.
"""


def _workspace_root_name() -> str:
    """The workspace folder's own name, which is never a valid listing path."""
    from pathlib import Path

    from .. import config

    return Path(str(config.WORKSPACE_DIR)).name or "workspace"


class PlanRejected(Exception):
    """Raised when the model's plan does not survive validation."""


def _loads(raw: str) -> dict:
    text = (raw or "").strip()
    if "```" in text:
        # A model that wraps JSON in a fence is common; take the object, nothing else.
        for part in text.split("```"):
            candidate = part.strip()
            start = candidate.find("{")
            if start != -1:
                text = candidate[start:]
                break
    try:
        data = json.loads(text)
    except ValueError:
        raise PlanRejected("the model did not return JSON") from None
    if not isinstance(data, dict):
        raise PlanRejected("the plan must be a JSON object")
    return data


class LLMPlanner:
    """Ask the local model for a plan, then decide whether it is allowed."""

    def __init__(self, registry=None, client=None, max_steps: int = MAX_PLAN_STEPS):
        self.registry = registry if registry is not None else build_default_registry()
        self.client = client or complete_json
        self.max_steps = max(1, min(int(max_steps), MAX_PLAN_STEPS))

    # ------------------------------------------------------------------ prompt
    def _tool_block(self) -> list[str]:
        """One line per tool, with the arguments it will actually accept.

        Required and optional arguments are separated by the tool's own
        signature, not by guesswork, and every tool gets a literal example of a
        step that would be accepted. A small model copies an example far more
        reliably than it reads a description.
        """
        import inspect

        lines = []
        for name in self.registry.names():
            tool = self.registry.get(name)
            params = tool.params or {}
            signature = inspect.signature(tool.func)
            required, optional = [], []
            for key, description in params.items():
                param = signature.parameters.get(key)
                has_default = param is not None and param.default is not inspect.Parameter.empty
                # A default does not make an argument optional in meaning: a
                # write with no content silently creates an empty file.
                if key in SEMANTICALLY_REQUIRED:
                    required.append((key, description))
                elif has_default:
                    optional.append((key, description))
                else:
                    required.append((key, description))
            risk = "needs human approval" if tool.risk == "confirm" else "safe"
            lines.append(f"- {name} [{risk}] - {tool.description}")
            if required:
                lines.append("  required: " + ", ".join(f"{k} ({d})" for k, d in required))
            if optional:
                lines.append("  optional: " + ", ".join(f"{k} ({d})" for k, d in optional))
            example = {}
            for key, _ in required:
                example[key] = "FILE_NAME_FROM_THE_REQUEST" if key == "path" else ("THE_TEXT_FROM_THE_REQUEST" if key == "content" else "...")
            # Optional arguments are left out on purpose: a small model copies
            # the example literally, and a boolean in it comes back as a string.
            lines.append(
                '  example: {"action": "tool", "tool": "%s", "args": %s, "description": "..."}'
                % (name, json.dumps(example, ensure_ascii=False))
            )
        return lines

    def _few_shot(self) -> list[str]:
        """Three whole plans, copied from the real tool signatures.

        A small model follows a complete example far better than a rule, and the
        examples are built from the registry so they cannot drift from what the
        gate accepts. They show the two things small models get wrong most: an
        empty args object for a listing, and a write that carries both path and
        content.
        """
        root_name = _workspace_root_name()
        calc = '{"steps": [{"action": "tool", "tool": "calculator", "args": {"expression": "12*8"}, "description": "احسب الناتج"}, {"action": "answer", "description": "النتيجة: {{prev}}"}]}'
        listing = '{"steps": [{"action": "tool", "tool": "workspace_list", "args": {}, "description": "اعرض ملفات مساحة العمل"}, {"action": "answer", "description": "النتيجة: {{prev}}"}]}'
        writing = '{"steps": [{"action": "tool", "tool": "workspace_write", "args": {"path": "note.txt", "content": "مرحبا"}, "description": "اكتب الملف"}, {"action": "answer", "description": "تم إنشاء الملف بعد الموافقة"}]}'
        return [
            "",
            "Complete examples of accepted plans (copy the shape, not the values):",
            "- arithmetic: " + calc,
            "- listing files: " + listing,
            "  For a listing, args is {} on purpose: no path means the workspace root. "
            "Never put " + root_name + " or \".\" in path, it means a subfolder that does not exist.",
            "- writing a file: " + writing,
            "  A write always carries both path and content. An answer step has no tool and no args.",
        ]

    def prompt(self, goal: str, limit: int) -> str:
        lines = [PLANNER_SYSTEM.replace("<<LIMIT>>", str(limit)), "", "Available tools:"]
        lines += self._tool_block()
        lines += self._few_shot()
        lines += ["", "The request:", goal]
        return "\n".join(lines)

    # -------------------------------------------------------------------- plan
    def plan(self, goal: str, max_steps: int | None = None) -> list[PlanStep]:
        text = (goal or "").strip()
        if not text:
            raise ValueError("goal is empty")
        limit = max(1, min(int(max_steps or self.max_steps), self.max_steps))
        raw = self.client(self.prompt(text, limit))
        try:
            return self.parse(raw, limit)
        except PlanRejected as refused:
            # One corrective attempt, carrying the reason the first answer was
            # refused. The gate itself never loosens: a second refusal fails.
            return self.parse(self.client(self._correction(text, limit, refused, raw)), limit)

    def _correction(self, goal: str, limit: int, refused, raw: str) -> str:
        """The retry prompt: the refusal, plus the exact shape to copy.

        A small model does not turn a rule into JSON reliably, but it does copy a
        skeleton. The skeleton is the tool's own example, so this never widens
        what the gate accepts: the second answer is validated the same way.
        """
        mentioned = [name for name in self.registry.names() if name in (raw or "")]
        skeletons = []
        for name in mentioned or self.registry.names()[:2]:
            tool = self.registry.get(name)
            import inspect

            signature = inspect.signature(tool.func)
            example = {}
            for key in (tool.params or {}):
                param = signature.parameters.get(key)
                has_default = param is not None and param.default is not inspect.Parameter.empty
                if has_default and key not in SEMANTICALLY_REQUIRED:
                    continue
                example[key] = "FILE_NAME_FROM_THE_REQUEST" if key == "path" else ("THE_TEXT_FROM_THE_REQUEST" if key == "content" else "...")
            skeletons.append(
                '{"steps": [{"action": "tool", "tool": "%s", "args": %s, "description": "..."}]}'
                % (name, json.dumps(example, ensure_ascii=False))
            )
        answer_shape = '{"steps": [{"action": "answer", "description": "..."}]}'
        return (
            self.prompt(goal, limit)
            + "\n\nYour previous answer was refused: " + str(refused) + ".\n"
            + "Reply with the JSON object only, and copy one of these shapes exactly:\n"
            + "\n".join(skeletons)
            + "\nAn answer step has no tool and no args: " + answer_shape
        )

    # ------------------------------------------------------------------- parse
    def parse(self, raw: str, limit: int) -> list[PlanStep]:
        data = _loads(raw)
        unknown_top = sorted(set(data) - {"steps"})
        if unknown_top:
            raise PlanRejected(f"the plan carries unknown fields: {', '.join(unknown_top)}")
        raw_steps = data.get("steps")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise PlanRejected("the plan has no steps")
        if len(raw_steps) > limit:
            raise PlanRejected(f"the plan has {len(raw_steps)} steps and the cap is {limit}")

        steps: list[PlanStep] = []
        for position, raw_step in enumerate(raw_steps, start=1):
            steps.append(self._step(raw_step, position))

        if steps[-1].action == "tool":
            # A plan that ends in a tool has no final answer; give it one that
            # shows the last result rather than leaving the user with nothing.
            steps.append(
                PlanStep(
                    index=len(steps) + 1,
                    action="answer",
                    description="النتيجة: {{prev}}",
                )
            )
        return steps[: max(1, limit)] if len(steps) <= limit else steps[:limit]

    def _step(self, raw_step, position: int) -> PlanStep:
        if not isinstance(raw_step, dict):
            raise PlanRejected(f"step {position} is not an object")
        unknown = sorted(set(raw_step) - STEP_KEYS)
        if unknown:
            raise PlanRejected(f"step {position} carries unknown fields: {', '.join(unknown)}")
        action = raw_step.get("action")
        if action not in {"tool", "answer"}:
            raise PlanRejected(f"step {position} has an action this planner cannot run: {action!r}")
        description = raw_step.get("description") or ""

        if action == "answer":
            if raw_step.get("tool") or raw_step.get("args"):
                raise PlanRejected(f"step {position} is an answer and must not name a tool")
            return PlanStep(index=position, action="answer", description=str(description))

        name = raw_step.get("tool")
        if not isinstance(name, str) or not name:
            raise PlanRejected(f"step {position} names no tool")
        if name not in self.registry.names():
            raise PlanRejected(f"step {position} names a tool that does not exist: {name}")
        args = raw_step.get("args") or {}
        if not isinstance(args, dict):
            raise PlanRejected(f"step {position} has arguments that are not an object")
        ambiguous = self._ambiguous_root(name, args)
        if ambiguous:
            raise PlanRejected(f"step {position}: {ambiguous}")
        try:
            self.registry.get(name).validate_args(args)
        except ToolError as exc:
            raise PlanRejected(
                f"step {position} arguments do not match {name}: {exc}. {self._accepted(name)}"
            ) from None
        return PlanStep(index=position, action="tool", tool=name, args=args, description=str(description))

    # --------------------------------------------------------------- refusals
    def _accepted(self, name: str) -> str:
        """What this tool will accept, in the words the correction prompt needs."""
        tool = self.registry.get(name)
        params = tool.params or {}
        if not params:
            return f"{name} takes no arguments: send \"args\": {{}}."
        listed = ", ".join(f'"{key}" ({description})' for key, description in params.items())
        return f"{name} accepts exactly these arguments: {listed}."

    def _ambiguous_root(self, name: str, args: dict) -> str | None:
        """Refuse a listing path that means a subfolder the user never named.

        Small models read "مساحة العمل" (the workspace) and put it in path, which
        asks for workspace/workspace and fails at execution time with a message
        the model never sees. Refusing it here keeps the tool untouched and sends
        the refusal back to the model, which is the only place it can be fixed.
        """
        if name != "workspace_list":
            return None
        value = args.get("path")
        if value is None:
            return None
        text = str(value).strip().strip("/\\")
        root_name = _workspace_root_name()
        if text in {"", ".", root_name}:
            return (
                "path on a listing must be a subfolder inside the workspace. To list the workspace root, "
                "omit path entirely and send \"args\": {}."
            )
        return None
