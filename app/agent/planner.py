"""A basic, deterministic planner.

It maps a goal written in Arabic or English to an ordered list of steps using
keyword rules. It never calls a model and never touches the network, so a plan
is reproducible and testable. An LLM-backed planner is not implemented yet.
"""

import re
from dataclasses import dataclass, field

FILENAME_RE = re.compile(r"([\w\-\u0600-\u06FF]+(?:\.[A-Za-z0-9]{1,8}))")
QUOTED_RE = re.compile(r"[\"«'“]([^\"»'”]+)[\"»'”]")
MATH_RE = re.compile(r"[-+]?\d[\d\s+\-*/%().]*")

LIST_WORDS = ("اعرض", "قائمه", "قائمة", "الملفات", "list", "show files", "ls ")
READ_WORDS = ("اقرا", "اقرأ", "read", "open file")
WRITE_WORDS = ("اكتب", "احفظ", "انشئ", "أنشئ", "سجل", "write", "save", "create file")
CALC_WORDS = ("احسب", "احسبلي", "كم", "calculate", "calc", "كم يساوي", "الناتج")


@dataclass
class PlanStep:
    index: int
    action: str  # "tool" or "answer"
    description: str
    tool: str | None = None
    args: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "action": self.action,
            "tool": self.tool,
            "args": self.args,
            "description": self.description,
        }


class BasicPlanner:
    """Turn a goal into steps. Rule based, no model calls."""

    def plan(self, goal: str, max_steps: int = 8) -> list[PlanStep]:
        text = (goal or "").strip()
        if not text:
            raise ValueError("goal is empty")
        lowered = text.lower()
        steps: list[PlanStep] = []

        filename = self._filename(text)

        if any(word in lowered for word in LIST_WORDS):
            steps.append(
                PlanStep(
                    index=0,
                    action="tool",
                    tool="workspace_list",
                    args={"path": ""},
                    description="اعرض ملفات مساحة العمل",
                )
            )

        if filename and any(word in lowered for word in READ_WORDS):
            steps.append(
                PlanStep(
                    index=0,
                    action="tool",
                    tool="workspace_read",
                    args={"path": filename},
                    description=f"اقرأ الملف {filename}",
                )
            )

        if filename and any(word in lowered for word in WRITE_WORDS):
            content = self._quoted(text) or "{{prev}}"
            steps.append(
                PlanStep(
                    index=0,
                    action="tool",
                    tool="workspace_write",
                    args={"path": filename, "content": content},
                    description=f"اكتب الملف {filename} (محتاج موافقة)",
                )
            )

        expression = self._expression(text)
        wants_calc = any(word in lowered for word in CALC_WORDS)
        if expression and (wants_calc or not steps):
            steps.insert(
                0,
                PlanStep(
                    index=0,
                    action="tool",
                    tool="calculator",
                    args={"expression": expression},
                    description=f"احسب {expression}",
                ),
            )

        if not steps:
            steps.append(
                PlanStep(
                    index=0,
                    action="answer",
                    description=(
                        "مفيش أداة مناسبة للطلب ده في Phase 2. الأدوات المتاحة: "
                        "calculator, workspace_list, workspace_read, workspace_write."
                    ),
                )
            )
        else:
            steps.append(
                PlanStep(
                    index=0,
                    action="answer",
                    description="خلصت كل الخطوات. النتيجة النهائية: {{prev}}",
                )
            )

        steps = steps[: max(1, max_steps)]
        for position, step in enumerate(steps, start=1):
            step.index = position
        return steps

    @staticmethod
    def _filename(text: str):
        for match in FILENAME_RE.finditer(text or ""):
            candidate = match.group(1)
            # Skip things that look like decimals or version numbers.
            if re.fullmatch(r"\d+(\.\d+)?", candidate):
                continue
            return candidate
        return None

    @staticmethod
    def _quoted(text: str):
        match = QUOTED_RE.search(text or "")
        return match.group(1).strip() if match else None

    @staticmethod
    def _expression(text: str):
        for match in MATH_RE.finditer(text or ""):
            candidate = match.group(0).strip()
            if len(candidate) < 3:
                continue
            if not re.search(r"\d", candidate):
                continue
            if not re.search(r"[+\-*/%]", candidate):
                continue
            if candidate.count("(") != candidate.count(")"):
                continue
            return candidate
        return None
