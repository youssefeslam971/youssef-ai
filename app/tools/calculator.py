"""A calculator that evaluates arithmetic without eval().

Only numbers, + - * / // % **, parentheses and a small set of functions are
allowed. Names, attributes, imports and comprehensions are refused.
"""

import ast
import math
import operator

from .base import Tool, ToolError, RISK_SAFE

MAX_EXPRESSION_LENGTH = 400
MAX_POWER = 1000
MAX_ABS_RESULT = 10 ** 18

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}

_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}

_FUNCTIONS = {
    "abs": abs,
    "round": round,
    "min": min,
    "max": max,
    "sqrt": math.sqrt,
    "floor": math.floor,
    "ceil": math.ceil,
}


def _eval(node):
    if isinstance(node, ast.Expression):
        return _eval(node.body)

    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ToolError("only numbers are allowed in an expression")
        return value

    if isinstance(node, ast.BinOp):
        op = _BIN_OPS.get(type(node.op))
        if op is None:
            raise ToolError(f"operator not allowed: {type(node.op).__name__}")
        left = _eval(node.left)
        right = _eval(node.right)
        if isinstance(node.op, ast.Pow):
            if abs(right) > MAX_POWER:
                raise ToolError("exponent is too large")
            if abs(left) > 1 and abs(right) > 1 and abs(left) > MAX_POWER:
                raise ToolError("base is too large for a power")
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            raise ToolError("division by zero")
        return op(left, right)

    if isinstance(node, ast.UnaryOp):
        op = _UNARY_OPS.get(type(node.op))
        if op is None:
            raise ToolError(f"operator not allowed: {type(node.op).__name__}")
        return op(_eval(node.operand))

    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _FUNCTIONS:
            raise ToolError("function not allowed")
        if node.keywords:
            raise ToolError("keyword arguments are not allowed")
        args = [_eval(arg) for arg in node.args]
        return _FUNCTIONS[node.func.id](*args)

    raise ToolError(f"unsupported expression: {type(node).__name__}")


def calculate(expression: str):
    """Return the numeric value of an arithmetic expression."""
    if not isinstance(expression, str):
        raise ToolError("expression must be text")
    text = expression.strip()
    if not text:
        raise ToolError("expression is empty")
    if len(text) > MAX_EXPRESSION_LENGTH:
        raise ToolError("expression is too long")
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError:
        raise ToolError("expression is not valid arithmetic") from None

    value = _eval(tree)
    if isinstance(value, complex):
        raise ToolError("result is not a real number")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ToolError("result is not a finite number")
        if abs(value) > MAX_ABS_RESULT:
            raise ToolError("result is too large")
        if value.is_integer():
            return int(value)
        return value
    if abs(value) > MAX_ABS_RESULT:
        raise ToolError("result is too large")
    return value


CALCULATOR_TOOL = Tool(
    name="calculator",
    description="احسب تعبير حسابي (+ - * / // % ** والأقواس) وترجع رقم.",
    params={"expression": "نص التعبير الحسابي، مثال: 12*(3+4)"},
    func=calculate,
    risk=RISK_SAFE,
)
