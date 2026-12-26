"""One place that decides what a secret looks like.

The same patterns guard the audit log, the server log and anything returned to a
client, so a value masked in one place cannot leak through another.
"""

import re

_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"ghp_[A-Za-z0-9]{8,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"AKIA[0-9A-Z]{8,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}"),
    re.compile(r"(?i)(?:api[_-]?key|token|password|secret)\s*[=:]\s*\S+"),
    re.compile(r"(?i)https?://[^\s:@/]+:[^\s@/]+@"),  # credentials in a URL
    # JSON-shaped secrets: the quote after the key used to stop the match.
    re.compile(r'(?i)"(?:api[_-]?key|token|secret|password|authorization)"\s*:\s*"[^"]*"'),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]

MASK = "***"


def redact_tree(value, depth: int = 0):
    """Redact every string inside a structure a tool or the API may return."""
    if depth > 8:
        return MASK
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {redact(str(key)): redact_tree(item, depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_tree(item, depth + 1) for item in value]
    return value


def redact(text):
    """Mask anything that looks like a credential."""
    if text is None:
        return None
    cleaned = str(text)
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub(MASK, cleaned)
    return cleaned
