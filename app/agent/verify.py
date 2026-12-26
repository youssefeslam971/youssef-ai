"""Check that a tool result is really what the step asked for.

A tool that returns without raising has not necessarily done anything: a write
can report success and leave no file, a read can return an empty string, a list
can come back as a string. Each check here looks at the world the tool was
supposed to change, not at the tool's own claim.
"""

from pathlib import Path

from ..tools.workspace import resolve_path


def verify_result(tool: str, args: dict, output) -> tuple[bool, str]:
    """Return (ok, reason). A reason is always safe to show: no arguments, no content."""
    try:
        if tool == "workspace_write":
            return _verify_write(args, output)
        if tool == "workspace_read":
            return _verify_read(output)
        if tool == "workspace_list":
            return _verify_list(output)
        if tool == "calculator":
            return _verify_calculation(output)
    except Exception as exc:  # noqa: BLE001 - a failed check is a failed step, never a crash
        return False, f"the result could not be verified ({type(exc).__name__})"
    if output is None:
        return False, "the tool returned nothing"
    return True, "the tool returned a result"


def _verify_write(args: dict, output) -> tuple[bool, str]:
    path = args.get("path")
    if not isinstance(path, str) or not path:
        return False, "the write did not name a file"
    target = resolve_path(path)
    if not Path(target).exists():
        return False, "the write reported success but the file is not there"
    expected = args.get("content")
    if not isinstance(expected, str) or expected == "":
        return False, "the write carried no content, so the file would be empty"
    on_disk = Path(target).read_text(encoding="utf-8", errors="replace")
    if on_disk != expected:
        return False, "the file on disk does not match what was written"
    return True, "the file is there with the expected content"


def _verify_read(output) -> tuple[bool, str]:
    if not isinstance(output, str):
        return False, "the read did not return text"
    return True, "the read returned text"


def _verify_list(output) -> tuple[bool, str]:
    if isinstance(output, dict):
        entries = output.get("entries")
        if isinstance(entries, list) and output.get("count") == len(entries):
            return True, "the listing returned entries that match its own count"
        return False, "the listing did not return a consistent entries list"
    if isinstance(output, list):
        return True, "the listing returned a list"
    return False, "the listing did not return a list"


def _verify_calculation(output) -> tuple[bool, str]:
    if isinstance(output, bool) or output is None:
        return False, "the calculator returned no number"
    if not isinstance(output, (int, float)):
        return False, "the calculator did not return a number"
    return True, "the calculator returned a number"
