"""Workspace tools: list, read and write files inside one sandboxed folder.

Every path is resolved and checked against the workspace root. Absolute paths,
parent-directory references, symbolic links and paths that resolve outside the
root are refused before any filesystem operation. Writes open the final path
with O_NOFOLLOW so a link cannot be swapped in between the check and the write.
"""

import os
import stat
from pathlib import Path

from .. import config
from .base import Tool, ToolError, deadline_passed, RISK_CONFIRM, RISK_SAFE

MAX_READ_BYTES = 200_000
MAX_WRITE_BYTES = 200_000


def workspace_root() -> Path:
    root = Path(config.WORKSPACE_DIR)
    if not root.is_absolute():
        root = Path(__file__).resolve().parents[2] / root
    root.mkdir(parents=True, exist_ok=True)
    return root.resolve()


def _refuse_symlinks(root: Path, relative: str) -> None:
    """Refuse any symlink between the workspace root and the target."""
    current = root
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            raise ToolError("symbolic links are not allowed inside the workspace")


def resolve_path(relative: str) -> Path:
    if not isinstance(relative, str) or not relative.strip():
        raise ToolError("path is empty")
    text = relative.strip().replace("\\", "/")
    parts = Path(text).parts
    if Path(text).is_absolute() or (parts and parts[0].endswith(":")):
        raise ToolError("absolute paths are not allowed")
    if ".." in parts:
        raise ToolError("parent directory references are not allowed")

    root = workspace_root()
    _refuse_symlinks(root, text)
    target = (root / text).resolve()
    if target != root and root not in target.parents:
        raise ToolError("path escapes the workspace")
    return target


def _open_beneath(root: Path, relative: str, flags: int, mode: int = 0o644) -> int:
    """Open a file under root without following a symlink at any component.

    O_NOFOLLOW only protects the final component, so the directory chain is
    walked with directory file descriptors; a component swapped for a symlink
    between validation and open is refused here rather than followed.
    """
    parts = Path(relative).parts
    if not parts:
        raise ToolError("path is empty")
    dir_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        for part in parts[:-1]:
            next_fd = os.open(
                part,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=dir_fd,
            )
            os.close(dir_fd)
            dir_fd = next_fd
        return os.open(parts[-1], flags | getattr(os, "O_NOFOLLOW", 0), mode, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def _open_file(root: Path, relative: str, target: Path, flags: int, mode: int = 0o644) -> int:
    """Open through the descriptor walk, or refuse.

    A single-component open would follow a symlink in the middle of the path,
    which is exactly the hole the walk closes, so a platform that cannot do the
    walk is a platform where this tool refuses to touch files.
    """
    if os.open not in getattr(os, "supports_dir_fd", set()):
        raise ToolError(
            "this platform cannot open files without following symlinks, so workspace writes are refused here"
        )
    return _open_beneath(root, relative, flags, mode)


def list_files(path: str = ""):
    """List the entries in a workspace folder."""
    folder = resolve_path(path) if (path or "").strip() else workspace_root()
    if not folder.exists():
        raise ToolError("folder does not exist")
    if not folder.is_dir():
        raise ToolError("path is a file, not a folder")
    root = workspace_root()
    entries = []
    for item in sorted(folder.iterdir(), key=lambda p: (p.is_file(), p.name.lower())):
        info = {
            "name": item.name,
            "path": str(item.relative_to(root)).replace("\\", "/"),
            "type": "folder" if item.is_dir() else "file",
            "symlink": item.is_symlink(),
        }
        if item.is_file() and not item.is_symlink():
            try:
                info["bytes"] = item.stat().st_size
            except OSError:
                info["bytes"] = None
        entries.append(info)
    return {
        "path": str(folder.relative_to(root)).replace("\\", "/"),
        "count": len(entries),
        "entries": entries,
    }


def read_file(path: str):
    """Read a text file from the workspace."""
    target = resolve_path(path)
    if not target.exists():
        raise ToolError("file does not exist")
    if target.is_symlink():
        raise ToolError("symbolic links are not allowed inside the workspace")
    if not target.is_file():
        raise ToolError("path is a folder, not a file")
    try:
        fd = _open_file(workspace_root(), path.strip().replace("\\", "/"), target, os.O_RDONLY)
    except OSError as exc:
        raise ToolError(f"file could not be opened safely: {exc.strerror or exc}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ToolError("path is not a regular file")
    except OSError as exc:
        os.close(fd)
        raise ToolError(f"file could not be inspected safely: {exc.strerror or exc}") from None
    chunks = []
    total = 0
    try:
        with os.fdopen(fd, "rb") as handle:
            while True:
                if deadline_passed():
                    raise ToolError("reading the file took longer than its time budget")
                chunk = handle.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                # The limit is enforced while reading, not after the whole file
                # has been pulled into memory.
                if total > MAX_READ_BYTES:
                    raise ToolError(f"file is too large to read (over {MAX_READ_BYTES} bytes)")
                chunks.append(chunk)
    except UnicodeDecodeError:
        raise ToolError("file is not valid UTF-8 text") from None
    try:
        content = b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError:
        raise ToolError("file is not valid UTF-8 text") from None
    return {
        "path": str(target.relative_to(workspace_root())).replace("\\", "/"),
        "bytes": total,
        "content": content,
    }


def write_file(path: str, content: str = "", overwrite: bool = True):
    """Write a UTF-8 text file inside the workspace. Needs human approval."""
    if not isinstance(content, str):
        raise ToolError("content must be text")
    if len(content.encode("utf-8")) > MAX_WRITE_BYTES:
        raise ToolError("content is too large")
    target = resolve_path(path)
    if target == workspace_root():
        raise ToolError("path must name a file")
    existed = target.exists()
    if target.is_symlink():
        raise ToolError("symbolic links are not allowed inside the workspace")
    if existed and not overwrite:
        raise ToolError("file already exists and overwrite is false")
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    try:
        fd = _open_file(workspace_root(), path.strip().replace("\\", "/"), target, flags, 0o644)
    except OSError as exc:
        raise ToolError(f"file could not be opened safely: {exc.strerror or exc}") from None
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(content)
    return {
        "path": str(target.relative_to(workspace_root())).replace("\\", "/"),
        "bytes": len(content.encode("utf-8")),
        "created": not existed,
        "overwritten": existed,
    }


WORKSPACE_TOOLS = [
    Tool(
        name="workspace_list",
        description="اعرض محتويات مجلد في مساحة العمل.",
        params={"path": "مسار المجلد داخل مساحة العمل (فاضي = الجذر)"},
        func=list_files,
        risk=RISK_SAFE,
    ),
    Tool(
        name="workspace_read",
        description="اقرأ ملف نصي من مساحة العمل.",
        params={"path": "مسار الملف داخل مساحة العمل"},
        func=read_file,
        risk=RISK_SAFE,
    ),
    Tool(
        name="workspace_write",
        description="اكتب ملف نصي داخل مساحة العمل. محتاج موافقة بشرية قبل التنفيذ.",
        params={
            "path": "مسار الملف داخل مساحة العمل",
            "content": "نص الملف",
            "overwrite": "استبدال الملف لو موجود (افتراضي true)",
        },
        func=write_file,
        risk=RISK_CONFIRM,
    ),
]
