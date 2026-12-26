from .db import connect


def add_memory(content: str, kind: str = "note", tags: str = ""):
    """Save a memory. Phase 1 calls this with content only; the extra fields
    are optional and default to a plain note."""
    clean = (content or "").strip()
    if not clean:
        return
    with connect() as c:
        c.execute(
            "INSERT INTO memories(content, kind, tags) VALUES (?, ?, ?)",
            (clean, (kind or "note").strip() or "note", (tags or "").strip()),
        )


def retrieve_memories(query: str, limit: int = 5):
    # استرجاع نصي أولي؛ سيتم استبداله لاحقاً ببحث دلالي محلي.
    words = [w for w in (query or "").split() if len(w) > 2][:8]
    with connect() as c:
        rows = c.execute("SELECT content FROM memories ORDER BY id DESC LIMIT 100").fetchall()
    scored = []
    for row in rows:
        content = row["content"]
        score = sum(1 for w in words if w.lower() in content.lower())
        if score:
            scored.append((score, content))
    scored.sort(key=lambda x: x[0], reverse=True)
    return [x[1] for x in scored[:limit]]


def recent_memories(limit: int = 20, kind: str | None = None):
    """List recent memories, optionally filtered by kind (note / task / ...)."""
    with connect() as c:
        if kind:
            rows = c.execute(
                "SELECT id, content, kind, tags, created_at FROM memories WHERE kind=? ORDER BY id DESC LIMIT ?",
                (kind, limit),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id, content, kind, tags, created_at FROM memories ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(r) for r in rows]
