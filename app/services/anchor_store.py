"""Where the anchor lives.

The anchor has to survive an attacker who can rewrite the database, so it is kept
through a small storage adapter: a local file for development, an HTTP store for
anything real. The adapter is swappable, and an adapter that cannot be reached
is an error, never a pass.
"""

import json
from pathlib import Path
from urllib import error, request
from urllib.parse import urlparse

from .. import config


class AnchorUnavailable(Exception):
    """Raised when the anchor cannot be read or written right now."""


class FileAnchorStore:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, entry: dict) -> None:
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False) + "\n")
                handle.flush()
                import os

                os.fsync(handle.fileno())
        except OSError as exc:
            raise AnchorUnavailable(f"the anchor file could not be written: {exc}") from None

    def read(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise AnchorUnavailable(f"the anchor file could not be read: {exc}") from None
        entries = []
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except ValueError:
                continue
        return entries


class HttpAnchorStore:
    """A store behind an HTTP endpoint that the operator controls.

    GET returns the checkpoints as a JSON list; POST appends one. Both need the
    configured token, so the database and the anchor do not share credentials.
    """

    def __init__(self, url: str, token: str = ""):
        if not url:
            raise AnchorUnavailable("no anchor URL is configured")
        parsed = urlparse(url)
        if parsed.scheme != "https" and (parsed.hostname or "") not in {"localhost", "127.0.0.1"}:
            raise AnchorUnavailable("a remote anchor must use https")
        self.url = url
        self.token = token

    def _headers(self) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def append(self, entry: dict) -> None:
        data = json.dumps(entry, ensure_ascii=False).encode("utf-8")
        req = request.Request(self.url, data=data, headers=self._headers(), method="POST")
        try:
            with request.urlopen(req, timeout=10) as response:
                if response.status >= 300:
                    raise AnchorUnavailable(f"the anchor store answered {response.status}")
        except (error.URLError, OSError, ValueError) as exc:
            raise AnchorUnavailable(f"the anchor store could not be reached: {exc}") from None

    def read(self) -> list[dict]:
        req = request.Request(self.url, headers=self._headers(), method="GET")
        try:
            with request.urlopen(req, timeout=10) as response:
                body = response.read().decode("utf-8")
        except (error.URLError, OSError, ValueError) as exc:
            raise AnchorUnavailable(f"the anchor store could not be reached: {exc}") from None
        try:
            data = json.loads(body or "[]")
        except ValueError:
            raise AnchorUnavailable("the anchor store returned something that is not JSON") from None
        if not isinstance(data, list):
            raise AnchorUnavailable("the anchor store did not return a list of checkpoints")
        return data


def get_store():
    provider = (config.ANCHOR_PROVIDER or "file").strip().lower()
    if provider == "http":
        return HttpAnchorStore(config.ANCHOR_URL, config.ANCHOR_TOKEN)
    if provider == "s3":
        from .s3_anchor_store import S3AnchorStore

        return S3AnchorStore(
            config.ANCHOR_S3_BUCKET,
            prefix=config.ANCHOR_S3_PREFIX,
            retention_days=config.ANCHOR_S3_RETENTION_DAYS,
            lock_mode=config.ANCHOR_S3_LOCK_MODE,
        )
    return FileAnchorStore(config.AUDIT_ANCHOR_PATH)
