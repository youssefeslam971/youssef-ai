"""An audit anchor in object storage with Object Lock.

The point of this store is that the application cannot quietly rewrite history:
each checkpoint is written under a new key, and the bucket's Object Lock makes
written objects immutable for the retention window. Verification reads the
checkpoints back and compares them with the chain.

Credentials never live in this repository. The client is built from the standard
AWS environment or instance role, and a test can pass its own client instead.
"""

import json
from datetime import datetime, timedelta, timezone

from .. import config
from .anchor_store import AnchorUnavailable


class S3AnchorStore:
    """Append-only checkpoints in an S3 bucket that has versioning and Object Lock."""

    def __init__(self, bucket: str, prefix: str = "youssef-ai/anchor/", client=None,
                 retention_days: int | None = None, lock_mode: str | None = None):
        if not bucket:
            raise AnchorUnavailable("no anchor bucket is configured")
        self.bucket = bucket
        self.prefix = prefix if prefix.endswith("/") or not prefix else prefix + "/"
        self.retention_days = retention_days
        self.lock_mode = lock_mode
        self._client = client

    # ------------------------------------------------------------------ client
    def client(self):
        if self._client is not None:
            return self._client
        try:
            import boto3  # imported lazily: only needed when S3 is configured
        except ImportError as exc:  # pragma: no cover - depends on the deployment
            raise AnchorUnavailable(f"boto3 is not installed: {exc}") from None
        self._client = boto3.client("s3", endpoint_url=config.ANCHOR_S3_ENDPOINT or None)
        return self._client

    # ------------------------------------------------------------------- write
    def _key(self, entry: dict) -> str:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
        last_id = entry.get("last_id") or 0
        digest = (entry.get("last_hash") or "none")[:16]
        # A new key every time: nothing is ever overwritten, so a checkpoint
        # cannot be replaced by a later write.
        return f"{self.prefix}{stamp}-{last_id:010d}-{digest}.json"

    def append(self, entry: dict) -> None:
        body = json.dumps(entry, ensure_ascii=False).encode("utf-8")
        extra = {}
        if self.lock_mode and self.retention_days:
            extra = {
                "ObjectLockMode": self.lock_mode,
                "ObjectLockRetainUntilDate": datetime.now(timezone.utc)
                + timedelta(days=int(self.retention_days)),
            }
        try:
            self.client().put_object(
                Bucket=self.bucket,
                Key=self._key(entry),
                Body=body,
                ContentType="application/json",
                **extra,
            )
        except Exception as exc:  # noqa: BLE001 - any client failure is an outage
            raise AnchorUnavailable(f"the anchor object could not be written: {exc}") from None

    # -------------------------------------------------------------------- read
    def read(self) -> list[dict]:
        try:
            listing = self.client().list_objects_v2(Bucket=self.bucket, Prefix=self.prefix)
            keys = sorted(item["Key"] for item in listing.get("Contents", []))
        except Exception as exc:  # noqa: BLE001
            raise AnchorUnavailable(f"the anchor bucket could not be listed: {exc}") from None

        entries = []
        for key in keys:
            try:
                obj = self.client().get_object(Bucket=self.bucket, Key=key)
                body = obj["Body"].read().decode("utf-8")
                entries.append(json.loads(body))
            except Exception as exc:  # noqa: BLE001
                raise AnchorUnavailable(f"the checkpoint {key} could not be read: {exc}") from None
        return entries
