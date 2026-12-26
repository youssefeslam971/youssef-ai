import os
from dotenv import load_dotenv

load_dotenv()


def _int_env(name: str, default: int) -> int:
    """Read an int setting without crashing the app on a bad value."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


AI_PROVIDER = os.getenv("AI_PROVIDER", "ollama").strip().lower()
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2")
CLOUD_BASE_URL = os.getenv("CLOUD_BASE_URL", "").rstrip("/")
CLOUD_API_KEY = os.getenv("CLOUD_API_KEY", "")
CLOUD_MODEL = os.getenv("CLOUD_MODEL", "")
DATABASE_PATH = os.getenv("DATABASE_PATH", "data/youssef_ai.db")

# --- Phase 2 settings -------------------------------------------------------
# Folder the workspace tools may read and write. Anything outside it is refused.
WORKSPACE_DIR = os.getenv("WORKSPACE_DIR", "workspace")
# Hard cap on how many plan steps one agent run may execute.
# Ten is the ceiling: an environment variable may lower it, never raise it.
AGENT_MAX_STEPS = min(_int_env("AGENT_MAX_STEPS", 10), 10)
# Nothing may raise that cap from a request: a client cannot buy more autonomy.
MAX_TOOL_OUTPUT_BYTES = _int_env("MAX_TOOL_OUTPUT_BYTES", 200_000)
# One tool call may not run longer than this, and only this many may run at once.
TOOL_TIMEOUT_SECONDS = _int_env("TOOL_TIMEOUT_SECONDS", 15)
# How long a worker owns a task before another worker may take it over.
LEASE_TTL_SECONDS = _int_env("LEASE_TTL_SECONDS", 120)
# A tool that changes something runs in its own process so it can really be
# stopped. Tests may turn this off to exercise the thread path.
ISOLATE_STATE_CHANGING_TOOLS = os.getenv("ISOLATE_STATE_CHANGING_TOOLS", "1").strip() not in {"0", "false", "no"}
# The audit anchor lives outside the database on purpose: a rewrite of the chain
# inside the database then stops matching the head recorded here.
AUDIT_ANCHOR_PATH = os.getenv("AUDIT_ANCHOR_PATH", "data/audit_anchor.jsonl")
# "file" keeps the anchor on this machine; "http" sends it to a store the
# operator controls, which is what makes a rewritten database visible.
ANCHOR_PROVIDER = os.getenv("ANCHOR_PROVIDER", "file")
# Encrypted audit details: off by default so development stays readable.
AUDIT_ENCRYPTION = os.getenv("AUDIT_ENCRYPTION", "off").strip().lower() in {"on", "1", "true", "yes"}
AUDIT_KEY_DB_PATH = os.getenv("AUDIT_KEY_DB_PATH", "data/audit_keys.db")
AUDIT_KEK_PROVIDER = os.getenv("AUDIT_KEK_PROVIDER", "env")
# Destruction is a separate capability with its own credential. The process that
# serves traffic holds the KEK and can encrypt and decrypt, but it is never given
# the destroy credential, so it cannot erase a record even if it is asked to.
AUDIT_DESTROY_CREDENTIAL = os.getenv("AUDIT_DESTROY_CREDENTIAL", "")
# A redaction freezes audit writes across processes. The freeze expires so a
# killed holder cannot block the application forever, and an expired freeze never
# resumes writes by itself: it puts the service into recovery.
AUDIT_FREEZE_TTL_SECONDS = _int_env("AUDIT_FREEZE_TTL_SECONDS", 120)
# Which planner the agent uses: "basic" is the rule-based one, "llm" asks the
# local model and validates its answer. The LLM planner never falls back
# silently: a model that cannot answer fails the task.
AGENT_PLANNER = os.getenv("AGENT_PLANNER", "basic").strip().lower()
# Reaching the server from another device needs a pairing token first. Loopback
# stays the default: LAN mode refuses to start without a token.
AUTH_MODE = os.getenv("AUTH_MODE", "loopback").strip().lower()
AUTH_TOKEN = os.getenv("AUTH_TOKEN", "")
AUTH_SESSION_SECRET = os.getenv("AUTH_SESSION_SECRET", "")
AUTH_SESSION_HOURS = _int_env("AUTH_SESSION_HOURS", 720)
AUTH_COOKIE_SECURE = os.getenv("AUTH_COOKIE_SECURE", "0").strip() in {"1", "true", "yes"}

AUDIT_LOCK_PATH = os.getenv("AUDIT_LOCK_PATH", "")
AUDIT_KEK = os.getenv("AUDIT_KEK", "")
AUDIT_KEK_KMS_KEY_ID = os.getenv("AUDIT_KEK_KMS_KEY_ID", "")
AUDIT_KEK_KMS_ENDPOINT = os.getenv("AUDIT_KEK_KMS_ENDPOINT", "")
AUDIT_KEK_KEYRING_ACCOUNT = os.getenv("AUDIT_KEK_KEYRING_ACCOUNT", "kek")
# Fail the audit write when its checkpoint cannot be anchored.
ANCHOR_FAIL_CLOSED = os.getenv("ANCHOR_FAIL_CLOSED", "1").strip() not in {"0", "false", "no"}
# Key used to sign checkpoints. A remote store is useless without it.
# Ed25519 private key file for anchor signatures. Trust comes from the pinned
# fingerprints, not from the store: a key published in the anchor is only
# believed when its fingerprint is listed here (or on the destroy machine, or on
# the operator's paper record).
ANCHOR_SIGNING_KEY_PATH = os.getenv("ANCHOR_SIGNING_KEY_PATH", "")
ANCHOR_TRUSTED_KEY_FINGERPRINTS = os.getenv("ANCHOR_TRUSTED_KEY_FINGERPRINTS", "")
ANCHOR_URL = os.getenv("ANCHOR_URL", "")
ANCHOR_TOKEN = os.getenv("ANCHOR_TOKEN", "")
# S3 anchor settings. Credentials are never stored here: they come from the AWS
# environment or an instance role, and the bucket lives in a separate account.
ANCHOR_S3_BUCKET = os.getenv("ANCHOR_S3_BUCKET", "")
ANCHOR_S3_PREFIX = os.getenv("ANCHOR_S3_PREFIX", "youssef-ai/anchor/")
ANCHOR_S3_ENDPOINT = os.getenv("ANCHOR_S3_ENDPOINT", "")
# Object Lock retention. Start with GOVERNANCE; COMPLIANCE cannot be undone.
ANCHOR_S3_LOCK_MODE = os.getenv("ANCHOR_S3_LOCK_MODE", "GOVERNANCE")
ANCHOR_S3_RETENTION_DAYS = _int_env("ANCHOR_S3_RETENTION_DAYS", 30)
AUDIT_ANCHOR_EVERY = _int_env("AUDIT_ANCHOR_EVERY", 25)
MAX_CONCURRENT_TOOL_RUNS = _int_env("MAX_CONCURRENT_TOOL_RUNS", 2)
# A pending approval older than this is treated as expired.
APPROVAL_TTL_HOURS = _int_env("APPROVAL_TTL_HOURS", 24)
