# YOUSSEF AI — Phase 1

A local, runnable foundation for a personal AI agent: a chat web UI, a small FastAPI backend, SQLite storage for conversations and memory, a pluggable LLM provider (local Ollama, any OpenAI-compatible cloud endpoint, or an offline mock mode), and — from Phase 2 — a small agent that plans, runs tools and stops at a human approval gate.

Phase 1 is the chat + memory core. Phase 2 adds the agent layer on top of it. Neither is the full agent described in the project vision. See [What this version does not do](#what-this-version-does-not-do).

## Requirements

- Python 3.10 or newer (the code uses `X | None` type syntax).
- Internet only to install packages or to reach a cloud model provider.
- Optional: [Ollama](https://ollama.com) for a fully local model.

## Quick start (Windows)

1. Extract the project folder.
2. Double-click `START_WINDOWS.bat`.
3. The script creates `.venv`, installs `requirements.txt`, copies `.env.example` to `.env` on first run, and opens the server on <http://127.0.0.1:8000>.

If the BAT file does not work, run it by hand:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python run.py --host 127.0.0.1 --port 8000
```

## Quick start (Linux / macOS)

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000>.

## Configuration

All settings live in `.env` (copy it from `.env.example`). `.env` is git-ignored and must never be committed.

| Variable | Meaning |
| --- | --- |
| `AI_PROVIDER` | `ollama`, `openai_compatible`, or `mock`. Default `ollama`. |
| `OLLAMA_BASE_URL` | Ollama endpoint, default `http://127.0.0.1:11434`. |
| `OLLAMA_MODEL` | Local model name, default `llama3.2`. |
| `CLOUD_BASE_URL` | Base URL of an OpenAI-compatible API (no trailing slash needed). |
| `CLOUD_API_KEY` | Key for that API. Never put it in code. |
| `CLOUD_MODEL` | Model name to request from the cloud provider. |
| `DATABASE_PATH` | SQLite file, default `data/youssef_ai.db` (created automatically). |
| `WORKSPACE_DIR` | Folder the workspace tools may touch, default `workspace/`. Nothing outside it is reachable. |
| `AGENT_MAX_STEPS` | Hard cap on plan steps per agent run, default `12`. |
| `APPROVAL_TTL_HOURS` | A pending approval older than this expires, default `24`. |

### Model options

- **Local (Ollama):** install Ollama, pull a model (`ollama pull llama3.2`), keep `AI_PROVIDER=ollama`.
- **Cloud (OpenAI-compatible):** set `AI_PROVIDER=openai_compatible` and fill the three `CLOUD_*` values. Free tiers can change or disappear; nothing here guarantees a free plan.
- **Mock:** `AI_PROVIDER=mock` answers with a fixed message. Use it to check the app works without any model. This is the mode the tests below use.

## Project layout

```
youssef-ai/
├─ app/
│  ├─ __init__.py
│  ├─ main.py          FastAPI app, routes, request models
│  ├─ config.py        Reads .env into module-level settings
│  ├─ db.py            SQLite connection + schema (Phase 1 tables + Phase 2 tables)
│  ├─ llm.py           Provider switch: ollama / openai_compatible / mock
│  ├─ memory.py        Save and keyword-retrieve memory snippets
│  ├─ agent/
│  │  ├─ planner.py      Basic rule-based planner (goal -> steps, no authority)
│  │  ├─ policy.py       Policy engine: allow / require_approval / deny
│  │  ├─ orchestrator.py Runs a plan through the executor
│  │  └─ approvals.py    Approval gate: binding, single use, expiry
│  ├─ tools/
│  │  ├─ base.py         Tool / ToolResult / strict argument validation
│  │  ├─ registry.py     Tool registry
│  │  ├─ executor.py     The only place a tool runs
│  │  ├─ calculator.py   Safe arithmetic (no eval)
│  │  └─ workspace.py    Sandboxed file list/read/write (symlink-safe)
│  └─ services/
│     └─ audit.py        Append-only audit log
├─ tests/              pytest suite (Phase 1 + Phase 2)
├─ static/index.html   Chat UI (Arabic, RTL, dark) — unchanged
├─ requirements.txt
├─ requirements-dev.txt pytest, for running the tests
├─ .env.example
├─ .gitignore
├─ START_WINDOWS.bat
└─ README_AR.md        The original Arabic README
```

## HTTP API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | Chat UI |
| GET | `/api/health` | Status, active provider, whether a cloud key is set (never the key itself) |
| GET | `/api/conversations` | Last 30 conversations |
| GET | `/api/conversations/{id}` | Messages in one conversation |
| POST | `/api/chat` | `{"message": "...", "conversation_id": null}` → answer |
| GET | `/api/memories` | Last 100 memories |
| POST | `/api/memories` | `{"content": "..."}` → save a memory |
| DELETE | `/api/memories/{id}` | Delete one memory |

Interactive API docs are at `/docs` while the server runs.

## How a chat turn works

1. The message is stored against a conversation (created on the first message, titled with its first 45 characters).
2. Up to 12 previous messages are loaded as history.
3. Memory snippets matching the message are retrieved and added as context, clearly labelled as context rather than instructions.
4. The configured provider is called with a system prompt that tells the model to state its limits and not claim work it did not do.
5. The answer is stored and returned.

## Phase 2 — agent, tools and the approval gate

Phase 2 is built on top of Phase 1. No Phase 1 route, table or file was removed, and the chat UI is untouched.

### What a Phase 2 run looks like

1. `POST /api/agent/run` with a goal.
2. The **planner** turns the goal into an ordered list of steps (tool calls and a final answer). It is rule-based and deterministic: keyword matching for Arabic and English, a filename extractor and an arithmetic-expression extractor. It never calls a model.
3. The **orchestrator** writes the task and its steps to SQLite, then runs them in order through the **tool registry**.
4. A tool marked `safe` runs immediately. A tool marked `confirm` (anything that writes) does **not** run: the task stops at `awaiting_approval` and an approval row is created.
5. `POST /api/approvals/{id}/approve` runs the approved step and continues the plan. `POST /api/approvals/{id}/reject` stops the task with status `rejected`. Nothing is ever written while an approval is pending.
6. A finished task stores one line in memory (`kind = 'task'`).

Task states: `running` → `completed` | `failed` | `awaiting_approval` | `rejected`.

### Tools

| Tool | Risk | What it does |
| --- | --- | --- |
| `calculator` | safe | Evaluates arithmetic with an AST walker, never `eval`. Numbers, `+ - * / // % **`, parentheses, and `abs/round/min/max/sqrt/floor/ceil`. Names, calls to anything else, attributes and imports are refused. |
| `workspace_list` | safe | Lists a folder inside the workspace. |
| `workspace_read` | safe | Reads a UTF-8 text file inside the workspace. |
| `workspace_write` | **confirm** | Writes a UTF-8 text file inside the workspace. Requires approval. |

Every workspace path is resolved and checked against `WORKSPACE_DIR`. Absolute paths and `..` escapes are refused before any file operation.

### Phase 2 endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/tools` | List tools, their parameters and their risk level |
| POST | `/api/tools/{name}/run` | Run one tool directly. A `confirm` tool returns 409 with a pending approval instead of running |
| GET | `/api/approvals` | List approvals (optional `?status=pending`) |
| POST | `/api/approvals/{id}/approve` | Approve; a direct tool call then executes, a task step resumes the task |
| POST | `/api/approvals/{id}/reject` | Reject; the task stops as `rejected` |
| POST | `/api/agent/run` | `{"goal": "...", "max_steps": 8}` → run a task |
| GET | `/api/agent/tasks` | Recent tasks |
| GET | `/api/agent/tasks/{id}` | One task with its steps and approvals |
| POST | `/api/agent/tasks/{id}/resume` | Continue a task that stopped at an approval |
| GET | `/api/audit` | Recent audit-log entries (optional `?tool=` and `?decision=`) |

### New tables

`tasks`, `task_steps`, `approvals`. `memories` gained two optional columns, `kind` and `tags`, added with `ALTER TABLE` only when missing, so an existing Phase 1 database keeps working.

### Running the tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest tests -q
```

The suite uses a temporary database and a temporary workspace, so it never touches `data/` or `workspace/`.

## Phase 2.5 — security hardening

Phase 2.5 changes where the decisions are made, not what the agent can do.

### One execution boundary

`app/tools/executor.py` is the only code that runs a tool. The orchestrator, the
HTTP API and any future caller build an `ExecutionRequest` and hand it to
`ToolExecutor.execute()`. Inside, in this order:

1. the arguments must be an object;
2. the policy engine decides `allow` / `require_approval` / `deny`, and an unknown
   tool, an unknown argument, a missing argument or a wrong type is a `deny`;
3. a `require_approval` decision without an approval returns an approval request
   instead of running anything;
4. an approval is consumed atomically, and only for the same tool and the same
   argument fingerprint;
5. the tool runs, and the outcome is written to the audit log;
6. anything unexpected, including an exception anywhere above, fails closed:
   nothing runs and the failure is recorded.

The planner has no execution authority of any kind. It returns steps; it does not
import the executor, the registry or a subprocess, and a test enforces that.

### Approvals

An approval is bound to one tool and one exact set of arguments (SHA-256 of the
canonical JSON), is single use (consuming it flips the row with
`UPDATE ... WHERE status='approved' AND consumed_at IS NULL`, so a replay or a
race finds nothing to claim), and expires `APPROVAL_TTL_HOURS` after it was
requested, including after it was approved. Changing any argument requires a new
approval.

### Workspace isolation

Absolute paths, `..` components and any symbolic link between the workspace root
and the target are refused before a filesystem operation. The final path is
resolved and checked against the root, and files are opened with `O_NOFOLLOW`, so
a link cannot be swapped in between the check and the write.

### Audit log

Every decision, whether allowed, approval requested, approval decided, approval
consumed, denied or failed, is appended to `audit_log` with the actor, tool, task,
step, approval, argument fingerprint and outcome. There is no update or delete path.

### Audit anchors and their operating limits

The hash chain alone cannot prove that history was not rewritten, because the
chain and the rows it protects live in the same SQLite file. The anchor is what
makes a rewrite visible: `ANCHOR_PROVIDER` decides where checkpoints go.

* `file` (the default) writes checkpoints next to the database. This is an
  operating limitation, not a guarantee: anyone who can write the database file
  can also write its checkpoint file, and a rewrite of both is not detectable
  from inside this process. Treat `file` as a development and single-operator
  setting.
* `http` and `s3` send checkpoints to a store the operator controls, over HTTPS,
  append-only and sequenced, signed with `ANCHOR_SIGNING_KEY`, keyed by the
  database UUID rather than a path, and fail closed: if the checkpoint cannot be
  written, the audited action does not happen. This is what makes a rewritten
  local database visible, because the older checkpoints survive outside it.

The `s3` adapter is covered by tests against a stub only. It has never been
connected to a real bucket, so the external anchor must not be described as
active until a real connection succeeds and the checkpoints still verify after
an application restart.

### Encrypted audit details

`AUDIT_ENCRYPTION` is off by default, so a development database stays readable.
When it is on, `audit_log.detail` is stored as `enc:v1:<key_id>:<nonce>:<ciphertext>`
under a per-record key, wrapped by a key that lives outside the database
(`AUDIT_KEK_PROVIDER`). The row keeps its place and its hash, so the chain needs
no rebuild. Destroying a record's key makes the detail unreadable for good, which
is how a redaction is meant to work here.

The freeze that stops writes during a redaction holds across processes, not only
threads: an exclusive `flock` on `data/audit.lock` is the barrier, and a single
`audit_freeze` row carries the visible state and a monotonic fence. A freeze lasts
`AUDIT_FREEZE_TTL_SECONDS` (120 by default) and the holder renews it by a
conditional update on its fence, so a holder whose ownership ended cannot keep
writing. If the holder dies, the freeze expires and the service does **not**
resume: it records `freeze_expired`, enters a recovery state, and stays there
until the erasure state has been checked and cleared.

Destroying a key needs its own credential (`AUDIT_DESTROY_CREDENTIAL`), held by a
maintenance tool and never given to the process that serves traffic. A redaction
runs in two signed phases in the anchor: an intent naming the operator, the
reason, the record and the key, then a confirmation naming the intent it
completes. Audit writers are frozen for the whole of it, the chain and the anchor
are verified before it starts, and the erasure is written to the log itself once
it finishes. An interrupted redaction leaves its intent in the anchor, and the
application refuses to serve until the maintenance tool confirms or completes it
(`resume_erasures`).

Re-sealing plaintext rows changes their hashes, so a migration rebuilds the chain.
Each rebuild is recorded in the anchor as a signed pair (old head, new head)
before the first row is touched, which is what lets an older checkpoint be read as
superseded instead of as a rewrite.

### Loopback only

Loopback is the default. The app is not reachable from another machine unless
LAN mode is switched on and a pairing token exists; that path is described under
*Pairing a phone on the LAN*. In the default mode, two independent guards enforce
that nothing else can reach it:

* `run.py` (and `START_WINDOWS.bat`) refuses to bind anything that is not a
  loopback address — `python run.py --host 0.0.0.0` exits with code 2 and prints
  the reason instead of serving;
* `LoopbackOnlyMiddleware` rejects any request whose `Host` header is not a
  loopback name, so a public bind cannot serve traffic even if the launcher is
  bypassed.

### Pairing a phone on the LAN

Loopback stays the default. To let a phone on the same Wi-Fi reach the server:

1. Set `AUTH_MODE=lan` in `.env`.
2. Run `python -m app.auth pair`. It prints a token once and stores only its
   hash, so reading the database does not hand out the token.
3. Start the server on the LAN: `python run.py --host 0.0.0.0 --port 8000`. The
   launcher allows a non-loopback bind only in LAN mode with a token present;
   otherwise it exits with code 2 and prints the reason.
4. On the phone, open `http://<laptop-ip>:8000/pair?t=<token>`. A correct token
   sets an HttpOnly `SameSite=Strict` session cookie for `AUTH_SESSION_HOURS`
   (720 by default). A wrong one returns 401 and sets nothing.
5. `python -m app.auth status` and `GET /api/auth/status` report the mode, whether
   a token exists, and whether this device is paired.

Running `pair` again rotates the token, and every paired device has to pair
again. There is no per-device revocation in this version. What this protects is
the network path; it does not protect against someone who holds the token.

### Concurrency

An approval can be spent once, even under a race: two threads consuming the same
approval at the same moment produce exactly one success and one audited refusal,
and the audit log never records two consumptions for one approval.

### CI

`.github/workflows/ci.yml` runs on every push to `main` and `feature/**` and on
pull requests to `main`: Python 3.10, 3.11 and 3.12, byte-compile, the full test
suite, and a scan for committed secrets.

## Phase 3 — Agent Core v1 (local model planner)

The agent can now plan with a real local model instead of keyword rules. Nothing
leaves the machine: the only engine is Ollama, there is no cloud fallback, and a
model that cannot answer fails the task instead of quietly falling back to the
rule-based planner.

```
AGENT_PLANNER=llm        # basic (default) or llm
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5:3b  # any model you have pulled
```

### Install Ollama and pick a model

1. Install Ollama from <https://ollama.com/download> (Windows, macOS, Linux).
2. Start it: the Windows installer runs it in the tray; on Linux `ollama serve`.
3. Pull a small model that handles Arabic and English:
   `ollama pull qwen2.5:3b` (about 2 GB, runs on 8 GB of RAM).
   A larger model such as `qwen2.5:7b` plans better if the machine can hold it.
4. Check it answers: `ollama run qwen2.5:3b "قول تمام"`.
5. Set `OLLAMA_MODEL` in `.env` to the model you pulled, and `AGENT_PLANNER=llm`.

### What the planner is allowed to return

The model answers with JSON only. Before anything runs, the plan is checked:
the shape must be `{"steps": [...]}`, each step's action must be `tool` or
`answer`, a tool step must name a tool that exists in the registry, and its
arguments must match that tool's own signature exactly. Unknown fields, unknown
tools, wrong argument names or types, more steps than the cap, or an action other
than `tool`/`answer` reject the whole plan. The planner never runs anything: the
only path to a tool is the executor, where the approval gate lives.

### Result verification

A tool that returns without raising is not proof it worked. After each tool step
the orchestrator checks the world, not the claim: a write must leave the file on
disk with the expected content, a read must return text, a listing must return a
list, a calculation must return a number. A failed check fails the step and the
task, and is written to the audit log as `tool.unverified`.

### A worked example

Request: `احسب 12*8`

1. The planner sends the goal and the tool list to the local model.
2. The model answers:
   `{"steps": [{"action": "tool", "tool": "calculator", "args": {"expression": "12*8"}, "description": "احسب"}]}`
3. Validation: the tool exists, `expression` matches the calculator's signature,
   the plan is under the cap. A final answer step is appended for the result.
4. The executor runs the calculator (no approval needed: it is a safe tool).
5. Verification: the output is a number.
6. The task completes with `96`.

A write request goes the same way, except the executor returns
`awaiting_approval` and the task stops until a human approves it.

### Honest status

- Stages 1 and 2 are implemented and tested: the LLM planner with strict
  validation, the planner wired into the orchestrator, and result verification.
- Stage 3 is partly done: the Ollama client has a status check, a timeout and
  errors that never carry the goal or a credential. There is no remote runtime:
  nothing here executes on another machine, and no hybrid remote path is claimed.
- Stage 4: the tests are in `tests/test_llm_planner.py` and
  `tests/test_agent_core.py`. The model is mocked in all of them; the one real
  Ollama test is skipped unless `YOUSSEF_REAL_OLLAMA=1` is set and a model is
  running.

## What this version does

- Chat with a real model once a provider is configured.
- Conversations and messages persisted in SQLite.
- Simple memory store with keyword retrieval.
- Health endpoint that reports configuration without leaking the key.
- Runs bound to `127.0.0.1` only.
- (Phase 2) Plans a goal into steps and runs the safe ones.
- (Phase 2) Stops every file write at a human approval gate, and records the decision.
- (Phase 2) Keeps a sandboxed workspace the tools cannot escape.

## What this version does not do

It does not control the computer, run shell commands, browse the web, publish apps, or reach any of your accounts. There is no Android app: the phone reaches the same server through its browser after pairing, which is described below. There is no Workspace Mode and no multi-user support, and the pairing token is not a user system: it has no roles, and it protects the network path, not the person holding the token.

Phase 2 shipped with the rule-based planner. Phase 3 adds the local model planner, off by default (`AGENT_PLANNER=llm`). Neither phase includes: a shell or code-execution tool, a browser tool, long-term semantic memory (retrieval is still keyword matching), retries, or parallel steps. Those are later phases and each needs its own scoped tool plus the approval gate. The interface now has chat, dashboard, tasks, memory and settings screens, so the earlier note that Phase 2 was API-only no longer applies.

Known limits, stated plainly: on the default loopback mode there is no authentication, so any local process that can reach the port can request approvals and approve them. LAN mode does exist and needs a pairing token, but it is a single shared secret with no roles, so anyone who holds the token has the same power as the owner, and there is no way to revoke one device without re-pairing all of them. The launcher refuses a public bind unless LAN mode is on and a token exists, and the app rejects a non-loopback `Host` header, but that is a guard rail, not a user system. The audit log lives in the same SQLite file as the rest of the data, so a local administrator can edit it (the Ed25519 signing and anchoring make that visible). Approvals are bound to arguments but not to a person, and there is no rate limiting.

## Security notes

- The server listens on `127.0.0.1` only. Do not expose it to a public network before adding authentication.
- No credentials are stored in the repository. `.env` is git-ignored.
- `.env.example` contains empty placeholders only.
- API keys are read from the environment at startup and are never returned by an endpoint.

### Migration at a representative size

`tests/test_migration_volume.py` builds a 5,000-row database with 200 tasks,
migrates it, interrupts the migration in the middle and resumes it, and restores
an older key store over a destroyed key. The size is chosen so the suite runs in
seconds: it is representative of the shape of the data, not of production volume,
and no production data was used, because there is no production database yet.

## Verification status

Checked on Python 3.10 with the versions resolved from `requirements.txt` (`fastapi`, `uvicorn`, `httpx`, `python-dotenv`):

- Dependencies install cleanly.
- The app imports and starts with `uvicorn app.main:app`.
- `GET /`, `GET /static/index.html`, `GET /api/health`, `GET/POST /api/memories`, `DELETE /api/memories/{id}`, `POST /api/chat` (mock provider), `GET /api/conversations`, `GET /api/conversations/{id}` all return the expected status codes.
- `POST /api/chat` with an empty message returns 422.
- With `AI_PROVIDER=ollama` and no Ollama running, `POST /api/chat` returns 503 with a clear message instead of crashing.
- Not tested: a live Ollama model, a live cloud provider (no credentials available), and the Windows BAT file (tested on Linux only).

Phase 2 (`python -m pytest tests -q`, Python 3.10): **24 passed**. That covers the Phase 1 endpoints above plus:

- the tool registry lists all four tools and an unknown tool returns 404;
- the calculator returns 84 for `12*(3+4)` and refuses `__import__('os').system('ls')`, `1/0` and `9**99999`;
- `workspace_write` returns 409 and writes nothing until the approval is approved, then the file appears with the right content;
- `workspace_read` refuses `../../etc/passwd` and `/etc/passwd`;
- an agent goal of `احسب 12*(3+4)` completes with 84 in the result;
- an agent goal that writes a file pauses as `awaiting_approval`, completes after approval, and leaves the file absent when rejected;
- task listing/get/resume endpoints, the 409 on resuming a finished task, and the task memory row.

Also run against a real `uvicorn` server (not only the test client): health, index page, tool list, a calculator goal, a write goal that paused, the approval that then wrote the file, and the Phase 1 chat endpoint all behaved as above.

Phase 2.5 adds `tests/test_security.py` (15 tests), `tests/test_concurrency.py` (3 tests) and `tests/test_bind.py` (14 tests). Full suite: **56 passed**. The security tests cover an expired approval, an approval reused for another file, an approval reused for another tool, an approval used twice, resuming a rejected task, malformed arguments, a symlink to a file outside the workspace, a symlinked directory, a failed write, approval state surviving a restart, a direct tool call that tries to skip the gate, an unknown tool, the audit log, and the planner having no execution authority.

## Notes

- `README_AR.md` is the original Arabic documentation and is kept as-is.
- The chat context string in `app/main.py` had a stray leading `n` before the newline; it was corrected.
- The deprecated `@app.on_event("startup")` hook was replaced with a FastAPI `lifespan` handler, because FastAPI warns that `on_event` will be removed. It does the same work: create the tables, then expire stale approvals.
