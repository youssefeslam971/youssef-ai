# Release Candidate — Phase 3 v1

This page is the record for the Release Candidate. It says what was tested, how,
what was not tested, and what the current limits are. Nothing here is a claim
about hardware or a phone that has not been run yet.

Status: **Release Candidate prepared, not approved.** The real end-to-end test
(phone on the same Wi-Fi as the laptop, real model, real approval) has not run
yet. It needs the laptop. Until it passes, this is a candidate, not a release.

## 1. The commit

| What | Value |
| --- | --- |
| Branch | `feature/phase-2-agent` |
| Tag | `phase3-v1-rc1` — a plain tag, no release page |
| Tag target | the commit that contains this page; its full SHA is in the tagging report and is also readable with `git rev-parse phase3-v1-rc1` |
| Pull request | #1, still Draft, not merged |
| `main` | untouched at `bfa338b841d076f6b49fcd839141355b43ac54f6` |

The tag was created only after CI passed on that exact commit: the full test
suite and the secrets scan, on both the push run and the pull-request run. The
tag is never moved and never placed on `main`, and PR #1 is never merged as part
of this release candidate.

To verify the commit without trusting this page:

```
git clone https://github.com/youssefeslam971/youssef-ai.git
cd youssef-ai
git fetch --tags
git checkout phase3-v1-rc1
python -m pytest tests -q
```

## 2. The tests: what each group actually proves

200 tests collected on Python 3.10.12: **199 pass, 1 skipped** (the skipped one
is the real-model test, which only runs when `YOUSSEF_REAL_OLLAMA=1` and a model
is running).

| File | Tests | What it proves | Real or mocked |
| --- | --- | --- | --- |
| `test_phase1.py` | 7 | Phase 1 still works: chat endpoint, SQLite persistence, memory store, health | REAL (in-process HTTP) |
| `test_phase2.py` | 17 | Tools, the approval gate, and the orchestrator end to end | REAL (in-process HTTP) |
| `test_security.py` | 15 | The protection itself, not that an endpoint exists: the approval boundary holds | REAL (in-process HTTP) |
| `test_hardening.py` | 9 | Specific claims from the second architecture review | REAL |
| `test_hardening2.py` | 69 | Eight findings from the third review, one mechanism each | REAL |
| `test_concurrency.py` | 5 | Two threads spending one approval: exactly one success, one audited refusal | REAL (threads) |
| `test_freeze.py` | 5 | The freeze holds across processes; a killed holder is recoverable | REAL PROCESSES (`subprocess`) |
| `test_bind.py` | 15 | A non-loopback bind is refused, `run.py` exits 2, a foreign `Host` header is rejected | REAL PROCESS (launches the app) |
| `test_lan_auth.py` | 12 | LAN is refused until a device pairs; the session cookie; rotation ends old sessions | REAL (in-process HTTP) |
| `test_anchor_signing.py` | 7 | Ed25519 signing, trust from pinning, rotation | REAL (real keys) |
| `test_llm_planner.py` | 17 | What the planner accepts and refuses, given text a model could plausibly return | **MOCKED** (16 mocked, 1 real test skipped by default) |
| `test_agent_core.py` | 18 | The LLM planner inside the real loop, and result verification | **MOCKED** |
| `test_migration.py` | 1 | A Phase 1 database keeps its data when Phase 2/2.5 starts on it | REAL |
| `test_migration_volume.py` | 3 | A 5,000-row database migrates, an interrupted migration resumes, a restore survives a destroyed key | REAL |

Read the two mocked groups carefully, because they are the ones a test count
flatters:

* `test_llm_planner.py` and `test_agent_core.py` feed the planner text a model
  *could* return. They prove the validation, the refusal paths and the
  verification step are correct for that text. They do **not** prove a real
  model will produce acceptable plans.
* Most API tests use FastAPI's `TestClient`, which runs the app in the same
  process and never opens a socket. Only `test_bind.py` and `test_freeze.py`
  start a second real process.
* No test in the suite proves the phone-on-LAN path end to end, and none proves
  the Windows launcher on Windows. The suite ran on Linux.

What a passing suite does not mean: it is not a security approval. It means the
claims encoded in those files held on this machine on this run.

## 3. Secrets scan: what was searched for

Scanned every tracked file (61 files) for:

* private key blocks (`-----BEGIN … PRIVATE KEY-----`)
* GitHub tokens (`ghp_`, `github_pat_`)
* OpenAI-style keys (`sk-…`), AWS keys (`AKIA…`)
* any assignment of a literal value to a name containing key / token / secret /
  password
* tracked `.env` files (`.env` is git-ignored; only `.env.example` is tracked)

Result: **no real secret found.** Every hit was a false positive: the word
"token" in the fencing-token code (`app/agent/leases.py`), and the secret-scan
step in `.github/workflows/ci.yml` itself. `.env.example` contains empty
placeholders, except the Ollama defaults (`http://127.0.0.1:11434`,
`qwen2.5:3b`), which are not secrets.

CI also runs this scan on every push, so a future commit that adds a key fails
the build.

What a scan cannot prove: that no secret ever existed in the history, or that
nothing sensitive sits in a file outside the repository (`.env`, the database,
the key store). `.env` and `data/` are git-ignored; treat both as private.

## 4. Windows run guide

**First time**

1. Install Python 3.10 or newer from python.org. During setup tick
   *Add python.exe to PATH*.
2. Extract the project folder somewhere simple, for example `C:\youssef-ai`.
3. Double-click `START_WINDOWS.bat`. It creates `.venv`, installs
   `requirements.txt`, copies `.env.example` to `.env` on the first run, and
   starts the server.
4. Open <http://127.0.0.1:8000>.

If the BAT file does not work, run the same steps by hand in the project folder:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
python run.py --host 127.0.0.1 --port 8000
```

**The local model (optional, and the reason Phase 3 exists)**

1. Install Ollama from ollama.com and let it run.
2. In a terminal: `ollama pull qwen2.5:3b` (about 2 GB; the smallest useful one
   is `qwen2.5:1.5b`, see the limits section).
3. In `.env` set `AGENT_PLANNER=llm` and `OLLAMA_MODEL=qwen2.5:3b`.
4. Restart the server. The banner in the app must say the local engine is
   running. If it says the engine is unavailable, the app will fail the task
   clearly; it will **not** silently fall back to the old planner.

**Every time after that**

Double-click `START_WINDOWS.bat`, or `.venv\Scripts\activate` then
`python run.py`.

**If a port is busy:** `python run.py --port 8001`, then open
<http://127.0.0.1:8001>.

**The tests on Windows:**

```bat
.venv\Scripts\activate
pip install -r requirements-dev.txt
python -m pytest tests -q
```

## 5. Android pairing guide

This is what makes the phone able to reach the laptop. It is a token, not a user
account: whoever holds the token can use the server, so treat it like a password
and create a new one if it leaks.

**On the laptop**

1. Open `.env` and set `AUTH_MODE=lan`. Leave `AUTH_SESSION_HOURS=720` unless you
   want devices to expire sooner.
2. Create the pairing token: `.venv\Scripts\activate` then
   `python -m app.auth pair`. It prints the token **once** and prints a line like
   `http://<this-machine>:8000/pair?t=…`.
3. Find the laptop's address: `ipconfig`, then the *IPv4 Address* of the Wi-Fi
   adapter (for example `192.168.1.20`).
4. Start the server on the LAN: `python run.py --host 0.0.0.0 --port 8000`.
   Without `AUTH_MODE=lan` **and** a token, the launcher refuses this and exits
   with code 2 — that refusal is the feature, not a bug.
5. When Windows Firewall asks, allow Python on **private** networks only.

**On the phone**

1. Connect the phone to the same Wi-Fi as the laptop.
2. Open `http://<laptop-ip>:8000/pair?t=<token>` in the browser.
3. A correct token sets the session cookie and the app opens. A wrong token
   returns 401 and nothing is set.
4. Check it worked: `http://<laptop-ip>:8000/api/auth/status` should report
   `"mode": "lan"` and `"paired": true`.

**Rotating / revoking**

Run `python -m app.auth pair` again. It creates a new token, and every device
that was paired with the old one has to pair again. There is no separate
"unpair one device" command in this version.

**What this does not protect against:** someone who has the token, and anyone
who can read the laptop's files. It protects the network path.

## 6. What is not tested (plainly)

1. **The real phone connection.** No phone has ever opened this server over the
   LAN. The pairing logic is tested; the real device is not. This is the one
   item that must pass before Phase 3 v1 is approved.
2. **The Windows launcher on Windows.** `START_WINDOWS.bat` has never been
   executed on a Windows machine. The suite ran on Linux.
3. **A real model on the owner's hardware.** A real Ollama run was done here on
   a different machine (see the limits below), not on the laptop, and not with
   the model the `.env.example` recommends.
4. **The redesigned interface on the real phone browser.** It was checked in a
   real browser at 1280×720 and 390×844 (desktop and Android sizes), not on the
   device itself.
5. **Long runs.** No soak test: nothing ran for hours, nothing ran with many
   tasks queued at once.

## 7. Current model and tool limits

**Models, measured, not guessed:**

* `qwen2.5:0.5b` cannot follow the plan schema. It failed twice on real runs.
* `qwen2.5:1.5b` is the boundary: about one in three requests was acceptable at
  first; with the verifier and the content fixes, a calculation, a listing and a
  file write all succeeded on real runs.
* `qwen2.5:3b` is what `.env.example` recommends. It has not been measured on
  the owner's machine.
* No model is fixed in code. The planner is chosen by `AGENT_PLANNER=basic|llm`,
  and the model by `OLLAMA_MODEL`.

**Tools, what exists today:**

* a calculator, and reading and writing files inside a sandboxed workspace;
* every file write stops at the human approval gate and is recorded in the audit
  log; an approval is spent once, even under a race;
* there is no shell, no code execution, no browser, no network access, no access
  to any account, no parallel steps and no retries;
* the planner is validated against a strict schema and the result of a step is
  verified before it is reported as done. When verification fails, the step is
  reported as failed. Verification is never loosened to make a model pass.

**Security state:** the audit freeze TTL is `AUDIT_FREEZE_TTL_SECONDS = 120`
seconds, which is the approved value (implemented and tested, not a pending
decision). Audit details are encrypted at rest (envelope encryption),
the audit chain is signed with Ed25519 and anchored, the anchor trust comes from
pinning, and the freeze holds across processes. The audit log lives in the same
SQLite file as the rest of the data, so a local administrator can edit it; the
signing and anchoring are what make that visible.

## 8. What goes into the tag

Only what is in the commit above: the code, the tests that pass, and this page.
Nothing that is untested is claimed as tested here. The real phone test, the
Windows run and the real-model run on the laptop are the three checks that turn
this candidate into a release.
