# How this project improves

A short rule for how YOUSSEF AI changes, so growth never comes at the cost of what already works.

1. **Extensible, not rebuilt.** New capability is added to the existing structure: a new tool, a new planner, a new store adapter. The agent core is not rewritten to make room for it.
2. **Every stable version is kept, with a way back.** The branch history and the tags are the rollback path; a change that cannot be undone is not a normal change.
3. **Regression tests come before the change is adopted.** A behaviour that worked keeps a test that proves it still works.
4. **Weak points are reviewed and proposed, not patched in passing.** A performance or design weakness becomes a written proposal with its evidence.
5. **Memory, tools, planning and autonomy grow gradually**, one capability at a time, each with its own tests.
6. **The agent may propose changes to itself. It never applies changes to code, security or permissions without human approval.** Proposals are text; the human decides.
7. **Zero budget.** No paid service, no trial that converts, no card.
8. **Security and stability are never traded for a feature.** A new feature that weakens verification, approvals or the audit path waits, or does not ship.
9. **Every release documents three things:** what changed, what was tested (with the real results), and what is still experimental.

Applied to the current version: the three real-model scenarios are the regression tests for the planner, the freeze and erasure tests are the regression tests for redaction, and the Ed25519 signing change is proposed as its own small round rather than folded into a feature branch.
