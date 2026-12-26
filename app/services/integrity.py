"""Refuse to serve on a log that does not verify.

Starting up on a broken chain would mean writing new, valid-looking rows on top
of a history that has already been altered. That is worse than not starting.
"""

from . import anchor, audit, historical


class IntegrityError(Exception):
    """Raised when the audit log does not verify, so the application refuses to run."""


def check() -> dict:
    chain_ok, chain_message = audit.verify_chain()
    anchor_ok, anchor_message = anchor.verify_against_anchor()
    try:
        recovery = audit.recovery_pending()
        live_freeze = audit.freeze_row()
        recovery_ok = not recovery and live_freeze is None
        if recovery:
            recovery_message = f"{len(recovery)} unresolved redaction(s) need recovery"
        elif live_freeze:
            recovery_message = "a redaction is in progress on this database"
        else:
            recovery_message = "no recovery is pending"
    except Exception as exc:  # noqa: BLE001
        recovery_ok, recovery_message = False, f"the recovery state could not be read: {exc}"
    try:
        pending = historical.pending_erasures()
        erasure_ok = not pending
        erasure_message = (
            f"{len(pending)} redaction(s) were started and never confirmed"
            if pending
            else "no redaction is waiting to be confirmed"
        )
    except Exception as exc:  # noqa: BLE001 - an anchor we cannot read proves nothing
        erasure_ok, erasure_message = False, f"the anchor could not be read: {exc}"
    return {
        "recovery_ok": recovery_ok,
        "recovery": recovery_message,
        "erasure_ok": erasure_ok,
        "erasure": erasure_message,
        "chain_ok": chain_ok,
        "chain": chain_message,
        "anchor_ok": anchor_ok,
        "anchor": anchor_message,
    }


def enforce() -> dict:
    result = check()
    if not result["chain_ok"]:
        raise IntegrityError(f"the audit chain does not verify: {result['chain']}")
    if not result["anchor_ok"]:
        raise IntegrityError(f"the audit log does not match its anchor: {result['anchor']}")
    if not result["recovery_ok"]:
        raise IntegrityError(f"refusing to serve while a redaction is unresolved: {result['recovery']}")
    if not result["erasure_ok"]:
        raise IntegrityError(
            f"refusing to serve with an unconfirmed redaction: {result['erasure']}; "
            "run the maintenance tool to finish it"
        )
    return result
