"""Run a state-changing tool in its own process, so it can really be stopped.

A thread cannot be cancelled: abandoning it leaves the work running with no way
to know when it ends. A process can be terminated and its end verified, which is
the only honest way to stop a tool that has already started changing things.

Terminating a process does not undo what it already did. So a run that had to be
killed is reported as *unconfirmed*: it may have taken effect and it may not
have. Nothing is retried on that basis.
"""

import multiprocessing as mp
import os
import traceback


def _child(tool_name: str, args: dict, queue) -> None:
    try:
        from .registry import build_default_registry

        tool = build_default_registry().get(tool_name)
        result = tool.run(args)
        queue.put({"ok": bool(result.ok), "output": result.output, "error": result.error})
    except Exception as exc:  # noqa: BLE001 - the parent reports it
        queue.put({"ok": False, "output": None, "error": f"{type(exc).__name__}: {exc}",
                   "trace": traceback.format_exc()[-2000:]})


def run_isolated(tool_name: str, args: dict, timeout: float) -> dict:
    """Run a tool in a separate process and report exactly what happened.

    The child always writes exactly one message, including when it fails, so the
    parent never has to guess from an empty queue. Every path closes the queue
    and reaps the process.
    """
    methods = mp.get_all_start_methods()
    context = mp.get_context("fork" if "fork" in methods else "spawn")
    queue = context.Queue()
    process = context.Process(target=_child, args=(tool_name, args, queue), daemon=True)

    try:
        process.start()
    except Exception as exc:  # noqa: BLE001 - reported as a failure to start
        queue.close()
        return {"status": "error", "stopped": True, "error": f"the tool process could not start: {exc}"}

    try:
        process.join(timeout)
        if process.is_alive():
            process.terminate()
            process.join(5)
            if process.is_alive():
                process.kill()
                process.join(5)
            if process.is_alive():
                return {
                    "status": "stuck",
                    "stopped": False,
                    "exitcode": process.exitcode,
                    "note": "the tool process could not be stopped",
                }
            return {
                "status": "killed",
                "stopped": True,
                "exitcode": process.exitcode,
                "note": "the process was stopped; whether the operation took effect is unknown",
            }

        try:
            payload = queue.get(timeout=5)
        except Exception:  # noqa: BLE001 - an empty queue is a failed protocol, not a success
            return {
                "status": "error",
                "stopped": True,
                "exitcode": process.exitcode,
                "error": f"the tool process ended with code {process.exitcode} and returned no result",
            }
        payload["status"] = "ok" if payload.get("ok") else "failed"
        payload["stopped"] = True
        return payload
    finally:
        try:
            queue.close()
        except Exception:  # noqa: BLE001
            pass
        if process.is_alive():
            process.kill()
            process.join(5)
