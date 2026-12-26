"""Launcher for YOUSSEF AI.

It refuses to start on a non-loopback address, because the application has no
authentication yet. Run it with `python run.py` (defaults to 127.0.0.1:8000).
"""

import argparse
import os
import sys

from app.security import PublicBindRefused, assert_safe_bind


def main() -> int:
    parser = argparse.ArgumentParser(description="Run YOUSSEF AI on a loopback address only.")
    parser.add_argument("--host", default=os.getenv("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT", "8000")))
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    try:
        host = assert_safe_bind(args.host)
    except PublicBindRefused as exc:
        # A non-loopback bind is allowed only in LAN mode, and only once a
        # pairing token exists. Without both, this is still a refusal.
        from app import auth
        from app.db import init_db
        from app.security import is_loopback_host

        if is_loopback_host(args.host):
            print(f"خطأ: {exc}", file=sys.stderr)
            return 2
        init_db()
        if not auth.lan_mode():
            print("خطأ: " + str(exc), file=sys.stderr)
            return 2
        try:
            auth.require_configured()
        except auth.AuthRefused as refusal:
            print(f"خطأ: {refusal}", file=sys.stderr)
            return 2
        host = args.host

    import uvicorn

    print(f"YOUSSEF AI على http://{host}:{args.port}")
    uvicorn.run("app.main:app", host=host, port=args.port, reload=args.reload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
