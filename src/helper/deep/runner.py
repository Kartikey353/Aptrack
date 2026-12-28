#!/usr/bin/env python3
"""Deep-mode runner: attaches the Frida agent (hooks.js) to the given pids and
prints one JSON object per line on stdout:

    {"pid": 123, "kind": "message", "payload": {...}}
    {"pid": 123, "kind": "attached"} / {"kind": "error", "message": "..."}

Exits when stdin closes (the helper owns this process).

Usage: runner.py <hooks.js> <pid> [<pid> ...]
Requires: pip install frida
"""
import json
import sys
import threading


def out(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


def main():
    if len(sys.argv) < 3:
        out({"kind": "error", "message": "usage: runner.py hooks.js pid..."})
        return 2
    try:
        import frida  # noqa: F401
    except Exception as exc:  # pragma: no cover
        out({"kind": "error", "message": "Python module 'frida' not found: %s. Install with: pip3 install frida" % exc})
        return 3

    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        source = fh.read()

    sessions = []
    for raw in sys.argv[2:]:
        pid = int(raw)
        try:
            session = frida.attach(pid)
        except Exception as exc:
            out({"pid": pid, "kind": "error", "message": str(exc)})
            continue

        def on_message(message, _data, pid=pid):
            if message.get("type") == "send":
                out({"pid": pid, "kind": "message", "payload": message.get("payload")})
            elif message.get("type") == "error":
                out({"pid": pid, "kind": "error", "message": message.get("description", "script error")})

        def on_detached(reason, *_args, pid=pid):
            out({"pid": pid, "kind": "detached", "message": str(reason)})

        try:
            script = session.create_script(source)
            script.on("message", on_message)
            session.on("detached", on_detached)
            script.load()
            sessions.append((pid, session))
            out({"pid": pid, "kind": "attached"})
        except Exception as exc:
            out({"pid": pid, "kind": "error", "message": str(exc)})

    if not sessions:
        out({"kind": "error", "message": "Could not attach to any process"})
        return 4

    stop = threading.Event()

    def wait_stdin():
        try:
            sys.stdin.read()
        finally:
            stop.set()

    threading.Thread(target=wait_stdin, daemon=True).start()
    stop.wait()
    for _pid, session in sessions:
        try:
            session.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
