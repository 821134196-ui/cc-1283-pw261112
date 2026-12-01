"""Subprocess worker: every command opens the store with an injected clock.

The fake clock's epoch is passed on the command line so that processes
restarted after a simulated crash continue at the same simulated time.

Usage:
  worker.py <root> --now <epoch> <command> [args...]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# Allow running both as `python -m objectstore.worker` and as a loose script
# from the repo root.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from objectstore import ObjectStore, FakeClock  # noqa: E402


def _store(args, crash_stage=None):
    clock = FakeClock(args.now)

    def hook(stage):
        if crash_stage and stage == crash_stage:
            # Hard exit: no finally blocks, no flushes -- power-loss style.
            os._exit(42)

    return ObjectStore(args.root, clock, crash_hook=hook)


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("root")
    p.add_argument("--now", type=float, required=True)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("put")
    sp.add_argument("oid")
    sp.add_argument("file")
    sp.add_argument("--retention", type=float, default=86400.0)
    sp.add_argument("--block-size", type=int, default=4096)
    sp.add_argument("--crash")

    sp = sub.add_parser("rotate")

    sp = sub.add_parser("migrate")
    sp.add_argument("oid")
    sp.add_argument("--policy", choices=["reuse", "reencrypt"],
                    default="reuse")
    sp.add_argument("--retention", type=float, default=86400.0)
    sp.add_argument("--crash")

    sp = sub.add_parser("get")
    sp.add_argument("oid")
    sp.add_argument("--out")

    sp = sub.add_parser("verify")
    sp.add_argument("oid", nargs="?")

    sp = sub.add_parser("gc")
    sp.add_argument("--no-destroy", action="store_true")

    sp = sub.add_parser("info")

    args = p.parse_args(argv)

    with _store(args, crash_stage=getattr(args, "crash", None)) as st:
        if args.cmd == "put":
            with open(args.file, "rb") as f:
                data = f.read()
            sid = st.put(args.oid, data,
                         retention_seconds=args.retention,
                         block_size=args.block_size)
            print(sid)
        elif args.cmd == "rotate":
            print(st.rotate_key("cli rotation"))
        elif args.cmd == "migrate":
            sid = st.migrate(args.oid, policy=args.policy,
                             retention_seconds=args.retention)
            print(sid)
        elif args.cmd == "get":
            data = st.get(args.oid)
            if args.out:
                with open(args.out, "wb") as f:
                    f.write(data)
            else:
                sys.stdout.buffer.write(data)
        elif args.cmd == "verify":
            print(json.dumps(
                st.verify_all() if args.oid is None
                else st.verify_object(args.oid),
                indent=2))
        elif args.cmd == "gc":
            print(json.dumps(st.gc(destroy_keys=not args.no_destroy),
                             indent=2))
        elif args.cmd == "info":
            print(json.dumps({
                "space": st.space_report(),
                "keys": st.key_retirement_report(),
                "snapshots": {
                    oid: st.list_snapshots(oid)
                    for oid in sorted(st.index.objects)},
            }, indent=2))


if __name__ == "__main__":
    main()
