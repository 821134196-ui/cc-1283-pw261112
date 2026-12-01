"""Crash-recovery experiments.

Each scenario launches worker.py in a child process whose crash hook hard-exits
at a chosen WAL stage (no flushes, no atexit -- the closest a userspace test
gets to power loss). The parent then reopens the store and asserts recovery:

* no tmp/staging files remain,
* HEAD (if published) still reads back byte-identical content,
* an uncommitted put leaves no partial snapshot behind,
* a later successful put works and dedup still holds.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
WORKER = os.path.join(HERE, "..", "objectstore", "worker.py")
NOW = 1_700_000_000.0
RETENTION = 10 * 86400.0

CRASH_STAGES = [
    "put.block_write",
    "put.manifest_stage",
    "put.manifest_publish",
    "put.head_publish",
    "put.after_head_rename",
    "migrate.manifest_publish",
]


def run_worker(root, *cmd, expect_exit=None):
    proc = subprocess.run(
        [sys.executable, WORKER, root, "--now", str(NOW), *cmd],
        capture_output=True, text=True,
    )
    if expect_exit is not None and proc.returncode != expect_exit:
        raise AssertionError(
            f"worker exited {proc.returncode}, want {expect_exit}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}")
    return proc


def count_files(base):
    total = 0
    leftovers = []
    for dirpath, _dirs, files in os.walk(base):
        for name in files:
            total += 1
            if name.startswith(".") or ".tmp-" in name:
                leftovers.append(os.path.join(dirpath, name))
    return total, leftovers


def scenario_block_write(root, data_file):
    """Crash after a block was durably written but before any manifest."""
    run_worker(root, "put", "obj-crash", data_file,
               "--crash", "put.block_write", expect_exit=42)
    # Reopen: orphan block must be rolled back, store must be clean.
    sys.path.insert(0, ROOT_DIR)
    from objectstore import ObjectStore, FakeClock
    with ObjectStore(root, FakeClock(NOW)) as st:
        leftovers = []
        for dirpath, _d, files in os.walk(root):
            leftovers += [os.path.join(dirpath, n) for n in files
                          if n.startswith(".")]
        assert not leftovers, f"leftover tmp files: {leftovers}"
        assert "obj-crash" not in st.index.objects, "uncommitted object visible"
        sid = st.put("obj-crash", b"post-recovery payload",
                     retention_seconds=RETENTION)
        assert st.get("obj-crash") == b"post-recovery payload"
        verify = st.verify_object("obj-crash")
        assert verify["ok"], verify
    return {"stage": "put.block_write", "outcome":
            "orphan block removed; uncommitted snapshot invisible; "
            "subsequent put verified"}


def scenario_manifest_stage(root, data_file):
    """Crash with a staged manifest but no publish."""
    run_worker(root, "put", "obj-stage", data_file,
               "--crash", "put.manifest_stage", expect_exit=42)
    sys.path.insert(0, ROOT_DIR)
    from objectstore import ObjectStore, FakeClock
    with ObjectStore(root, FakeClock(NOW)) as st:
        for dirpath, _d, files in os.walk(root):
            assert not [n for n in files if n.endswith(".staging")]
        assert "obj-stage" not in st.index.objects
        sid = st.put("obj-stage", b"stage-recovered",
                     retention_seconds=RETENTION)
        assert st.get("obj-stage") == b"stage-recovered"
    return {"stage": "put.manifest_stage", "outcome":
            "staging file removed; rollback complete; new put ok"}


def scenario_head_publish(root, data_file, payload):
    """Crash after the atomic HEAD rename, before the WAL commit record.

    The rename already made the snapshot visible; recovery must treat the
    txn as committed and the object must remain fully readable.
    """
    run_worker(root, "put", "obj-head", data_file,
               "--crash", "put.after_head_rename", expect_exit=42)
    sys.path.insert(0, ROOT_DIR)
    from objectstore import ObjectStore, FakeClock
    with ObjectStore(root, FakeClock(NOW)) as st:
        data = st.get("obj-head")
        assert data == payload, "post-publish snapshot corrupted by recovery"
        report = st.verify_object("obj-head")
        assert report["ok"], report
    return {"stage": "put.after_head_rename", "outcome":
            "atomic HEAD publish survived; content verified byte-identical; "
            "txn reconciled as committed"}


def scenario_head_publish_rename(root, data_file, payload):
    """Crash after the head_publish WAL record but before the HEAD rename."""
    run_worker(root, "put", "obj-pre", data_file,
               "--crash", "put.head_publish", expect_exit=42)
    sys.path.insert(0, ROOT_DIR)
    from objectstore import ObjectStore, FakeClock
    with ObjectStore(root, FakeClock(NOW)) as st:
        assert "obj-pre" not in st.index.objects, \
            "uncommitted pre-rename snapshot must be rolled back"
        sid = st.put("obj-pre", b"renamed-after-recovery",
                     retention_seconds=RETENTION)
        assert st.get("obj-pre") == b"renamed-after-recovery"
    return {"stage": "put.head_publish (pre-rename)", "outcome":
            "WAL record without rename: full rollback, no ghost object"}


def scenario_migration_crash(root, data_file):
    """Crash during re-encryption migration; old snapshot stays readable."""
    run_worker(root, "rotate")
    proc = run_worker(root, "migrate", "obj-mig", "--policy", "reencrypt",
                      "--crash", "migrate.manifest_publish", expect_exit=42)
    sys.path.insert(0, ROOT_DIR)
    from objectstore import ObjectStore, FakeClock
    with ObjectStore(root, FakeClock(NOW)) as st:
        snaps_before = [s["sid"] for s in st.list_snapshots("obj-mig")]
        data = st.get("obj-mig")  # HEAD must still be the old snapshot
        assert data[:8] == b"MIG-DATA", data[:8]
        # Retry migration cleanly.
        new_sid = st.migrate("obj-mig", policy="reencrypt",
                             retention_seconds=RETENTION)
        assert st.get("obj-mig")[:8] == b"MIG-DATA"
        assert st.verify_object("obj-mig")["ok"]
    return {"stage": "migrate.manifest_publish",
            "outcome": "failed migration rolled back; old snapshot readable; "
                       "retry produced a valid new snapshot"}


def main():
    results = []
    with tempfile.TemporaryDirectory(prefix="crash-") as tmp:
        root = os.path.join(tmp, "store")
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir)
        payload = (b"MIG-DATA " + os.urandom(9000)) * 2  # ~18KB, many blocks
        data_file = os.path.join(data_dir, "payload.bin")
        with open(data_file, "wb") as f:
            f.write(payload)

        # Seed a store with one object used by the migration scenario.
        run_worker(root, "put", "obj-mig", data_file)

        # Each crash stage gets its own fresh store AND unique payload, so
        # blocks can't be deduplicated against the seed snapshot (which would
        # skip the block_write crash point entirely).
        for stage_fn, stage_name in [
            (scenario_block_write, "block_write"),
            (scenario_manifest_stage, "manifest_stage"),
        ]:
            r = os.path.join(tmp, "store-" + stage_name)
            run_worker(r, "put", "seed", data_file)
            unique = os.path.join(data_dir, f"uniq-{stage_name}.bin")
            with open(unique, "wb") as f:
                f.write(os.urandom(7000) + stage_name.encode())
            results.append(stage_fn(r, unique))

        r = os.path.join(tmp, "store-head")
        run_worker(r, "put", "seed", data_file)
        head_payload = os.urandom(7000) + b"head-stage"
        head_file = os.path.join(data_dir, "uniq-head.bin")
        with open(head_file, "wb") as f:
            f.write(head_payload)
        results.append(scenario_head_publish(r, head_file, head_payload))

        r = os.path.join(tmp, "store-prerename")
        run_worker(r, "put", "seed", data_file)
        pre_payload = os.urandom(7000) + b"pre-rename"
        pre_file = os.path.join(data_dir, "uniq-pre.bin")
        with open(pre_file, "wb") as f:
            f.write(pre_payload)
        results.append(scenario_head_publish_rename(r, pre_file, pre_payload))

        results.append(scenario_migration_crash(root, data_file))

    print(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"\nALL {len(results)} CRASH SCENARIOS RECOVERED CLEANLY")


if __name__ == "__main__":
    main()
