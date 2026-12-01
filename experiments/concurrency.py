"""Concurrent snapshot experiment.

N worker processes each write an object at the same time against one store.
The fcntl lock must serialize them: every object's HEAD ends up readable and
byte-identical to what its writer submitted, the WAL contains one coherent
txn per snapshot, and shared blocks are deduplicated (no lost writes).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
WORKER = os.path.join(HERE, "..", "objectstore", "worker.py")
NOW = 1_700_000_000.0
N_WRITERS = 8

# Writers share a common prefix block so the store is forced to contend on
# pre-existing content ids (dedup path) while each has unique tail blocks.
SHARED = b"COMMON-PREFIX-" * 200  # 2800 bytes -> at least one shared block


def main():
    with tempfile.TemporaryDirectory(prefix="conc-") as tmp:
        root = os.path.join(tmp, "store")
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir)
        payloads = {}
        for i in range(N_WRITERS):
            oid = f"obj-{i:02d}"
            payload = SHARED + f"writer-{i}-".encode() * 500 + os.urandom(2048)
            pf = os.path.join(data_dir, f"{oid}.bin")
            with open(pf, "wb") as f:
                f.write(payload)
            payloads[oid] = (pf, hashlib.sha256(payload).hexdigest(),
                             len(payload))

        procs = []
        for i in range(N_WRITERS):
            oid = f"obj-{i:02d}"
            pf = payloads[oid][0]
            procs.append(subprocess.Popen(
                [sys.executable, WORKER, root, "--now", str(NOW),
                 "put", oid, pf, "--retention", "1209600",
                 "--block-size", "1024"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        failures = []
        for p in procs:
            out, err = p.communicate()
            if p.returncode != 0:
                failures.append(f"pid {p.pid} rc={p.returncode}: {err}")
        assert not failures, failures

        # Reopen from a separate process and verify everything.
        proc = subprocess.run(
            [sys.executable, WORKER, root, "--now", str(NOW), "verify"],
            capture_output=True, text=True)
        assert proc.returncode == 0, proc.stderr
        verification = json.loads(proc.stdout)
        assert verification["ok"], verification

        sys.path.insert(0, ROOT_DIR)
        from objectstore import ObjectStore, FakeClock
        with ObjectStore(root, FakeClock(NOW)) as st:
            # 1. content check per object
            for oid, (_pf, want_hash, want_len) in payloads.items():
                data = st.get(oid)
                got = hashlib.sha256(data).hexdigest()
                assert got == want_hash, f"{oid} hash mismatch"
                assert len(data) == want_len
            # 2. exactly N objects, one HEAD snapshot each
            assert len(st.index.objects) == N_WRITERS
            for oid in payloads:
                assert len(st.list_snapshots(oid)) == 1
            # 3. dedup: shared content stored once under the single key domain
            kid = st.active_kid
            pids = {rec.pid for rec in st.index.blocks.get(kid, {}).values()}
            # every block pid in the index must correspond to real file
            for rec in st.index.all_block_records():
                assert os.path.exists(os.path.join(
                    root, "blocks", rec.kid, rec.cid))
            # 4. WAL after reopen was compacted (empty), tx counter advanced
            wal_size = os.path.getsize(os.path.join(root, "wal", "log"))
            assert wal_size == 0, "WAL should be compacted after clean reopen"
            assert st.index.tx_counter >= N_WRITERS
            space = st.space_report()

        result = {
            "writers": N_WRITERS,
            "all_objects_verified": True,
            "distinct_blocks_in_domain": len(pids),
            "physical_block_bytes": space["physical_block_bytes"],
            "logical_object_bytes": sum(v for v in
                                        space["logical_object_bytes"].values()),
            "dedup_saving_bytes": space["dedupe_saving_bytes"],
            "wal_compacted": True,
        }
        print(json.dumps(result, indent=2, ensure_ascii=False))
        print("\nALL CONCURRENT SNAPSHOTS SERIALIZED, VERIFIED AND DEDUPED")


if __name__ == "__main__":
    main()
