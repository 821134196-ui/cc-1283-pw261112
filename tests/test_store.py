"""Unit tests: crypto, dedup, retention, migration, recovery, locking."""

import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

from objectstore import ObjectStore, FakeClock
from objectstore import crypto
from objectstore.storage import BlockIndex, BlockRecord


class CryptoTests(unittest.TestCase):
    def test_roundtrip(self):
        key = crypto.new_key()
        for pt in [b"", b"x", os.urandom(100), os.urandom(5000)]:
            blk = crypto.seal(key, "k1", pt)
            self.assertEqual(crypto.unseal(blk.raw, key, "k1"), pt)

    def test_deterministic_ciphertext_enables_dedup(self):
        key = crypto.new_key()
        pt = os.urandom(777)
        a = crypto.seal(key, "k1", pt)
        b = crypto.seal(key, "k1", pt)
        self.assertEqual(a.ciphertext_hash, b.ciphertext_hash)
        self.assertEqual(a.raw, b.raw)

    def test_different_keys_different_ciphertext(self):
        pt = os.urandom(777)
        a = crypto.seal(crypto.new_key(), "k1", pt)
        b = crypto.seal(crypto.new_key(), "k2", pt)
        self.assertNotEqual(a.ciphertext_hash, b.ciphertext_hash)
        # same content id, different block id
        self.assertEqual(a.plaintext_hash, b.plaintext_hash)

    def test_tamper_and_wrong_key_rejected(self):
        key = crypto.new_key()
        blk = crypto.seal(key, "k1", b"secret block")
        raw = bytearray(blk.raw)
        raw[-10] ^= 0x01
        with self.assertRaises(ValueError):
            crypto.unseal(bytes(raw), key, "k1")
        with self.assertRaises(ValueError):
            crypto.unseal(blk.raw, crypto.new_key(), "k1")
        with self.assertRaises(ValueError):
            crypto.unseal(blk.raw, key, "k2")


class StoreTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ost-test-")
        self.clock = FakeClock(1_000_000.0)
        self.root = os.path.join(self.tmp, "store")
        self.store = ObjectStore(self.root, self.clock).__enter__()

    def tearDown(self):
        try:
            self.store.__exit__(None, None, None)
        finally:
            shutil.rmtree(self.tmp, ignore_errors=True)

    def reopen(self):
        self.store.__exit__(None, None, None)
        self.store = ObjectStore(self.root, self.clock).__enter__()
        return self.store


class BasicStoreTests(StoreTestBase):
    def test_put_get_and_dedup(self):
        data = b"AB" * 3000
        sid = self.store.put("o1", data, retention_seconds=100, block_size=512)
        self.assertEqual(self.store.get("o1"), data)
        # identical object -> same blocks, zero new physical bytes
        before = self.store.space_report()["physical_block_bytes"]
        self.store.put("o2", data, retention_seconds=100, block_size=512)
        after = self.store.space_report()["physical_block_bytes"]
        self.assertEqual(before, after)
        self.assertEqual(self.store.verify_object("o1")["ok"], True)

    def test_snapshot_history_and_old_version_readable(self):
        self.store.put("o", b"version one " * 100, retention_seconds=1000)
        self.clock.advance(10)
        self.store.put("o", b"version two " * 100, retention_seconds=1000)
        snaps = self.store.list_snapshots("o")
        self.assertEqual(len(snaps), 2)
        self.assertEqual(self.store.get("o"), b"version two " * 100)
        self.assertEqual(self.store.get("o", snaps[0]["sid"]),
                         b"version one " * 100)

    def test_index_rebuild_after_deletion(self):
        self.store.put("o", os.urandom(4096), retention_seconds=100)
        # nuke the derived index like it was corrupted/lost
        os.remove(os.path.join(self.root, "index", "index.json"))
        st = self.reopen()
        self.assertEqual(st.get("o")[:0], b"")
        self.assertGreater(st.space_report()["physical_block_bytes"], 0)


class MigrationTests(StoreTestBase):
    def _seed(self):
        data = b"migration-content-" * 500 + os.urandom(1024)
        self.store.put("doc", data, retention_seconds=10_000, block_size=256)
        return data

    def test_reuse_keeps_cross_domain_refs_and_adds_no_bytes(self):
        data = self._seed()
        before = self.store.space_report()["physical_block_bytes"]
        self.store.rotate_key()
        sid = self.store.migrate("doc", policy="reuse",
                                 retention_seconds=10_000)
        after = self.store.space_report()
        self.assertEqual(after["physical_block_bytes"], before)
        # reuse: zero block files under the new domain k2
        self.assertNotIn("k2", after["per_key_domain"])
        # the new snapshot is a pure cross-domain reference into k1
        m = [s for s in self.store.list_snapshots("doc")
             if s["sid"] == sid][0]
        self.assertEqual(m["keys"], ["k1"])
        self.assertEqual(self.store.get("doc"), data)
        rep = {r["kid"]: r for r in self.store.key_retirement_report()}
        self.assertFalse(rep["k1"]["destroyable_now"])
        self.assertEqual(len(rep["k1"]["references"]), 2)
        # k2 stays available as the active write domain despite no blocks
        self.assertTrue(self.store.keyring.has_material("k2"))

    def test_reencrypt_doubles_blocks_but_frees_k1_after_gc(self):
        data = self._seed()
        before = self.store.space_report()["physical_block_bytes"]
        self.store.rotate_key()
        self.store.migrate("doc", policy="reencrypt",
                           retention_seconds=10_000)
        after = self.store.space_report()
        self.assertGreater(after["physical_block_bytes"], before)
        self.assertIn("k2", after["per_key_domain"])
        # content still identical
        self.assertEqual(self.store.get("doc"), data)
        # old snapshot expires -> k1 destroyable; new snapshot survives
        self.clock.advance(10_001)
        gc = self.store.gc()
        self.assertTrue(any(e.endswith(
            self.store.list_snapshots("doc")[0]["sid"])
            for e in gc["expired"]) or len(gc["expired"]) >= 1)
        self.assertIn("k1", gc["destroyed"])
        self.assertNotIn("k2", gc["destroyed"])
        with self.assertRaises(Exception):
            # key material physically gone
            self.store.keyring.key("k1")
        # remaining object still reads
        self.assertEqual(self.store.get("doc"), data)

    def test_retention_blocks_key_destruction(self):
        self._seed()
        self.store.rotate_key()
        self.store.migrate("doc", policy="reuse", retention_seconds=10_000)
        # expire nothing: GC must refuse to destroy k1
        gc = self.store.gc()
        self.assertEqual(gc["destroyed"], [])
        self.assertTrue(self.store.keyring.has_material("k1"))


class RecoveryTests(StoreTestBase):
    def test_reopen_replays_compacted_wal(self):
        self.store.put("o", b"hello recovery", retention_seconds=100)
        st = self.reopen()
        self.assertEqual(st.get("o"), b"hello recovery")

    def test_rollback_uncommitted_put(self):
        # Simulate crash: append WAL records like a put that died after
        # writing its block but before manifest publish.
        data = os.urandom(2048)
        key = self.store.keyring.key("k1")
        blk = crypto.seal(key, "k1", data[:256])
        from objectstore.storage import atomic_write, f_block, WAL
        atomic_write(f_block(self.root, "k1", blk.ciphertext_hash.hex()),
                     blk.raw)
        wal = WAL(self.root)
        tx = 99
        wal.append({"tx": tx, "op": "begin", "oid": "ghost", "sid": "s-x"})
        wal.append({"tx": tx, "op": "block_write", "oid": "ghost",
                    "sid": "s-x", "kid": "k1",
                    "cid": blk.ciphertext_hash.hex()})
        wal.append({"tx": tx, "op": "manifest_stage", "oid": "ghost",
                    "sid": "s-x"})
        # no commit -> next open must roll back
        st = self.reopen()
        self.assertNotIn("ghost", st.index.objects)
        self.assertIsNone(st.index.get_block(
            "k1", blk.ciphertext_hash.hex()))
        self.assertFalse(os.path.exists(
            f_block(self.root, "k1", blk.ciphertext_hash.hex())))

    def test_head_publish_without_commit_is_reconciled(self):
        from objectstore.storage import (WAL, atomic_write, f_head,
                                         f_manifest, d_manifests)
        data = b"durable head" * 50
        sid = self.store.put("o", data, retention_seconds=1000)
        # Fake a second txn that published HEAD but never committed:
        # easiest is to append records matching an existing manifest.
        wal = WAL(self.root)
        tx = 123
        for op in ("begin", "manifest_stage", "manifest_publish",
                   "head_publish"):
            wal.append({"tx": tx, "op": op, "oid": "o", "sid": sid})
        st = self.reopen()
        self.assertEqual(st.get("o"), data)


class ConcurrencyTests(StoreTestBase):
    def test_threads_are_serialized_and_all_visible(self):
        errors = []

        def worker(i):
            try:
                self.store.put(f"obj-{i}", f"payload-{i}".encode() * 100,
                               retention_seconds=500)
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,))
                   for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(self.store.index.objects), 12)
        self.assertTrue(self.store.verify_all()["ok"])
        for i in range(12):
            self.assertEqual(self.store.get(f"obj-{i}"),
                             f"payload-{i}".encode() * 100)


class GCTests(StoreTestBase):
    def test_expired_snapshots_release_blocks_and_keys(self):
        self.store.put("o", os.urandom(3000), retention_seconds=100,
                       block_size=256)
        self.store.rotate_key()
        self.store.migrate("o", policy="reencrypt", retention_seconds=100)
        # nothing expired yet: k1 stays
        self.clock.advance(101)
        gc = self.store.gc()
        self.assertIn("k1", gc["destroyed"])
        # surviving HEAD snapshot under k2 still reads
        self.assertEqual(len(self.store.get("o")), 3000)

    def test_delete_object_drops_everything(self):
        data = b"doomed " * 500
        self.store.put("doomed", data, retention_seconds=10_000,
                       block_size=256)
        self.store.rotate_key()
        self.store.migrate("doomed", policy="reuse",
                           retention_seconds=10_000)
        self.store.delete_object("doomed")
        self.assertNotIn("doomed", self.store.index.objects)
        self.assertFalse(os.path.exists(
            os.path.join(self.root, "objects", "doomed")))
        # blocks were k1-only and the object was their only user
        gc = self.store.gc()
        self.assertIn("k1", gc["destroyed"])
        with self.assertRaises(Exception):
            self.store.get("doomed")

    def test_tampered_block_is_rejected_on_get(self):
        self.store.put("o", b"integrity " * 400, retention_seconds=500,
                       block_size=256)
        rec = next(iter(self.store.index.blocks["k1"].values()))
        path = os.path.join(self.root, "blocks", "k1", rec.cid)
        with open(path, "r+b") as f:
            f.seek(-3, os.SEEK_END)
            f.write(b"\x00\x00\x00")
        with self.assertRaises(ValueError):
            self.store.get("o")


class CrossProcessLockTests(StoreTestBase):
    def test_lock_excludes_second_writer_nonblocking(self):
        import fcntl
        self.store.put("o", b"locked content", retention_seconds=500)
        # Parent holds the flock; a separate process's non-blocking attempt
        # must fail with EWOULDBLOCK rather than proceed.
        lock_path = os.path.join(self.root, "lock", "store.lock")
        script = (
            "import fcntl, os, sys\n"
            "fd = os.open(%r, os.O_RDWR)\n"
            "try:\n"
            "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
            "except BlockingIOError:\n"
            "    print('LOCKED'); sys.exit(0)\n"
            "print('ACQUIRED'); sys.exit(1)\n"
            % lock_path
        )
        proc = subprocess.run([sys.executable, "-c", script],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.stdout.strip(), "LOCKED", proc.stderr)

    def test_two_competing_processes_both_commit_cleanly(self):
        # Release the parent's flock first, then let two fresh processes
        # contend for it: flock must serialize their puts without failure.
        self.store.__exit__(None, None, None)
        code = (
            "import sys; sys.path.insert(0, %r);"
            "from objectstore import ObjectStore, FakeClock;"
            "st = ObjectStore(%r, FakeClock(1_000_000.0)).__enter__();"
            "st.put(sys.argv[1], sys.argv[2].encode() * 50,"
            " retention_seconds=500);"
            "st.__exit__(None, None, None)"
            % (os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
               self.root)
        )
        procs = [
            subprocess.Popen([sys.executable, "-c", code, f"p{i}", f"v{i}"])
            for i in range(2)
        ]
        rcs = [p.wait(timeout=30) for p in procs]
        self.assertEqual(rcs, [0, 0])
        # reopen() first closes the current handle; it was already closed
        # above, which is safe thanks to idempotent __exit__.
        st = self.reopen()
        self.assertTrue(st.verify_all()["ok"])
        self.assertEqual(st.get("p0"), b"v0" * 50)
        self.assertEqual(st.get("p1"), b"v1" * 50)


class IndexTests(unittest.TestCase):
    def test_roundtrip(self):
        idx = BlockIndex()
        idx.put_block(BlockRecord(kid="k1", cid="aa", pid="bb", size=10))
        idx.objects["o"] = {"s": {"created": 1.0}}
        d = idx.to_dict()
        idx2 = BlockIndex.from_dict(d)
        self.assertEqual(idx2.get_block("k1", "aa").size, 10)
        self.assertEqual(idx2.block_bytes(), 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
