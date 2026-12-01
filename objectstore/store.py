"""ObjectStore facade: snapshots, encryption domains, crash recovery, GC.

Concurrency model
-----------------
One global fcntl exclusive lock serializes *all* mutating operations across
processes; an in-process RLock serializes threads inside one process. Read
operations take the same lock for a simple, obviously-correct model (the store
is local and the critical sections are short).

Crash model
-----------
Each mutating operation is one WAL transaction. Records are appended and
fsync'd before the irreversible publish step (HEAD rename). After restart,
open() replays the WAL: committed transactions are reconciled, uncommitted
ones are rolled back (tmp files removed, staged manifests deleted, partially
written blocks removed). Index is then rebuilt from manifests and block files.
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import threading
import uuid
from typing import Callable, Optional

from . import crypto, storage
from .storage import (
    BlockIndex, BlockRecord, Keyring, WAL,
    atomic_write, f_block, f_head, f_manifest, d_manifests, d_object,
    fsync_dir, read_json, write_json,
)

DEFAULT_BLOCK_SIZE = 4096


class StoreError(Exception):
    pass


class KeyStillReferenced(StoreError):
    pass


class ObjectStore:
    # ---------------------------------------------------------------- open

    def __init__(self, root: str, clock, *,
                 crash_hook: Optional[Callable[[str], None]] = None):
        self.root = os.path.abspath(root)
        self.clock = clock
        # crash_hook(stage) is invoked at named crash points; tests pass a
        # callable that os._exit()s to simulate power loss.
        self.crash_hook = crash_hook
        self._thread_lock = threading.RLock()
        self._lock_fd: Optional[int] = None

    def __enter__(self):
        os.makedirs(self.root, exist_ok=True)
        for sub in ("keyring", "wal", "index", "lock"):
            os.makedirs(os.path.join(self.root, sub), exist_ok=True)
        lf = storage.f_lock(self.root)
        self._lock_fd = os.open(lf, os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(self._lock_fd, fcntl.LOCK_EX)
        self.wal = WAL(self.root)
        self._recover()
        self.keyring = Keyring.open_or_create(self.root, self.clock)
        self.index = self._rebuild_index()
        self._save_index()
        self.wal.reset(self.index.tx_counter + 1)
        return self

    def __exit__(self, *exc):
        if self._lock_fd is None:
            return
        fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
        os.close(self._lock_fd)
        self._lock_fd = None

    def _crash(self, stage: str) -> None:
        if self.crash_hook is not None:
            self.crash_hook(stage)

    # ---------------------------------------------------------------- key mgmt

    def rotate_key(self, note: str = "") -> str:
        with self._thread_lock:
            kid = self.keyring.rotate(self.clock.now(), note)
            return kid

    @property
    def active_kid(self) -> str:
        return self.keyring.active_kid

    # ---------------------------------------------------------------- put/get

    def put(self, oid: str, data: bytes, *,
            retention_seconds: float = 86400.0,
            block_size: int = DEFAULT_BLOCK_SIZE,
            note: str = "") -> str:
        """Create a new immutable snapshot of object oid; returns snapshot id."""
        with self._thread_lock:
            now = self.clock.now()
            sid = self._new_sid()
            kid = self.keyring.active_kid
            key = self.keyring.key(kid)
            manifest_entries = []
            stored_new = 0

            tx = self.wal.next_tx()
            self.index.tx_counter = max(self.index.tx_counter, tx)
            self.wal.append({"tx": tx, "op": "begin", "oid": oid, "sid": sid})

            for off in range(0, len(data), block_size):
                chunk = data[off:off + block_size]
                blk = crypto.seal(key, kid, chunk)
                cid = blk.ciphertext_hash.hex()
                pid = blk.plaintext_hash.hex()
                manifest_entries.append({
                    "offset": off,
                    "length": len(chunk),
                    "kid": kid,
                    "pid": pid,
                    "cid": cid,
                })
                existing = self.index.get_block(kid, cid)
                if existing is None:
                    path = f_block(self.root, kid, cid)
                    self.wal.append({"tx": tx, "op": "block_write",
                                     "oid": oid, "sid": sid,
                                     "kid": kid, "cid": cid})
                    self._crash("put.block_write")
                    atomic_write(path, blk.raw)
                    self._crash("put.block_fsync")
                    self.index.put_block(BlockRecord(
                        kid=kid, cid=cid, pid=pid, size=len(blk.raw),
                        plain_len=len(chunk)))
                    stored_new += len(blk.raw)

            manifest = {
                "scheme": crypto.SCHEME.decode(),
                "object_id": oid,
                "snapshot_id": sid,
                "created": now,
                "retention_until": now + retention_seconds,
                "active_key_at_write": kid,
                "size": len(data),
                "block_size": block_size,
                "note": note,
                "entries": manifest_entries,
            }
            staged = os.path.join(d_manifests(self.root, oid),
                                  f".{sid}.staging")
            self.wal.append({"tx": tx, "op": "manifest_stage",
                             "oid": oid, "sid": sid})
            self._crash("put.manifest_stage")
            write_json(staged, manifest)

            final = f_manifest(self.root, oid, sid)
            self.wal.append({"tx": tx, "op": "manifest_publish",
                             "oid": oid, "sid": sid})
            self._crash("put.manifest_publish")
            os.replace(staged, final)
            fsync_dir(os.path.dirname(final))

            self._publish_head(oid, sid, tx, now, retention_seconds,
                               len(data), kid)
            self.wal.append({"tx": tx, "op": "commit"})
            self._save_index()
            return sid

    def get(self, oid: str, sid: Optional[str] = None) -> bytes:
        """Read a snapshot (default: current HEAD), verifying every block."""
        with self._thread_lock:
            if sid is None:
                sid = self._head(oid)
            manifest = read_json(f_manifest(self.root, oid, sid))
            parts = []
            for ent in manifest["entries"]:
                kid, cid = ent["kid"], ent["cid"]
                if not self.keyring.has_material(kid):
                    raise StoreError(
                        f"object {oid} snapshot {sid} needs retired/destroyed "
                        f"key {kid}: old key must remain readable during "
                        f"retention")
                path = f_block(self.root, kid, cid)
                with open(path, "rb") as f:
                    raw = f.read()
                plain = crypto.unseal(raw, self.keyring.key(kid), kid)
                if crypto.sha256(plain).hex() != ent["pid"]:
                    raise StoreError(f"content id mismatch at offset "
                                     f"{ent['offset']} in {oid}/{sid}")
                parts.append(plain)
            out = b"".join(parts)
            if len(out) != manifest["size"]:
                raise StoreError("reassembled size mismatch")
            return out

    # ---------------------------------------------------------------- migration

    def migrate(self, oid: str, *, policy: str = "reuse",
                retention_seconds: float = 86400.0) -> str:
        """Write a new snapshot of oid under the currently active key domain.

        policy="reuse": blocks already encrypted under old key versions are
          referenced as-is (cross-domain reference). No new block bytes, but
          the old key version stays loadable until every referencing snapshot
          ages out.

        policy="reencrypt": every block is decrypted and re-sealed under the
          new key version. New block bytes are written (doubling physical
          footprint while old snapshots live), but afterwards nothing new
          references the old key.
        """
        if policy not in ("reuse", "reencrypt"):
            raise ValueError("policy must be 'reuse' or 'reencrypt'")
        with self._thread_lock:
            now = self.clock.now()
            old_sid = self._head(oid)
            old_manifest = read_json(f_manifest(self.root, oid, old_sid))
            new_kid = self.keyring.active_kid
            new_key = self.keyring.key(new_kid)
            new_sid = self._new_sid()
            entries = []
            reused = reencrypted = 0
            reused_bytes = reenc_bytes = 0

            tx = self.wal.next_tx()
            self.index.tx_counter = max(self.index.tx_counter, tx)
            self.wal.append({"tx": tx, "op": "begin", "oid": oid,
                             "sid": new_sid, "migration_of": old_sid,
                             "policy": policy})

            for ent in old_manifest["entries"]:
                old_kid, cid = ent["kid"], ent["cid"]
                if old_kid == new_kid or policy == "reuse":
                    # Cross-domain reference: the manifest simply points at a
                    # block living in blocks/<old_kid>/. Zero bytes copied.
                    rec = self.index.get_block(old_kid, cid)
                    if rec is None:
                        raise StoreError(
                            f"dangling block {cid} under {old_kid}")
                    entries.append({**ent, "offset": ent["offset"]})
                    reused += 1
                    reused_bytes += rec.size
                    continue

                # policy == "reencrypt" and block is under an older key
                with open(f_block(self.root, old_kid, cid), "rb") as f:
                    raw = f.read()
                plain = crypto.unseal(raw, self.keyring.key(old_kid), old_kid)
                blk = crypto.seal(new_key, new_kid, plain)
                new_cid = blk.ciphertext_hash.hex()
                entries.append({
                    "offset": ent["offset"], "length": ent["length"],
                    "kid": new_kid, "pid": ent["pid"],
                    "cid": new_cid,
                })
                if self.index.get_block(new_kid, new_cid) is None:
                    self.wal.append({"tx": tx, "op": "block_write",
                                     "oid": oid, "sid": new_sid,
                                     "kid": new_kid, "cid": new_cid})
                    self._crash("migrate.block_write")
                    atomic_write(f_block(self.root, new_kid, new_cid),
                                 blk.raw)
                    self._crash("migrate.block_fsync")
                    self.index.put_block(BlockRecord(
                        kid=new_kid, cid=new_cid, pid=ent["pid"],
                        size=len(blk.raw), plain_len=len(plain)))
                    reenc_bytes += len(blk.raw)
                reencrypted += 1

            manifest = {
                "scheme": crypto.SCHEME.decode(),
                "object_id": oid,
                "snapshot_id": new_sid,
                "created": now,
                "retention_until": now + retention_seconds,
                "active_key_at_write": new_kid,
                "size": old_manifest["size"],
                "block_size": old_manifest["block_size"],
                "note": f"migration of {old_sid} policy={policy}",
                "migration_of": old_sid,
                "policy": policy,
                "entries": entries,
            }
            staged = os.path.join(d_manifests(self.root, oid),
                                  f".{new_sid}.staging")
            self.wal.append({"tx": tx, "op": "manifest_stage",
                             "oid": oid, "sid": new_sid})
            self._crash("migrate.manifest_stage")
            write_json(staged, manifest)
            final = f_manifest(self.root, oid, new_sid)
            self.wal.append({"tx": tx, "op": "manifest_publish",
                             "oid": oid, "sid": new_sid})
            self._crash("migrate.manifest_publish")
            os.replace(staged, final)
            fsync_dir(os.path.dirname(final))

            self._publish_head(oid, new_sid, tx, now, retention_seconds,
                               old_manifest["size"], new_kid)
            self.wal.append({"tx": tx, "op": "commit",
                             "reused": reused, "reencrypted": reencrypted})
            self._save_index()
            return new_sid

    # ---------------------------------------------------------------- snapshots

    def list_snapshots(self, oid: str) -> list[dict]:
        with self._thread_lock:
            d = d_manifests(self.root, oid)
            if not os.path.isdir(d):
                return []
            out = []
            for name in os.listdir(d):
                if not name.endswith(".json"):
                    continue
                m = read_json(os.path.join(d, name))
                out.append({
                    "sid": m["snapshot_id"],
                    "created": m["created"],
                    "retention_until": m["retention_until"],
                    "size": m["size"],
                    "keys": sorted({e["kid"] for e in m["entries"]}),
                    "note": m.get("note", ""),
                })
            return sorted(out, key=lambda s: s["created"])

    def delete_snapshot(self, oid: str, sid: str) -> None:
        with self._thread_lock:
            if self._head(oid) == sid:
                raise StoreError("refusing to delete HEAD snapshot")
            tx = self.wal.next_tx()
            self.index.tx_counter = max(self.index.tx_counter, tx)
            self.wal.append({"tx": tx, "op": "begin", "oid": oid, "sid": sid})
            path = f_manifest(self.root, oid, sid)
            if not os.path.exists(path):
                raise StoreError(f"no snapshot {sid} for {oid}")
            os.remove(path)
            fsync_dir(os.path.dirname(path))
            self.wal.append({"tx": tx, "op": "manifest_delete",
                             "oid": oid, "sid": sid})
            self.wal.append({"tx": tx, "op": "commit"})
            self.index = self._rebuild_index()
            self._gc_orphan_blocks()
            self._save_index()

    def delete_object(self, oid: str) -> None:
        """End-of-life: remove every snapshot and the HEAD pointer.

        After this returns (and the next GC runs), blocks referenced only by
        this object become orphans and the key versions they used may become
        destroyable.
        """
        with self._thread_lock:
            if oid not in self.index.objects:
                raise StoreError(f"no such object: {oid}")
            tx = self.wal.next_tx()
            self.index.tx_counter = max(self.index.tx_counter, tx)
            self.wal.append({"tx": tx, "op": "begin", "oid": oid,
                             "sid": "*", "object_delete": True})
            mdir = d_manifests(self.root, oid)
            for name in os.listdir(mdir):
                if name.endswith(".json"):
                    self.wal.append({"tx": tx, "op": "manifest_delete",
                                     "oid": oid,
                                     "sid": name.removesuffix(".json")})
                    os.remove(os.path.join(mdir, name))
            os.remove(f_head(self.root, oid))
            os.rmdir(mdir)
            os.rmdir(d_object(self.root, oid))
            self.wal.append({"tx": tx, "op": "commit"})
            self.index = self._rebuild_index()
            self._gc_orphan_blocks()
            self._save_index()

    def gc(self, *, destroy_keys: bool = True) -> dict:
        """Expire snapshots past retention, garbage collect, retire keys."""
        with self._thread_lock:
            now = self.clock.now()
            tx = self.wal.next_tx()
            self.index.tx_counter = max(self.index.tx_counter, tx)
            expired: list[str] = []

            objs_dir = os.path.join(self.root, "objects")
            if os.path.isdir(objs_dir):
                for oid in sorted(os.listdir(objs_dir)):
                    head = self._head(oid)
                    for snap in self.list_snapshots(oid):
                        if snap["sid"] == head:
                            continue  # HEAD is never expired
                        if snap["retention_until"] <= now:
                            expired.append(f"{oid}/{snap['sid']}")
                            self.wal.append({
                                "tx": tx, "op": "manifest_delete",
                                "oid": oid, "sid": snap["sid"]})
                            os.remove(f_manifest(self.root, oid, snap["sid"]))
                            fsync_dir(d_manifests(self.root, oid))

            self.wal.append({"tx": tx, "op": "begin_gc"})
            self.index = self._rebuild_index()
            freed = self._gc_orphan_blocks()

            retired, destroyed, blocked = [], [], []
            for kid in self.keyring.all_kids():
                used = kid in self.index.blocks and self.index.blocks[kid]
                info = self.keyring.info(kid)
                is_active = kid == self.keyring.active_kid
                if not used and not is_active:
                    # A superseded key with zero live references: retire and
                    # physically destroy its material.
                    if info.retired_at is None:
                        self.keyring.mark_retired(kid, now)
                    retired.append(kid)
                    if destroy_keys and self.keyring.has_material(kid):
                        self.keyring.delete_material(kid)
                        destroyed.append(kid)
                elif not used and is_active:
                    # Current domain key with no blocks yet: keep it.
                    pass
                elif info.retired_at is not None:
                    blocked.append(kid)
            self.wal.append({"tx": tx, "op": "commit",
                             "expired": expired, "freed_bytes": freed,
                             "retired": retired, "destroyed": destroyed})
            self._save_index()
            return {"now": now, "expired": expired, "freed_bytes": freed,
                    "retired": retired, "destroyed": destroyed,
                    "retirement_blocked": blocked}

    # ---------------------------------------------------------------- reports

    def space_report(self) -> dict:
        """Physical bytes per key domain + logical object bytes.

        plaintext_bytes is the unique plaintext content actually stored
        (dedup counted once per key domain); physical adds per-block crypto
        framing (header + nonce + AEAD tag). dedupe_saving is the plaintext
        that would have been stored a second time without content addressing.
        """
        per_domain = {}
        unique_plaintext = 0
        seen_pids: set[str] = set()
        for rec in self.index.all_block_records():
            d = per_domain.setdefault(
                rec.kid, {"block_files": 0, "bytes": 0,
                          "unique_plaintext_bytes": 0})
            d["block_files"] += 1
            d["bytes"] += rec.size
            if rec.pid not in seen_pids:
                seen_pids.add(rec.pid)
                unique_plaintext += rec.plain_len
                d["unique_plaintext_bytes"] += rec.plain_len
        logical = {}
        logical_total = 0
        for oid in sorted(self.index.objects):
            head = self._head(oid)
            m = read_json(f_manifest(self.root, oid, head))
            logical[oid] = m["size"]
            logical_total += m["size"]
        return {
            "physical_block_bytes": self.index.block_bytes(),
            "per_key_domain": per_domain,
            "logical_object_bytes": logical,
            "unique_plaintext_stored": unique_plaintext,
            "dedupe_saving_bytes": logical_total - unique_plaintext,
            "crypto_overhead_bytes":
                self.index.block_bytes() - unique_plaintext,
        }

    def key_retirement_report(self) -> list[dict]:
        """For each key version: who references it and earliest retirement."""
        now = self.clock.now()
        report = []
        refs: dict[str, list[tuple[str, str, float]]] = {}
        for oid in self.index.objects:
            for snap in self.list_snapshots(oid):
                for kid in snap["keys"]:
                    refs.setdefault(kid, []).append(
                        (oid, snap["sid"], snap["retention_until"]))
        for kid in self.keyring.all_kids():
            uses = refs.get(kid, [])
            latest = max((u[2] for u in uses), default=None)
            info = self.keyring.info(kid)
            report.append({
                "kid": kid,
                "created": info.created,
                "logically_retired": info.retired_at is not None,
                "material_present": self.keyring.has_material(kid),
                "references": [f"{o}/{s}" for o, s, _ in uses],
                "last_retention_until": latest,
                "earliest_destroy": latest,  # None => destroyable now
                "destroyable_now": not uses,
                "age_seconds_now": now - info.created,
            })
        return report

    # ---------------------------------------------------------------- verify

    def verify_object(self, oid: str) -> dict:
        """Decrypt every snapshot of oid end-to-end and check references."""
        result = {"oid": oid, "snapshots": [], "ok": True, "errors": []}
        expected = None
        for snap in self.list_snapshots(oid):
            sid = snap["sid"]
            entry = {"sid": sid}
            try:
                data = self.get(oid, sid)
                entry["sha256"] = hashlib.sha256(data).hexdigest()
                entry["bytes"] = len(data)
                entry["keys_used"] = snap["keys"]
                if expected is None:
                    expected = hashlib.sha256(data).digest()
                elif hashlib.sha256(data).digest() != expected:
                    result["ok"] = False
                    result["errors"].append(
                        f"{sid}: content differs from other snapshots")
                # reference integrity: every listed block exists
                m = read_json(f_manifest(self.root, oid, sid))
                for e in m["entries"]:
                    p = f_block(self.root, e["kid"], e["cid"])
                    if not os.path.exists(p):
                        raise StoreError(f"missing block {p}")
            except Exception as exc:  # noqa: BLE001 - report, don't crash verify
                result["ok"] = False
                entry["error"] = str(exc)
                result["errors"].append(f"{sid}: {exc}")
            result["snapshots"].append(entry)
        return result

    def verify_all(self) -> dict:
        out = {"objects": [], "ok": True}
        for oid in sorted(self.index.objects):
            r = self.verify_object(oid)
            out["objects"].append(r)
            out["ok"] &= r["ok"]
        # plus index/filesystem cross-check
        for rec in self.index.all_block_records():
            if not os.path.exists(f_block(self.root, rec.kid, rec.cid)):
                out["ok"] = False
                out["objects"].append(
                    {"oid": "-", "ok": False,
                     "errors": [f"index references missing block "
                                f"{rec.kid}/{rec.cid}"]})
        return out

    # ---------------------------------------------------------------- internals

    def _new_sid(self) -> str:
        return "s-" + uuid.uuid4().hex[:16]

    def _head(self, oid: str) -> str:
        with open(f_head(self.root, oid), "r", encoding="utf-8") as f:
            return f.read().strip()

    def _publish_head(self, oid, sid, tx, now, retention, size, kid):
        os.makedirs(d_object(self.root, oid), exist_ok=True)
        self.wal.append({"tx": tx, "op": "head_publish", "oid": oid,
                         "sid": sid})
        self._crash("put.head_publish")
        atomic_write(f_head(self.root, oid), sid.encode("ascii"))
        # The rename inside atomic_write is the commit point: a crash after
        # it leaves a durable, readable HEAD without a WAL commit record.
        self._crash("put.after_head_rename")
        self.index.objects.setdefault(oid, {})[sid] = {
            "created": now, "retention_until": now + retention,
            "size": size, "key_id": kid,
        }

    def _save_index(self) -> None:
        self.index.save(self.root)

    def _rebuild_index(self) -> BlockIndex:
        idx = BlockIndex()
        max_tx = 0
        objs = os.path.join(self.root, "objects")
        if os.path.isdir(objs):
            for oid in sorted(os.listdir(objs)):
                mdir = d_manifests(self.root, oid)
                if not os.path.isdir(mdir):
                    continue
                head = None
                hp = f_head(self.root, oid)
                if os.path.exists(hp):
                    with open(hp) as f:
                        head = f.read().strip()
                snaps = {}
                for name in sorted(os.listdir(mdir)):
                    if not name.endswith(".json"):
                        continue
                    m = read_json(os.path.join(mdir, name))
                    sid = m["snapshot_id"]
                    snaps[sid] = {
                        "created": m["created"],
                        "retention_until": m["retention_until"],
                        "size": m["size"],
                        "key_id": m["active_key_at_write"],
                    }
                    for e in m["entries"]:
                        kid, cid, pid = e["kid"], e["cid"], e["pid"]
                        path = f_block(self.root, kid, cid)
                        if os.path.exists(path):
                            size = os.path.getsize(path)
                            with open(path, "rb") as bf:
                                plain_len = crypto.open_block(
                                    bf.read())["ciphertext_len"]
                        else:
                            size, plain_len = 0, 0
                        rec = idx.get_block(kid, cid)
                        if rec is None:
                            idx.put_block(BlockRecord(
                                kid=kid, cid=cid, pid=pid, size=size,
                                plain_len=plain_len, refs=1))
                        else:
                            rec.refs += 1
                if head is not None:
                    idx.objects[oid] = snaps
        # tx counter from old index if present
        old_path = storage.f_index(self.root)
        if os.path.exists(old_path):
            try:
                idx.tx_counter = BlockIndex.load(self.root).tx_counter
            except Exception:  # noqa: BLE001
                idx.tx_counter = 0
        # include tx ids seen in any remaining WAL
        for rec in WAL(self.root).read_all():
            max_tx = max(max_tx, rec.get("tx", 0))
        idx.tx_counter = max(idx.tx_counter, max_tx)
        return idx

    def _gc_orphan_blocks(self) -> int:
        """Remove block files not referenced by any live manifest."""
        live: set[tuple[str, str]] = set()
        for oid in self.index.objects:
            mdir = d_manifests(self.root, oid)
            for name in os.listdir(mdir):
                if not name.endswith(".json"):
                    continue
                m = read_json(os.path.join(mdir, name))
                for e in m["entries"]:
                    live.add((e["kid"], e["cid"]))
        freed = 0
        bdir = os.path.join(self.root, "blocks")
        if not os.path.isdir(bdir):
            return 0
        for kid in list(os.listdir(bdir)):
            kdir = os.path.join(bdir, kid)
            if not os.path.isdir(kdir):
                continue
            for cid in list(os.listdir(kdir)):
                if cid.startswith("."):
                    os.remove(os.path.join(kdir, cid))
                    continue
                if (kid, cid) not in live:
                    p = os.path.join(kdir, cid)
                    freed += os.path.getsize(p)
                    os.remove(p)
            if not os.listdir(kdir):
                os.rmdir(kdir)
        return freed

    # ---------------------------------------------------------------- recovery

    def _recover(self) -> None:
        wal = WAL(self.root)
        records = wal.read_all()
        txns: dict[int, list[dict]] = {}
        order = []
        for rec in records:
            tx = rec["tx"]
            if tx not in txns:
                order.append(tx)
            txns.setdefault(tx, []).append(rec)

        for tx in order:
            recs = txns[tx]
            ops = {r["op"] for r in recs}
            committed = "commit" in ops
            head_published = "head_publish" in ops
            if committed or head_published:
                # HEAD rename is atomic: if the publish record was durably
                # appended, the object switched to this snapshot. Treat the
                # txn as committed and just clean up leftovers below.
                continue
            self._rollback(tx, recs)
        self._sweep_tmp_files()

    def _rollback(self, tx: int, recs: list[dict]) -> None:
        for rec in recs:
            op = rec["op"]
            if op == "block_write":
                p = f_block(self.root, rec["kid"], rec["cid"])
                if os.path.exists(p):
                    os.remove(p)
            elif op in ("manifest_stage", "manifest_publish"):
                # No head_publish in this txn, so HEAD cannot reference sid.
                oid, sid = rec["oid"], rec["sid"]
                staged = os.path.join(d_manifests(self.root, oid),
                                      f".{sid}.staging")
                final = f_manifest(self.root, oid, sid)
                for p in (staged, final):
                    if os.path.exists(p):
                        os.remove(p)

    def _sweep_tmp_files(self) -> None:
        for base in (os.path.join(self.root, "blocks"),
                     os.path.join(self.root, "objects"),
                     os.path.join(self.root, "index"),
                     os.path.join(self.root, "wal")):
            if not os.path.isdir(base):
                continue
            for dirpath, dirnames, filenames in os.walk(base):
                for name in filenames:
                    if name.startswith(".") and (
                        ".tmp-" in name or name.endswith(".staging")):
                        os.remove(os.path.join(dirpath, name))
