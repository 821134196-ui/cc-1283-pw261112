"""On-disk primitives: layout, atomic writes, keyring, WAL, block index.

Layout under the store root::

  keyring/keys.json           key metadata (versions, active pointer, retire)
  keyring/<kid>.key           32 raw key bytes per version
  blocks/<kid>/<cid>          one encrypted block file per content hash
  objects/<oid>/HEAD          text: current snapshot id
  objects/<oid>/manifests/<sid>.json
  wal/log                     append-only write-ahead log (JSON lines)
  index/index.json            derived cache, rebuildable from manifests+blocks
  lock/store.lock             fcntl flock target

The index and WAL are caches/logs: every fact can be reconstructed from the
block files, manifests and HEAD pointers. open() rebuilds after crash recovery.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------- paths

def f_keyring_meta(root: str) -> str:
    return os.path.join(root, "keyring", "keys.json")


def f_key_material(root: str, kid: str) -> str:
    return os.path.join(root, "keyring", f"{kid}.key")


def d_blocks(root: str, kid: str) -> str:
    return os.path.join(root, "blocks", kid)


def f_block(root: str, kid: str, cid_hex: str) -> str:
    return os.path.join(root, "blocks", kid, cid_hex)


def d_object(root: str, oid: str) -> str:
    return os.path.join(root, "objects", oid)


def f_head(root: str, oid: str) -> str:
    return os.path.join(root, "objects", oid, "HEAD")


def d_manifests(root: str, oid: str) -> str:
    return os.path.join(root, "objects", oid, "manifests")


def f_manifest(root: str, oid: str, sid: str) -> str:
    return os.path.join(root, "objects", oid, "manifests", f"{sid}.json")


def f_wal(root: str) -> str:
    return os.path.join(root, "wal", "log")


def f_index(root: str) -> str:
    return os.path.join(root, "index", "index.json")


def f_lock(root: str) -> str:
    return os.path.join(root, "lock", "store.lock")


# ---------------------------------------------------------------- atomic IO

def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path: str, data: bytes) -> None:
    """Write tmp + fsync + rename + fsync(dir): crash-safe replacement."""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, f".{os.path.basename(path)}.tmp-{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    fsync_dir(d)


def append_durable(path: str, line: str) -> None:
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def write_json(path: str, obj: dict) -> None:
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=True).encode("utf-8"))


def read_json(path: str) -> dict:
    with open(path, "rb") as f:
        return json.loads(f.read().decode("utf-8"))


# ---------------------------------------------------------------- keyring

@dataclass
class KeyInfo:
    kid: str
    created: float
    retired_at: Optional[float] = None
    note: str = ""

    def to_dict(self) -> dict:
        return {"kid": self.kid, "created": self.created,
                "retired_at": self.retired_at, "note": self.note}


class Keyring:
    """Versioned keys. Metadata is JSON; key material is separate raw files."""

    def __init__(self, root: str):
        self.root = root
        self.meta_path = f_keyring_meta(root)
        self._infos: dict[str, KeyInfo] = {}
        self._keys: dict[str, bytes] = {}
        self.active_kid: Optional[str] = None

    # -- lifecycle
    @classmethod
    def open_or_create(cls, root: str, clock, first_note: str = "initial"):
        kr = cls(root)
        os.makedirs(os.path.join(root, "keyring"), exist_ok=True)
        if os.path.exists(kr.meta_path):
            meta = read_json(kr.meta_path)
            kr.active_kid = meta["active_kid"]
            for d in meta["keys"]:
                kr._infos[d["kid"]] = KeyInfo(**d)
                with open(f_key_material(root, d["kid"]), "rb") as f:
                    kr._keys[d["kid"]] = f.read()
        else:
            kr._mint(clock.now(), first_note)
            kr._persist()
        return kr

    def _mint(self, now: float, note: str) -> str:
        n = len(self._infos) + 1
        kid = f"k{n}"
        while kid in self._infos:
            n += 1
            kid = f"k{n}"
        material = os.urandom(32)
        self._infos[kid] = KeyInfo(kid=kid, created=now, note=note)
        self._keys[kid] = material
        self.active_kid = kid
        atomic_write(f_key_material(self.root, kid), material)
        return kid

    def _persist(self) -> None:
        meta = {
            "active_kid": self.active_kid,
            "keys": [info.to_dict() for info in
                     sorted(self._infos.values(), key=lambda i: i.created)],
        }
        write_json(self.meta_path, meta)

    # -- operations
    def rotate(self, now: float, note: str = "") -> str:
        kid = self._mint(now, note or f"rotation at {now}")
        self._persist()
        return kid

    def mark_retired(self, kid: str, now: float) -> None:
        info = self._infos[kid]
        if info.retired_at is None:
            info.retired_at = now
            self._persist()

    def delete_material(self, kid: str) -> None:
        """Physical destruction after nothing references the key any more."""
        os.remove(f_key_material(self.root, kid))
        del self._keys[kid]

    def key(self, kid: str) -> bytes:
        return self._keys[kid]

    def has_material(self, kid: str) -> bool:
        return kid in self._keys

    def info(self, kid: str) -> KeyInfo:
        return self._infos[kid]

    def all_kids(self) -> list[str]:
        return [i.kid for i in sorted(self._infos.values(),
                                      key=lambda i: i.created)]

    def retired_kids(self) -> list[str]:
        return [k for k, i in self._infos.items() if i.retired_at is not None]


# ---------------------------------------------------------------- WAL

class WAL:
    """JSON-lines write-ahead log.

    Every record is appended *before* the action it describes when the action
    is reversible (rename/publish), and *after* the action for deletions (a
    missing record just leaves a harmless orphan). open() replays the tail.
    """

    def __init__(self, root: str):
        self.path = f_wal(root)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._next_tx = 1

    def append(self, record: dict) -> None:
        append_durable(self.path, json.dumps(record, sort_keys=True))

    def read_all(self) -> list[dict]:
        if not os.path.exists(self.path):
            return []
        out = []
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def reset(self, next_tx: int) -> None:
        """Compact: the state is captured in files/index; empty the log."""
        self._next_tx = next_tx
        atomic_write(self.path, b"")

    def next_tx(self) -> int:
        tx = self._next_tx
        self._next_tx += 1
        return tx


# ---------------------------------------------------------------- index

@dataclass
class BlockRecord:
    kid: str
    cid: str          # ciphertext hash (block id on disk)
    pid: str          # plaintext hash (content id)
    size: int         # full block-file size in bytes
    plain_len: int = 0  # original plaintext length (pre-encryption)
    refs: int = 0     # live manifest references (rebuilt)


@dataclass
class SnapshotMeta:
    sid: str
    created: float
    retention_until: float
    size: int
    key_id: str

    def to_dict(self) -> dict:
        return self.__dict__.copy()


@dataclass
class BlockIndex:
    """Derived cache. blocks[kid][cid] -> BlockRecord."""

    blocks: dict[str, dict[str, BlockRecord]] = field(default_factory=dict)
    objects: dict[str, dict] = field(default_factory=dict)
    tx_counter: int = 0

    def to_dict(self) -> dict:
        return {
            "tx_counter": self.tx_counter,
            "blocks": {
                kid: {cid: vars(rec) for cid, rec in m.items()}
                for kid, m in self.blocks.items()
            },
            "objects": self.objects,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "BlockIndex":
        idx = cls(tx_counter=d.get("tx_counter", 0))
        for kid, m in d.get("blocks", {}).items():
            idx.blocks[kid] = {
                cid: BlockRecord(**rec) for cid, rec in m.items()
            }
        idx.objects = d.get("objects", {})
        return idx

    def save(self, root: str) -> None:
        write_json(f_index(root), self.to_dict())

    @classmethod
    def load(cls, root: str) -> "BlockIndex":
        return cls.from_dict(read_json(f_index(root)))

    # -- block helpers
    def get_block(self, kid: str, cid: str) -> Optional[BlockRecord]:
        return self.blocks.get(kid, {}).get(cid)

    def put_block(self, rec: BlockRecord) -> None:
        self.blocks.setdefault(rec.kid, {})[rec.cid] = rec

    def all_block_records(self) -> list[BlockRecord]:
        return [rec for m in self.blocks.values() for rec in m.values()]

    def block_bytes(self) -> int:
        return sum(rec.size for rec in self.all_block_records())
