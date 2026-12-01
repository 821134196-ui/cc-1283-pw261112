# Local object store with encryption domains, versioned keys and snapshots

A dependency-free (Python 3.11 stdlib only) local object store that answers a
specific question: **after objects move to a new encryption domain, how do old
snapshots stay readable, when can the old key version be retired, and what does
block reuse cost vs. re-encryption?**

## What it implements

* **Versioned data keys.** Each key version (`k1`, `k2`, ...) has metadata
  (creation time, retirement marker) and separate raw key material in
  `keyring/`. Rotation mints a new version and points "active" at it; old
  material is kept until nothing references it.
* **Content-addressed, authenticated blocks.** Blocks are sealed with a
  test-grade deterministic AEAD (HMAC-SHA256 CTR + encrypt-then-MAC, see
  `objectstore/crypto.py`). Same plaintext + same key version => same
  ciphertext => one block file, so duplicate blocks collapse to zero extra
  bytes. Every block file carries its key version id, plaintext hash, nonce
  and tag; reads verify the tag and key id.
* **Manifests with key-versioned block references.** Each snapshot is an
  immutable manifest whose entries point at `(kid, plaintext-hash,
  ciphertext-hash)` triples. A manifest may reference blocks from several key
  domains at once — that is the cross-domain reference mechanism.
* **Two migration policies.**
  * `reuse` — the new snapshot references old-domain blocks as-is. Zero new
    block bytes, but the old key version stays loadable until every
    referencing snapshot ages out (or the object is deleted).
  * `reencrypt` — every block is decrypted and re-sealed under the new key.
    Physical footprint roughly doubles during coexistence, but new snapshots
    never reference the old key, so it can be destroyed as soon as the old
    snapshots expire.
* **Crash safety.** Every mutation is a WAL transaction (`wal/log`, fsync'd
  JSON lines). Block files, manifests and HEAD pointers use
  tmp-file + fsync + atomic rename. On open, the WAL is replayed: transactions
  whose HEAD publish never happened are rolled back (blocks and staged
  manifests removed), publishes that did happen are reconciled as committed.
  The block index is a pure derived cache and is rebuilt from manifests.
* **Concurrency.** One `fcntl.flock` (cross-process) plus an in-process
  `RLock` (threads) serializes writers; the experiment launches 8 writer
  processes simultaneously.
* **Retention and retirement.** Snapshots carry `retention_until`. GC expires
  non-HEAD snapshots past retention, removes orphan blocks, and only destroys
  key material whose reference set is empty. The active key is never destroyed
  even when it temporarily has no blocks.

## Disk layout

```
<root>/
  keyring/keys.json            key versions, active pointer, retirement marks
  keyring/<kid>.key            32 raw bytes per version (deleted on destroy)
  blocks/<kid>/<cid-hex>       one sealed block file per ciphertext hash
  objects/<oid>/HEAD           current snapshot id (atomic rename target)
  objects/<oid>/manifests/<sid>.json
  wal/log                      append-only WAL, compacted after clean open
  index/index.json             derived cache: blocks, refs, object metadata
  lock/store.lock              flock target
```

Block file binary format (`EB1` magic, see `crypto.pack_header`):

```
MAGIC(3) SCHEME(4) PLAINTEXT_HASH(32) KLEN(1) KID(KLEN)
        NONCE_LEN_MARKER(1) CIPHERTEXT_LEN(8) RESERVED(1)
        NONCE(32) CIPHERTEXT(N) TAG(32)
```

## Running

```bash
# 20 unit tests: crypto, dedup, migration, retention, rollback, flock, tamper
python3 -m unittest tests.test_store -v

# hard-exit power-loss simulation in child processes at 5 WAL stages
python3 experiments/crash_recovery.py

# 8 concurrent writer processes against one store
python3 experiments/concurrency.py

# full lifecycle: key rotation, both migration policies, time travel,
# GC/retirement, per-object verification, AEAD tamper rejection
python3 experiments/end_to_end.py
```

CLI for ad-hoc use (`objectstore/worker.py`, fake clock passed explicitly):

```bash
python3 objectstore/worker.py <root> --now <epoch> put <oid> <file> \
        --block-size 2048 --retention 604800
python3 objectstore/worker.py <root> --now <epoch> rotate
python3 objectstore/worker.py <root> --now <epoch> migrate <oid> \
        --policy reuse|reencrypt
python3 objectstore/worker.py <root> --now <epoch> get <oid> --out out.bin
python3 objectstore/worker.py <root> --now <epoch> verify
python3 objectstore/worker.py <root> --now <epoch> gc
python3 objectstore/worker.py <root> --now <epoch> info
```

## Measured trade-off (from `experiments/end_to_end.py`)

Four real files with two shared 2 KiB blocks (dedup saves 4 KiB), 7-day
retention, migration on day 1:

| metric                              | reuse    | re-encrypt |
|-------------------------------------|---------:|-----------:|
| physical block bytes after migrate  | 16,280   | 32,560     |
| new bytes under k2                  | 0        | 16,280     |
| block files under k2                | 0        | 10         |
| k1 needed by the new HEAD snapshot? | yes      | no         |
| k1 material destroyed               | day 9 (object EOL) | day 8 (retention boundary) |

Reuse is free in space but pins the old key version for the lifetime of every
referencing snapshot; re-encryption pays roughly 2x during coexistence but
releases the old key at the first retention boundary. Both converge to the
same footprint once all old snapshots are gone.

After every recovery / GC cycle, `verify_object` decrypts each snapshot
end-to-end, recomputes content hashes and confirms every manifest reference
resolves to an existing block file.

## Security notes

The AEAD construction is explicitly a **test-grade, stdlib-only** design:
deterministic encryption leaks block equality (which is also what enables
deduplication), and HMAC-CTR is hand-rolled. A production system should use
AES-GCM or XChaCha20-Poly1305 via `cryptography`/libsodium and make a
deliberate nonce-policy choice. Key material here is plaintext on local disk;
real deployments wrap data keys in a KMS/KEK.
