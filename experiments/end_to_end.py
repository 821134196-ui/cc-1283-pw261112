"""End-to-end demonstration.

Scenario (all driven by an injectable fake clock):

  t0  mint key k1, write three real files as objects with shared content
      (deduplication), take snapshots with a 7-day retention
  t1  rotate to k2 (new encryption domain); migrate every object twice:
      once with policy=reuse (cross-domain references, zero new block bytes)
      and once with policy=reencrypt (new sealed blocks under k2)
  t2  read every old snapshot back and verify byte-identical content while k1
      is still in retention
  t3  space accounting: reused blocks vs re-encrypted blocks
  t4  time travel past retention -> GC expires old snapshots, destroys k1
      material exactly when the last reference disappears; compare when k1
      can be retired under each policy
  t5  per-object verification of everything that remains

Two parallel stores (reuse-store, reenc-store) are driven through the same
timeline so the space/retirement trade-off is directly comparable.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(HERE)
sys.path.insert(0, ROOT_DIR)

from objectstore import ObjectStore, FakeClock  # noqa: E402
from objectstore.storage import read_json  # noqa: E402

DAY = 86400.0
RETENTION = 7 * DAY
BLOCK = 2048  # small blocks so multi-block objects and dedup are visible


def title(s):
    print("\n" + "=" * 74)
    print(s)
    print("=" * 74)


def make_files(data_dir: str) -> dict[str, bytes]:
    """Real files on disk with deliberately shared, block-aligned content."""
    # Each shared piece is an exact multiple of BLOCK so identical blocks
    # materialize instead of content shifted across block boundaries.
    shared_a = (b"alpha-pattern-0000" * 128)     # 2048B == one block
    shared_b = (b"beta-block-000000" * 128)      # 2048B == one block
    payloads = {
        "report-2026":    shared_a + b"Q4 financial narrative\n" * 30,
        "report-2026-v2": shared_a
                          + b"Q4 financial narrative (revised)\n" * 30
                          + shared_b,
        "dataset-a":      shared_b + os.urandom(2048),
        "dataset-b":      shared_b + os.urandom(2048) + shared_a,
    }
    out = {}
    for name, data in payloads.items():
        path = os.path.join(data_dir, name + ".bin")
        with open(path, "wb") as f:
            f.write(data)
        out[name] = data
    return out


def build_store(path: str, clock: FakeClock, files: dict[str, bytes],
                policy: str) -> ObjectStore:
    st = ObjectStore(path, clock)
    st_raw = st.__enter__()
    title(f"[{policy}] t0: create objects under initial key k1")
    hashes = {}
    for name, data in files.items():
        sid = st_raw.put(name, data, retention_seconds=RETENTION,
                         block_size=BLOCK, note="initial snapshot")
        hashes[name] = hashlib.sha256(data).hexdigest()
        print(f"  put {name:14s} {len(data):6d}B -> {sid} "
              f"(sha256 {hashes[name][:12]}...)")
    space = st_raw.space_report()
    print(f"\n  logical bytes : {sum(space['logical_object_bytes'].values())}")
    print(f"  physical bytes: {space['physical_block_bytes']} "
          f"(crypto framing {space['crypto_overhead_bytes']}B, "
          f"dedup saved {space['dedupe_saving_bytes']}B)")
    print(f"  blocks in k1  : {len(st_raw.index.blocks['k1'])}")

    title(f"[{policy}] t1 (day 1): rotate key -> k2, migrate objects")
    k2 = st_raw.rotate_key("domain migration")
    print(f"  new active key: {k2}")
    for name in files:
        new_sid = st_raw.migrate(name, policy=policy,
                                 retention_seconds=RETENTION)
        keys = sorted({e["kid"] for e in
                       read_json(os.path.join(
                           path, "objects", name, "manifests",
                           new_sid + ".json"))["entries"]})
        print(f"  migrate {name:14s} policy={policy:9s} -> {new_sid} "
              f"referenced key domains: {keys}")
    return st_raw, hashes


def check_old_snapshots(st: ObjectStore, files, label: str):
    title(f"[{label}] t2: read old snapshots under retired-in-waiting key k1")
    all_ok = True
    for name, data in files.items():
        snaps = st.list_snapshots(name)
        for snap in snaps:
            got = st.get(name, snap["sid"])
            ok = hashlib.sha256(got).hexdigest() == \
                hashlib.sha256(data).hexdigest()
            all_ok &= ok
            print(f"  {name:14s} {snap['sid']} keys={snap['keys']} "
                  f"{len(got):6d}B verified={ok}")
    assert all_ok, "old snapshot became unreadable while in retention"
    print("  -> every old snapshot still decrypts correctly with k1")


def compare_space(st_reuse, st_reenc):
    title("t3: space comparison -- cross-domain reuse vs re-encryption")
    r = st_reuse.space_report()
    e = st_reenc.space_report()
    rows = [
        ("physical block bytes", r["physical_block_bytes"],
         e["physical_block_bytes"]),
        ("bytes under k1 (old)", r["per_key_domain"].get("k1", {}).get(
            "bytes", 0), e["per_key_domain"].get("k1", {}).get("bytes", 0)),
        ("bytes under k2 (new)", r["per_key_domain"].get("k2", {}).get(
            "bytes", 0), e["per_key_domain"].get("k2", {}).get("bytes", 0)),
        ("block files under k2", r["per_key_domain"].get("k2", {}).get(
            "block_files", 0), e["per_key_domain"].get("k2", {}).get(
            "block_files", 0)),
    ]
    print(f"  {'metric':26s} {'reuse':>12s} {'reencrypt':>12s}")
    for name, a, b in rows:
        print(f"  {name:26s} {a:>12} {b:>12}")
    print("\n  reuse pays nothing extra but k1's life is extended by every")
    print("  cross-domain reference; re-encrypt duplicates bytes but the new")
    print("  snapshots no longer need k1 at all.")
    return rows


def retirement_timeline(st: ObjectStore, label: str, files,
                        eol_objects: list[str]) -> list[dict]:
    """Drive GC across simulated days.

    day 7: initial (k1) snapshots hit retention; non-HEAD ones expire.
    day 8: migration snapshots hit retention.
    day 9: the chosen objects reach end-of-life and are deleted entirely;
           this is the moment reuse-policy cross-domain references finally
           disappear and k1 can be physically destroyed.
    """
    title(f"[{label}] t4: time travel and key retirement timeline")
    timeline = []
    # caller has already advanced to day 8; walk 8 -> 9 -> 15 from there
    prev_day = 8
    for day in (8, 9, 15):
        st.clock.advance(DAY * (day - prev_day))
        prev_day = day
        deleted = []
        if day == 9:
            for oid in eol_objects:
                if oid in st.index.objects:
                    st.delete_object(oid)
                    deleted.append(oid)
        gc = st.gc()
        rep = {r["kid"]: r for r in st.key_retirement_report()}
        k1, k2 = rep["k1"], rep["k2"]
        entry = {
            "day": day,
            "expired_snapshots": len(gc["expired"]),
            "deleted_objects": deleted,
            "k1_material_present": k1["material_present"],
            "k1_refs": len(k1["references"]),
            "k1_destroyable_now": k1["destroyable_now"],
            "k2_refs": len(k2["references"]),
            "physical_bytes": st.space_report()["physical_block_bytes"],
            "destroyed": gc["destroyed"],
        }
        timeline.append(entry)
        print(f"  day {day:2d}: expired={entry['expired_snapshots']:2d} "
              f"deleted={','.join(deleted) or '-':22s} "
              f"k1_material={str(k1['material_present']):5s} "
              f"k1_refs={entry['k1_refs']:2d} "
              f"k1_destroyable={str(k1['destroyable_now']):5s} "
              f"physical={entry['physical_bytes']}B")
        if gc["destroyed"]:
            print(f"         !! destroyed key material: {gc['destroyed']}")
    assert not st.keyring.has_material("k1"), "k1 should be destroyed"
    assert st.keyring.has_material("k2"), "k2 must survive"
    return timeline


def final_verify(st: ObjectStore, label: str):
    title(f"[{label}] t5: per-object verification of surviving snapshots")
    report = st.verify_all()
    n = 0
    for obj in report["objects"]:
        for snap in obj["snapshots"]:
            n += 1
            line = (f"  {obj['oid']:14s} {snap['sid']} "
                    f"{snap.get('bytes', 0):6d}B "
                    f"sha256={snap.get('sha256', '')[:16]}... "
                    f"keys={snap.get('keys_used')}")
            print(line)
        if not obj["ok"]:
            print(f"  ERRORS: {obj['errors']}")
    assert report["ok"], report
    print(f"  -> {n} surviving snapshots verified end-to-end "
          "(content hash + block refs + AEAD tags)")


def main():
    with tempfile.TemporaryDirectory(prefix="e2e-") as tmp:
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir)
        files = make_files(data_dir)

        clock_r = FakeClock(1_700_000_000.0)
        clock_e = FakeClock(1_700_000_000.0)
        st_reuse, hashes = build_store(
            os.path.join(tmp, "reuse-store"), clock_r, files, "reuse")
        st_reenc, _ = build_store(
            os.path.join(tmp, "reenc-store"), clock_e, files, "reencrypt")

        check_old_snapshots(st_reuse, files, "reuse")
        check_old_snapshots(st_reenc, files, "reencrypt")

        compare_space(st_reuse, st_reenc)

        # Negative test on an isolated block copy: the AEAD tag must reject
        # bit flips and wrong keys without touching the healthy stores.
        title("negative test: tampered block is rejected by the AEAD tag")
        from objectstore import crypto as _crypto
        probe = next(iter(st_reenc.index.blocks["k2"].values()))
        src = os.path.join(tmp, "reenc-store", "blocks", "k2", probe.cid)
        raw = bytearray(open(src, "rb").read())
        raw[-5] ^= 0xFF
        try:
            _crypto.unseal(bytes(raw), st_reenc.keyring.key("k2"), "k2")
            raise AssertionError("tampered block was accepted!")
        except ValueError as exc:
            print(f"  bit flip rejected: {exc}")
        try:
            _crypto.unseal(open(src, "rb").read(),
                           st_reenc.keyring.key("k1"), "k1")
            raise AssertionError("block opened with the wrong key version!")
        except ValueError as exc:
            print(f"  wrong key version rejected: {exc}")

        # t5 (day 8): per-object verification BEFORE any object EOL, while
        # both key domains are live and every snapshot is still readable.
        st_reuse.clock.advance(7 * DAY)   # day 1 -> day 8
        st_reenc.clock.advance(7 * DAY)
        # run GC once so day-7 expirations settle (non-HEAD k1 snapshots)
        st_reuse.gc()
        st_reenc.gc()
        for st, name in ((st_reuse, "reuse"), (st_reenc, "reencrypt")):
            final_verify(st, name)

        # t4 continued (day 9 -> 15): all objects reach end-of-life.
        eol = list(files)
        tl_reuse = retirement_timeline(st_reuse, "reuse", files, eol)
        tl_reenc = retirement_timeline(st_reenc, "reencrypt", files, eol)

        # Core trade-off check (observed at day 8, after retention ran):
        #  * reencrypt: k1 already destroyed (old snapshots expired day 7,
        #    new ones never reference it)
        #  * reuse: k1 still material because HEAD snapshots are cross-domain
        #    references that live until object EOL on day 9
        reenc_day8 = next(t for t in tl_reenc if t["day"] == 8)
        reuse_day8 = next(t for t in tl_reuse if t["day"] == 8)
        assert not reenc_day8["k1_material_present"], reenc_day8
        assert reuse_day8["k1_material_present"], reuse_day8
        reuse_day9 = next(t for t in tl_reuse if t["day"] == 9)
        assert not reuse_day9["k1_material_present"], reuse_day9
        print("\n  trade-off confirmed:")
        print("   reencrypt -> k1 destroyed by day 8, but stored ~2x bytes")
        print("   reuse     -> 0 extra bytes, k1 lived until object EOL day 9")
        # both stores converge: no blocks, no objects, only k2 material
        for st, name in ((st_reuse, "reuse"), (st_reenc, "reencrypt")):
            assert st.space_report()["physical_block_bytes"] == 0
            assert st.index.objects == {}
            assert not st.keyring.has_material("k1")
            assert st.keyring.has_material("k2")
        print("   both stores converged to zero blocks; only active k2 kept")

        summary = {
            "retention_days": 7,
            "reuse_timeline": tl_reuse,
            "reencrypt_timeline": tl_reenc,
            "converged_physical_bytes":
                st_reuse.space_report()["physical_block_bytes"],
            "all_checks_passed": True,
        }
        out = os.path.join(tmp, "summary.json")
        with open(out, "w") as f:
            json.dump(summary, f, indent=2)
        print("\n" + "#" * 74)
        print("END-TO-END SCENARIO COMPLETE — old snapshots readable in")
        print("retention, k1 destroyed exactly at last-reference expiry,")
        print("both policies converge; tamper detected by AEAD.")
        print("#" * 74)


if __name__ == "__main__":
    main()
