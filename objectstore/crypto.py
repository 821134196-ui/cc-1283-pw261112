"""Test-grade authenticated block encryption with versioned keys.

Construction (NOT production grade -- explicitly labelled TEST in the header):

  nonce     = HMAC-SHA256(key, b"nonce" || plaintext_hash)
  keystream = HMAC-SHA256(key, nonce || counter) concatenated, truncated
  cipher    = plaintext XOR keystream
  tag       = HMAC-SHA256(key, b"tag" || header || nonce || cipher)

Why deterministic: the same plaintext under the same key version produces the
same ciphertext and hence the same content id, so identical blocks are stored
exactly once per key version. The plaintext hash is a *content* identifier, the
ciphertext hash is the on-disk *block* identifier; the mapping between them is
recorded per key in the derived index.

Caveats for real use: deterministic encryption leaks block equality; a real
implementation would use AES-GCM or XChaCha20-Poly1305 (from cryptography/
libsodium) and choose nonce reuse policy deliberately. This module depends only
on the Python standard library and is intended for local experiments.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

SCHEME = b"HSC1"          # HMAC-Stream-CTR version 1 (test)
MAGIC = b"EB1"            # Encrypted Block format v1
# Header layout is variable length because it embeds the key id:
# MAGIC(3) SCHEME(4) plaintext_hash(32) klen(1) kid(klen) marker(1)
#         ciphertext_len(8) reserved(1)
TAG_SIZE = 32


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def new_key() -> bytes:
    return os.urandom(32)


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


@dataclass(frozen=True)
class EncryptedBlock:
    """A sealed block plus everything a manifest needs to reference it."""

    key_id: str
    plaintext_hash: bytes   # content id: identity of the plaintext block
    ciphertext_hash: bytes  # block id: identity of the on-disk bytes
    nonce: bytes
    tag: bytes
    ciphertext: bytes
    raw: bytes              # the exact bytes written to disk


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac_sha256(key, nonce + struct.pack(">Q", counter))
        counter += 1
    return bytes(out[:length])


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def pack_header(key_id: str, plaintext_hash: bytes, nonce: bytes,
                ciphertext_len: int) -> bytes:
    kid = key_id.encode("ascii")
    if len(kid) > 255 or len(plaintext_hash) != 32 or len(nonce) != 32:
        raise ValueError("bad header fields")
    if ciphertext_len >= 1 << 32:
        raise ValueError("block too large")
    return (
        MAGIC
        + SCHEME
        + plaintext_hash
        + bytes([len(kid)])
        + kid
        + bytes([32])  # nonce length marker (nonce follows in the body)
        + struct.pack(">Q", ciphertext_len)[:8]
        + b"\x00"
    )


def unpack_header(raw: bytes) -> dict:
    # minimum: MAGIC(3)+SCHEME(4)+hash(32)+klen(1)+marker(1)+len(8)+reserved(1)
    if len(raw) < 50 or raw[:3] != MAGIC:
        raise ValueError("not an encrypted block")
    off = 3
    scheme = raw[off:off + 4]
    if scheme != SCHEME:
        raise ValueError(f"unsupported scheme {scheme!r}")
    off += 4
    plaintext_hash = raw[off:off + 32]
    off += 32
    klen = raw[off]
    off += 1
    key_id = raw[off:off + klen].decode("ascii")
    off += klen
    off += 1  # nonce marker byte
    clen = struct.unpack(">Q", raw[off:off + 8])[0]
    off += 8
    off += 1  # reserved
    return {"key_id": key_id, "plaintext_hash": plaintext_hash,
            "ciphertext_len": clen, "header_len": off}


def seal(key: bytes, key_id: str, plaintext: bytes) -> EncryptedBlock:
    """Encrypt one block deterministically and authenticate it."""
    ph = sha256(plaintext)
    nonce = hmac_sha256(key, b"nonce" + ph)
    cipher = _xor(plaintext, _keystream(key, nonce, len(plaintext)))
    ch = sha256(cipher)
    header = pack_header(key_id, ph, nonce, len(cipher))
    tag = hmac_sha256(key, b"tag" + header + nonce + cipher)
    raw = header + nonce + cipher + tag
    return EncryptedBlock(
        key_id=key_id, plaintext_hash=ph, ciphertext_hash=ch,
        nonce=nonce, tag=tag, ciphertext=cipher, raw=raw,
    )


def open_block(raw: bytes) -> dict:
    """Parse a block file without trusting it (used before key lookup)."""
    info = unpack_header(raw)
    start = info["header_len"]
    nonce = raw[start:start + 32]
    start += 32
    clen = info["ciphertext_len"]
    cipher = raw[start:start + clen]
    start += clen
    tag = raw[start:start + TAG_SIZE]
    if start + TAG_SIZE != len(raw):
        raise ValueError("trailing bytes or truncated block")
    info.update(nonce=nonce, ciphertext=cipher, tag=tag, raw=raw)
    return info


def unseal(raw: bytes, key: bytes, expected_key_id: str | None = None) -> bytes:
    """Verify and decrypt a block; raises on tampering or key mismatch."""
    blk = open_block(raw)
    if expected_key_id is not None and blk["key_id"] != expected_key_id:
        raise ValueError(
            f"key id mismatch: block wants {blk['key_id']}, "
            f"got {expected_key_id}"
        )
    header_len = blk["header_len"]
    header = raw[:header_len]
    want_tag = hmac_sha256(
        key, b"tag" + header + blk["nonce"] + blk["ciphertext"]
    )
    if not hmac.compare_digest(want_tag, blk["tag"]):
        raise ValueError("authentication tag mismatch (tampered block?)")
    stream = _keystream(key, blk["nonce"], len(blk["ciphertext"]))
    plain = _xor(blk["ciphertext"], stream)
    if sha256(plain) != blk["plaintext_hash"]:
        raise ValueError("plaintext hash mismatch")
    return plain
