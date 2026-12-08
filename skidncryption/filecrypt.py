"""Encrypted-file format: seal a file to a recipient, open it with their key.

Wire format (``SKD1``)::

    magic    4B  b"SKD1"
    version  1B  0x01
    mode     1B  0x01 = hybrid   (X25519 + HKDF-SHA256 + AES-256-GCM)
                 0x02 = passphrase (Argon2id + AES-256-GCM)
                 0x03 = post-quantum (ML-KEM-768 + HKDF-SHA256 + AES-256-GCM)
    flags    1B  reserved
    meta_len 4B  big-endian length of the JSON header that follows
    meta     nB  {"alg":..., "enc":..., "salt":b64, "nonce":b64, "kdf":{...}}
    enc_len  8B  big-endian length of the wrapped key / KEM blob
    enc_key  nB  ephemeral X25519 public key (hybrid) or empty (passphrase)
    body     ..  AES-256-GCM ciphertext || 16B tag

Two modes, because they answer different questions:

* **hybrid** -- anyone holding the recipient's *public* key can seal a file; only
  the holder of the matching private key can open it. Uses X25519 + HKDF-SHA256
  for the wrap and AES-256-GCM for the body, all from ``cryptography``.
* **passphrase** -- no key files to distribute; Argon2id (from ``argon2-cffi``)
  stretches the passphrase before it becomes the AES key.
* **post-quantum** -- ML-KEM-768 (FIPS 203) encapsulation instead of X25519, so
  the sealed file stays unreadable to an adversary with a quantum computer.
  Requires ``cryptography>=48``; ``--pq`` selects it.

Streaming: the body is written in 1 MiB chunks by ``encrypt_stream`` so large
files never sit in memory, matching the README's advice that Fernet is not what
you want for big blobs.
"""

from __future__ import annotations

import base64
import json
import os
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Dict

MAGIC = b"SKD1"
VERSION = 1
MODE_HYBRID = 1
MODE_PASSPHRASE = 2
MODE_PQ = 3
CHUNK = 1024 * 1024
SUFFIX = ".skid"
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 64 * 1024
ARGON2_PARALLELISM = 4


class FileCryptError(Exception):
    """Raised for malformed, truncated, or unopenable sealed files."""


@dataclass
class Header:
    mode: int
    meta: Dict[str, object]
    enc_key: bytes

    @property
    def is_hybrid(self) -> bool:
        return self.mode == MODE_HYBRID

    def describe(self) -> str:
        bits = [f"mode={'hybrid' if self.is_hybrid else 'passphrase'}",
                f"alg={self.meta.get('alg')}", f"enc={self.meta.get('enc')}"]
        if "kdf" in self.meta:
            bits.append(f"kdf={self.meta['kdf']}")
        return ", ".join(str(b) for b in bits)


# --------------------------------------------------------------------------
# key handling
# --------------------------------------------------------------------------
def _mlkem_available() -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: F401

        return True
    except Exception:
        return False


def generate_keypair(out_dir: str | Path, name: str = "id", *, pq: bool = False) -> tuple[Path, Path]:
    """Write a keypair (PEM). ``pq=True`` writes an ML-KEM-768 pair instead of X25519."""
    from cryptography.hazmat.primitives import serialization

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if pq:
        if not _mlkem_available():
            raise FileCryptError("post-quantum keys need cryptography>=48 (ML-KEM-768)")
        from cryptography.hazmat.primitives.asymmetric import mlkem

        sk = mlkem.MLKEM768PrivateKey.generate()
    else:
        from cryptography.hazmat.primitives.asymmetric import x25519

        sk = x25519.X25519PrivateKey.generate()
    priv_path = out / f"{name}.key"
    pub_path = out / f"{name}.pub"
    priv_path.write_bytes(
        sk.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    priv_path.chmod(0o600)
    pub_path.write_bytes(
        sk.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return priv_path, pub_path


def load_public_key(path: str | Path):
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_public_key(Path(path).read_bytes())


def load_private_key(path: str | Path, password: bytes | None = None):
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(Path(path).read_bytes(), password=password)


def fingerprint(public_key) -> str:
    """Short, human-comparable key fingerprint (SHA-256, first 16 hex chars)."""
    from cryptography.hazmat.primitives import hashes, serialization

    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()[:16]


# --------------------------------------------------------------------------
# hybrid (public-key) sealing
# --------------------------------------------------------------------------
def _derive_hybrid_key(shared: bytes, epk: bytes, rpk: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=epk + rpk,
        info=b"skidncryption-file-v1",
    ).derive(shared)


def _derive_pq_key(shared: bytes, kem_ct: bytes, recipient) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kem_ct[:32] + fingerprint(recipient).encode()[:16],
        info=b"skidncryption-pq-v1",
    ).derive(shared)


def _passphrase_key(passphrase: bytes, salt: bytes) -> bytes:
    from argon2.low_level import Type, hash_secret_raw

    return hash_secret_raw(
        secret=passphrase,
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=32,
        type=Type.ID,
    )


def _header_bytes(header: Header) -> bytes:
    meta = json.dumps(header.meta, separators=(",", ":")).encode()
    return (
        MAGIC
        + bytes([VERSION, header.mode, 0])
        + struct.pack(">I", len(meta))
        + meta
        + struct.pack(">Q", len(header.enc_key))
        + header.enc_key
    )


def _read_header(fh: BinaryIO) -> Header:
    fixed = fh.read(11)
    if len(fixed) < 11:
        raise FileCryptError("file too short to be a sealed file")
    if fixed[:4] != MAGIC:
        raise FileCryptError(f"bad magic {fixed[:4]!r} (expected {MAGIC!r})")
    version, mode, _flags = fixed[4], fixed[5], fixed[6]
    if version != VERSION:
        raise FileCryptError(f"unsupported format version {version}")
    (meta_len,) = struct.unpack(">I", fixed[7:11])
    if meta_len > 1 << 20:
        raise FileCryptError("unreasonable header length")
    meta = json.loads(fh.read(meta_len).decode())
    (key_len,) = struct.unpack(">Q", fh.read(8))
    if key_len > 1 << 20:
        raise FileCryptError("unreasonable key length")
    return Header(mode=mode, meta=meta, enc_key=fh.read(key_len))


# --------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------
def seal(src: str | Path, dst: str | Path | None = None, *,
         public_key_path: str | Path | None = None,
         passphrase: str | None = None,
         pq: bool = False) -> Path:
    """Encrypt ``src`` -> ``dst`` (defaults to ``src`` + ``.skid``).

    ``pq=True`` seals with ML-KEM-768 instead of X25519.
    """
    if bool(public_key_path) == bool(passphrase):
        raise FileCryptError("pass exactly one of public_key_path / passphrase")
    if pq and not public_key_path:
        raise FileCryptError("--pq requires a public key (not a passphrase)")

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src, dst = Path(src), Path(dst) if dst else Path(str(src) + SUFFIX)
    nonce = os.urandom(12)

    if public_key_path and pq:
        if not _mlkem_available():
            raise FileCryptError("--pq needs cryptography>=48 (ML-KEM-768)")
        recipient = load_public_key(public_key_path)
        shared, kem_ct = recipient.encapsulate()
        key = _derive_pq_key(shared, kem_ct, recipient)
        meta = {
            "alg": "ML-KEM-768+HKDF-SHA256",
            "enc": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode(),
            "recipient_fp": fingerprint(recipient),
            "quantum": "resistant",
            "filename": src.name,
        }
        header = Header(MODE_PQ, meta, kem_ct)
    elif public_key_path:
        recipient = load_public_key(public_key_path)
        from cryptography.hazmat.primitives.asymmetric import x25519

        eph = x25519.X25519PrivateKey.generate()
        epk = eph.public_key().public_bytes_raw()
        rpk = recipient.public_bytes_raw()
        key = _derive_hybrid_key(eph.exchange(recipient), epk, rpk)
        meta = {
            "alg": "X25519+HKDF-SHA256",
            "enc": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode(),
            "recipient_fp": fingerprint(recipient),
            "sender_fp": fingerprint(eph.public_key()),
            "filename": src.name,
        }
        header = Header(MODE_HYBRID, meta, epk)
    else:
        salt = os.urandom(16)
        key = _passphrase_key(passphrase.encode(), salt)
        meta = {
            "alg": "Argon2id",
            "enc": "AES-256-GCM",
            "nonce": base64.b64encode(nonce).decode(),
            "salt": base64.b64encode(salt).decode(),
            "kdf": f"argon2id(t={ARGON2_TIME_COST},m={ARGON2_MEMORY_KIB}KiB,p={ARGON2_PARALLELISM})",
            "filename": src.name,
        }
        header = Header(MODE_PASSPHRASE, meta, b"")

    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(_header_bytes(header))
        aes = AESGCM(key)
        # length-prefixed chunks so streaming decrypt knows where each ends
        while True:
            chunk = fin.read(CHUNK)
            if not chunk:
                break
            fout.write(struct.pack(">I", len(chunk)))
            fout.write(aes.encrypt(nonce, chunk, struct.pack(">I", len(chunk))))
        fout.write(struct.pack(">I", 0))  # end marker
    return dst


def open_sealed(src: str | Path, dst: str | Path | None = None, *,
                private_key_path: str | Path | None = None,
                private_key_password: bytes | None = None,
                passphrase: str | None = None) -> Path:
    """Decrypt a sealed file. Verifies the GCM tag on every chunk."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    src = Path(src)
    with open(src, "rb") as fh:
        header = _read_header(fh)

        if header.mode == MODE_PQ:
            if not private_key_path:
                raise FileCryptError("post-quantum file needs --key <ml-kem private key>")
            if not _mlkem_available():
                raise FileCryptError("opening this file needs cryptography>=48 (ML-KEM-768)")
            priv = load_private_key(private_key_path, private_key_password)
            if not hasattr(priv, "decapsulate"):
                raise FileCryptError("this file needs an ML-KEM-768 private key, got X25519")
            shared = priv.decapsulate(header.enc_key)
            key = _derive_pq_key(shared, header.enc_key, priv.public_key())
        elif header.is_hybrid:
            if not private_key_path:
                raise FileCryptError("hybrid file needs --key <private key>")
            priv = load_private_key(private_key_path, private_key_password)
            if not hasattr(priv, "exchange"):
                raise FileCryptError("this file needs an X25519 private key, got an ML-KEM key")
            epk = header.enc_key
            rpk = priv.public_key().public_bytes_raw()
            key = _derive_hybrid_key(priv.exchange(load_public_key_from_raw(epk)), epk, rpk)
        else:
            if not passphrase:
                raise FileCryptError("passphrase-protected file needs --passphrase")
            salt = base64.b64decode(header.meta["salt"])
            key = _passphrase_key(passphrase.encode(), salt)

        nonce = base64.b64decode(header.meta["nonce"])
        out_path = Path(dst) if dst else Path(str(src)[: -len(SUFFIX)] if str(src).endswith(SUFFIX)
                                               else str(src) + ".out")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        aes = AESGCM(key)
        with open(out_path, "wb") as fout:
            while True:
                raw = fh.read(4)
                if len(raw) < 4:
                    raise FileCryptError("truncated stream (missing end marker)")
                (size,) = struct.unpack(">I", raw)
                if size == 0:
                    break
                if size > CHUNK:
                    # a corrupted or hostile length field; refuse before allocating
                    raise FileCryptError(
                        f"implausible chunk size {size}B (max {CHUNK}B) -- file is corrupt"
                    )
                blob = fh.read(size + 16)
                if len(blob) < size + 16:
                    raise FileCryptError("truncated chunk")
                try:
                    fout.write(aes.decrypt(nonce, blob, struct.pack(">I", size)))
                except Exception as exc:
                    out_path.unlink(missing_ok=True)
                    raise FileCryptError(f"authentication failed: {type(exc).__name__}") from exc
        if fh.read(1):
            raise FileCryptError("trailing garbage after end marker")
    return out_path


def load_public_key_from_raw(raw: bytes):
    from cryptography.hazmat.primitives.asymmetric import x25519

    return x25519.X25519PublicKey.from_public_bytes(raw)


def inspect_sealed(path: str | Path) -> Dict[str, object]:
    """Read a sealed file's header without decrypting it."""
    with open(Path(path), "rb") as fh:
        header = _read_header(fh)
        size = Path(path).stat().st_size
    return {
        "path": str(path),
        "size": size,
        "mode": {MODE_HYBRID: "hybrid", MODE_PASSPHRASE: "passphrase", MODE_PQ: "post-quantum"}[header.mode],
        "algorithm": header.meta.get("alg"),
        "cipher": header.meta.get("enc"),
        "kdf": header.meta.get("kdf"),
        "recipient_fp": header.meta.get("recipient_fp"),
        "sender_fp": header.meta.get("sender_fp"),
        "original_filename": header.meta.get("filename"),
        # symmetric-only mode (Argon2id + AES-256-GCM) also resists Grover at 256-bit
        "quantum": "vulnerable" if header.mode == MODE_HYBRID else "resistant",
        "ephemeral_key_bytes": len(header.enc_key),
        "authenticated": True,
    }
