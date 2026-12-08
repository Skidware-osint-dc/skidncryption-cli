"""Defense-in-depth pipeline: chain several providers over one payload.

Every stage here is used the way it is meant to be used, in the order a paranoid
system would layer them:

    plaintext
      1. cryptography   AES-256-GCM              confidentiality + integrity
      2. pyhpke         X25519 + HKDF + AES-GCM  sealed to a recipient key
      3. pynacl         XSalsa20-Poly1305        independent libsodium layer
      4. pycryptodome   AES-256-GCM              second independent AEAD
      5. itsdangerous   HMAC-SHA1 signature      provenance on the envelope

Undoing it walks the chain in reverse. ``tamper_demo`` then shows that every
authenticated stage rejects a single flipped bit -- which is the whole point of
using AEAD instead of raw CBC.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .registry import REGISTRY


@dataclass
class Layer:
    provider: str
    label: str
    size_in: int
    size_out: int

    @property
    def overhead(self) -> int:
        return self.size_out - self.size_in


@dataclass
class Run:
    kind: str
    layers: List[Layer] = field(default_factory=list)
    plaintext: bytes = b""
    final: bytes = b""
    ok: bool = False
    notes: List[str] = field(default_factory=list)

    def add(self, provider: str, label: str, size_in: int, size_out: int) -> None:
        self.layers.append(Layer(provider, label, size_in, size_out))

    def to_dict(self) -> Dict[str, object]:
        return {
            "kind": self.kind,
            "ok": self.ok,
            "plaintext_size": len(self.plaintext),
            "final_size": len(self.final),
            "layers": [
                {
                    "provider": l.provider,
                    "label": l.label,
                    "size_in": l.size_in,
                    "size_out": l.size_out,
                    "overhead": l.overhead,
                }
                for l in self.layers
            ],
            "notes": self.notes,
        }

    def report(self) -> str:
        lines = [
            f"{self.kind}: {len(self.plaintext)}B plaintext -> {len(self.final)}B envelope "
            f"({'round-trip OK' if self.ok else 'FAILED'})"
        ]
        for i, l in enumerate(self.layers, 1):
            lines.append(
                f"  {i}. {l.provider:<14} {l.label:<32} {l.size_in:>5}B -> {l.size_out:>5}B "
                f"({l.overhead:+d})"
            )
        lines += [f"  note: {n}" for n in self.notes]
        return "\n".join(lines)


#: stages that can encrypt *and* decrypt with a symmetric key
AEAD_CHAIN = ("cryptography", "pynacl", "pycryptodome")

#: stages that seal to a public key and can only be opened by the holder
SEAL_CHAIN = ("pyhpke",)


def _avail(name: str) -> bool:
    try:
        return REGISTRY.get(name).available
    except KeyError:
        return False


def layered_roundtrip(payload: bytes, key: Optional[bytes] = None) -> Run:
    """AES-GCM -> SecretBox -> AES-GCM -> HPKE -> signed envelope, then back."""
    if not REGISTRY.available():
        REGISTRY.load_all()
    run = Run("layered AEAD pipeline", plaintext=payload)
    key = key or os.urandom(32)
    run.final = payload

    def stage(name: str, label: str) -> bool:
        if not _avail(name):
            run.notes.append(f"{name} unavailable -- stage skipped")
            return False
        p = REGISTRY.get(name)
        before = len(run.final)
        run.final = p.encrypt(run.final, key)
        run.add(name, label, before, len(run.final))
        return True

    used: List[str] = []
    for name, label in (
        ("cryptography", "AES-256-GCM"),
        ("pyhpke", "X25519 HPKE seal (RFC 9180)"),
        ("pynacl", "XSalsa20-Poly1305 SecretBox"),
        ("pycryptodome", "AES-256-GCM (independent impl)"),
    ):
        if name == "pyhpke":
            # HPKE is asymmetric: seal, then keep the recipient context for opening
            if not _avail("pyhpke"):
                continue
            import pyhpke

            suite = pyhpke.CipherSuite.new(
                pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256,
                pyhpke.KDFId.HKDF_SHA256,
                pyhpke.AEADId.AES128_GCM,
            )
            kp = suite.kem.derive_key_pair(key)
            enc, sender = suite.create_sender_context(kp.public_key)
            before = len(run.final)
            ciphertext = sender.seal(run.final, aad=b"skidncryption")
            run.final = json.dumps(
                {"enc": enc.hex(), "ct": ciphertext.hex()}, separators=(",", ":")
            ).encode()
            run.add("pyhpke", label, before + 2, len(run.final))
            recipient = suite.create_recipient_context(enc, kp.private_key)
            used.append(("pyhpke", recipient))
        elif stage(name, label):
            used.append((name, None))

    # outer signature (provenance, not secrecy -- itsdangerous does not encrypt)
    if _avail("itsdangerous"):
        from itsdangerous import URLSafeSerializer

        s = URLSafeSerializer(key.hex(), salt="skidncryption-pipeline")
        before = len(run.final)
        run.final = s.dumps(run.final.decode("latin-1")).encode()
        run.add("itsdangerous", "HMAC-signed envelope", before, len(run.final))
        used.append(("itsdangerous", s))

    # ---- unwrap in reverse ----
    blob = run.final
    for name, ctx in reversed(used):
        if name == "itsdangerous":
            blob = ctx.loads(blob.decode()).encode("latin-1")
        elif name == "pyhpke":
            packed = json.loads(blob)
            blob = ctx.open(bytes.fromhex(packed["ct"]), aad=b"skidncryption")
        else:
            blob = REGISTRY.get(name).decrypt(blob, key)

    run.ok = blob == payload
    return run


def tamper_demo(payload: bytes = b"tamper-evident payload") -> List[Dict[str, str]]:
    """Flip one bit of each stage's ciphertext and confirm it is rejected."""
    if not REGISTRY.available():
        REGISTRY.load_all()
    key = os.urandom(32)
    results: List[Dict[str, str]] = []
    for name in AEAD_CHAIN:
        if not _avail(name):
            continue
        p = REGISTRY.get(name)
        blob = bytearray(p.encrypt(payload, key))
        blob[-1] ^= 0x01
        try:
            p.decrypt(bytes(blob), key)
            results.append({"provider": name, "result": "ACCEPTED tampered ciphertext (bug!)"})
        except Exception as exc:
            results.append({"provider": name, "result": f"rejected ({type(exc).__name__})"})
    return results


def roundtrip_payload(plaintext: bytes = b"attack at dawn -- skidncryption demo") -> str:
    return layered_roundtrip(plaintext).report()


def sign_and_verify(payload: bytes) -> Dict[str, object]:
    """Show the signing-only members doing their job (they hide nothing)."""
    out: Dict[str, object] = {}
    if _avail("itsdangerous"):
        from itsdangerous import BadSignature, URLSafeTimedSerializer

        s = URLSafeTimedSerializer("skidncryption-secret", salt="demo")
        tok = s.dumps(payload.decode())
        out["itsdangerous"] = {
            "token": tok[:48] + "...",
            "verified": s.loads(tok, max_age=60) == payload.decode(),
            "forged_rejected": _rejects(lambda: s.loads(tok[:-2] + "xx", max_age=60)),
        }
    if _avail("pyjwt"):
        import jwt

        key = "skidncryption-demo-hmac-key-32byte"  # HS256 wants >= 32 bytes
        tok = jwt.encode({"sub": "alice", "pt": payload.decode()}, key, algorithm="HS256")
        out["pyjwt"] = {
            "token": tok[:48] + "...",
            "verified": jwt.decode(tok, key, algorithms=["HS256"])["sub"] == "alice",
            "forged_rejected": _rejects(lambda: jwt.decode(tok[:-2] + "xx", key, algorithms=["HS256"])),
        }
    if _avail("cryptography"):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        sk = Ed25519PrivateKey.generate()
        sig = sk.sign(payload)
        out["cryptography/Ed25519"] = {
            "signature": sig.hex()[:48] + "...",
            "verified": _verifies(sk, sig, payload),
            "forged_rejected": _rejects(lambda: sk.public_key().verify(sig, payload + b"!")),
        }
    return out


def _rejects(fn) -> bool:
    try:
        fn()
    except Exception:
        return True
    return False


def _verifies(sk, sig, payload) -> bool:
    try:
        sk.public_key().verify(sig, payload)
        return True
    except Exception:
        return False
