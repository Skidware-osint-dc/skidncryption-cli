"""Elliptic-curve, HPKE, secret-sharing, and libsodium-wrapper providers.

These cover the tail of the list: blockchain curves (coincurve, eth-keys,
py-ecc), hybrid public-key encryption (pyhpke), Shamir sharing, and the thin
libsodium bindings (pysodium, libnacl) -- plus the two packages that need an
extra nudge to import on modern Python (PGPy, secretsharing).
"""

from __future__ import annotations

import os

from ..registry import MAY_INVENT, MAY_SEAL, provider


# --------------------------------------------------------------------------
# coincurve -- libsecp256k1
# --------------------------------------------------------------------------
@provider("coincurve", "coincurve", "curves", ["signs_only"])
def _coincurve():
    from coincurve import PrivateKey, PublicKey

    def self_test() -> str:
        priv = PrivateKey()
        sig = priv.sign_recoverable(b"coincurve", hasher=lambda m: __import__("hashlib").sha256(m).digest())
        assert len(sig) == 65
        pub = PublicKey.from_signature_and_message(sig, b"coincurve", hasher=lambda m: __import__("hashlib").sha256(m).digest())
        shared = priv.ecdh(pub.format())
        schnorr = priv.sign_schnorr(b"\x02" * 32)
        return f"secp256k1 ECDSA recoverable sig {len(sig)}B, Schnorr {len(schnorr)}B, ecdh={shared[:6].hex()}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# eth-keys
# --------------------------------------------------------------------------
@provider("eth-keys", "eth-keys", "curves", ["signs_only"], module="eth_keys")
def _eth_keys():
    from eth_keys import keys

    def self_test() -> str:
        priv = keys.PrivateKey(b"\x11" * 32)
        sig = priv.sign_msg(b"eth-keys")
        recovered = sig.recover_public_key_from_msg(b"eth-keys")
        assert recovered == priv.public_key
        return f"address={priv.public_key.to_checksum_address()} v={sig.v} recovered ok"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# py-ecc -- curve + pairing math
# --------------------------------------------------------------------------
@provider("py-ecc", "py-ecc", "curves", ["math"], module="py_ecc")
def _py_ecc():
    def self_test() -> str:
        from py_ecc.optimized_bls12_381 import G1, G2, add, multiply, pairing

        p = multiply(G1, 4)
        assert add(G1, G1) == multiply(G1, 2)
        e = pairing(G2, p)
        assert e is not None
        from py_ecc.secp256k1 import secp256k1

        pub = secp256k1.privtopub((0x1234_5678).to_bytes(32, "big"))  # bytes -> plain point
        return f"BLS12-381 G1/G2 pairing ok, secp256k1 pub.x={hex(pub[0])[:14]}..."

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# pyhpke -- RFC 9180 hybrid public-key encryption
# --------------------------------------------------------------------------
@provider("pyhpke", "pyhpke", "hybrid", [MAY_SEAL])
def _pyhpke():
    import pyhpke

    def _suite():
        return pyhpke.CipherSuite.new(
            pyhpke.KEMId.DHKEM_X25519_HKDF_SHA256,
            pyhpke.KDFId.HKDF_SHA256,
            pyhpke.AEADId.AES128_GCM,
        )

    def self_test() -> str:
        cs = _suite()
        kp = cs.kem.derive_key_pair(os.urandom(32))
        enc, sender = cs.create_sender_context(kp.public_key)
        ct = sender.seal(b"pyhpke", aad=b"aad")
        recipient = cs.create_recipient_context(enc, kp.private_key)
        assert recipient.open(ct, aad=b"aad") == b"pyhpke"
        return f"DHKEM(X25519)/HKDF-SHA256/AES-128-GCM ok, enc={len(enc)}B ct={len(ct)}B"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# secretsharing -- Shamir (Python-2 era code, patched import)
# --------------------------------------------------------------------------
@provider("secretsharing", "secretsharing", "sharing", ["splits"])
def _secretsharing():
    from .._compat import patch_secretsharing_entropy

    shim_note = patch_secretsharing_entropy()  # must happen before first use

    def _patched_import():
        """secretsharing is Python-2 era code: it calls ``long()``. Alias it."""
        from secretsharing import points_to_secret_int, secret_int_to_points

        return secret_int_to_points, points_to_secret_int

    def self_test() -> str:
        secret_int_to_points, points_to_secret_int = _patched_import()
        from secretsharing import SecretSharer

        secret = "deadbeefcafe1234"  # charset is hex for this library
        shares = SecretSharer.split_secret(secret, 3, 5)          # 3-of-5
        assert len(shares) == 5
        assert SecretSharer.recover_secret(shares[:3]) == secret  # any 3 rebuild it
        assert SecretSharer.recover_secret(shares[2:]) == secret
        secret_int = int.from_bytes(b"correct horse batt", "big")
        points = secret_int_to_points(secret_int, 3, 5)           # (secret_int, threshold, num_points)
        assert points_to_secret_int(points[:3]) == secret_int
        return (
            f"Shamir 3-of-5 ok ({len(shares)} shares, first={shares[0][:14]}...), "
            f"string+int recovery verified, threshold=3/5"
        )

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# pysodium / libnacl -- thin libsodium bindings
#   These need a libsodium shared object at runtime. If the interpreter's
#   libsodium is bundled inside _sodium.so (the manylinux PyNaCl wheel), we
#   surface it so the ctypes-based wrappers can find it.
# --------------------------------------------------------------------------
def _ensure_libsodium() -> str:
    """Make libsodium loadable by the ctypes-based wrappers; report how."""
    from .._compat import install_sodium_preload

    ready, note = install_sodium_preload()
    if not ready:
        raise RuntimeError(note)
    return note


def _sodium_version(pysodium) -> str:
    """pysodium exposes the version either as a method taking 3 out-params or a
    pre-bound attribute, depending on release."""
    lib = getattr(pysodium, "sodium", None)
    if lib is not None:
        try:
            import ctypes

            fn = lib.sodium_version_string
            fn.restype = ctypes.c_char_p
            return fn().decode()
        except Exception:
            pass
    for attr in ("sodium_version_string", "sodium_version"):
        raw = getattr(pysodium, attr, None)
        if raw is None:
            continue
        try:
            value = raw(0, 0, 0) if getattr(raw, "__code__", None) and raw.__code__.co_argcount == 3 else raw
        except TypeError:
            continue
        if callable(value):
            continue
        if isinstance(value, bytes):
            return value.decode()
        return str(value)
    return "unknown"


@provider("pysodium", "pysodium", "libsodium", [MAY_INVENT])
def _pysodium():
    note = _ensure_libsodium()
    import pysodium  # noqa: E402  (must follow the libsodium preload)

    def self_test() -> str:
        pk, sk = pysodium.crypto_box_keypair()
        nonce = pysodium.randombytes(pysodium.crypto_box_NONCEBYTES)
        ct = pysodium.crypto_box(b"pysodium", nonce, pk, sk)
        assert pysodium.crypto_box_open(ct, nonce, pk, sk) == b"pysodium"
        version = _sodium_version(pysodium)
        blake2b = pysodium.crypto_generichash(b"hash me", k=b"", outlen=16).hex()
        return (
            f"libsodium {version}, crypto_box ok ({len(ct)}B), "
            f"blake2b={blake2b}, loader={note}"
        )

    return {"self_test": self_test}


@provider("libnacl", "libnacl", "libsodium", [MAY_INVENT])
def _libnacl():
    note = _ensure_libsodium()
    import libnacl  # noqa: E402  (must follow the libsodium preload)

    def self_test() -> str:
        msg = b"libnacl demo"
        ct = libnacl.crypto_secretbox(msg, b"\x01" * libnacl.crypto_secretbox_NONCEBYTES, b"\x02" * libnacl.crypto_secretbox_KEYBYTES)
        pt = libnacl.crypto_secretbox_open(ct, b"\x01" * libnacl.crypto_secretbox_NONCEBYTES, b"\x02" * libnacl.crypto_secretbox_KEYBYTES)
        assert pt == msg
        return f"crypto_secretbox ok ({len(ct)}B), loader={note or 'default'}"

    return {"self_test": self_test}
