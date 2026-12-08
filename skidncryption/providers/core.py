"""Providers built on the mainstream, always-installable packages."""

from __future__ import annotations

import base64
import hashlib
import os

from ..registry import MAY_INVENT, MAY_SEAL, provider

PBKDF2_ITER = 200_000


def _kdf(password: bytes, salt: bytes = b"skidncryption-salt", n: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password or b"skidncryption", salt, PBKDF2_ITER, n)


# --------------------------------------------------------------------------
# cryptography -- reference implementation for everything else
# --------------------------------------------------------------------------
@provider("cryptography", "cryptography", "symmetric", [MAY_INVENT])
def _cryptography():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.fernet import Fernet

    def self_test() -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF

        key = Ed25519PrivateKey.generate()
        sig = key.sign(b"skidncryption")
        key.public_key().verify(sig, b"skidncryption")
        hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"ctx").derive(key.private_bytes_raw())
        return f"ed25519 sign/verify ok, hkdf={hk[:6].hex()}, fernet={len(Fernet.generate_key())}B key"

    def encrypt(pt: bytes, km=None) -> bytes:
        key = km or AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, pt, b"skidncryption")
        return b"CRY1" + len(key).to_bytes(1, "big") + nonce + ct

    def decrypt(blob: bytes, km=None) -> bytes:
        if not blob.startswith(b"CRY1"):
            raise ValueError("not a cryptography blob")
        size = blob[4]
        key = km or b"\x00" * size
        nonce, ct = blob[5:17], blob[17:]
        return AESGCM(key).decrypt(nonce, ct, b"skidncryption")

    return {"self_test": self_test, "encrypt": encrypt, "decrypt": decrypt}

# --------------------------------------------------------------------------
# PyCryptodome
# --------------------------------------------------------------------------
@provider("pycryptodome", "pycryptodome", "symmetric", [MAY_INVENT], module="Crypto")
def _pycryptodome():
    from Crypto.Cipher import AES

    def self_test() -> str:
        from Crypto.Protocol.KDF import scrypt

        dk = scrypt(b"password", b"salt" * 4, 32, N=2**14, r=8, p=1)
        c = AES.new(os.urandom(32), AES.MODE_GCM)
        ct, tag = c.encrypt_and_digest(b"pycryptodome")
        return f"AES-GCM ok, scrypt={dk[:6].hex()}, tag={tag[:6].hex()}"

    def encrypt(pt: bytes, km=None) -> bytes:
        key = km or os.urandom(32)
        c = AES.new(key, AES.MODE_GCM)
        ct, tag = c.encrypt_and_digest(pt)
        return b"PCD1" + c.nonce + tag + ct

    def decrypt(blob: bytes, km=None) -> bytes:
        if not blob.startswith(b"PCD1"):
            raise ValueError("not a pycryptodome blob")
        nonce, tag, ct = blob[4:20], blob[20:36], blob[36:]
        c = AES.new(km or b"\x00" * 32, AES.MODE_GCM, nonce=nonce)
        return c.decrypt_and_verify(ct, tag)

    return {"self_test": self_test, "encrypt": encrypt, "decrypt": decrypt}


# --------------------------------------------------------------------------
# PyNaCl (libsodium)
# --------------------------------------------------------------------------
@provider("pynacl", "pynacl", "symmetric", [MAY_INVENT], module="nacl")
def _pynacl():
    from nacl import secret, utils

    def self_test() -> str:
        from nacl import pwhash

        k = utils.random(secret.SecretBox.KEY_SIZE)
        box = secret.SecretBox(k)
        ct = box.encrypt(b"libsodium")
        assert box.decrypt(ct) == b"libsodium"
        h = pwhash.argon2id.str(b"pw", opslimit=2, memlimit=64 * 1024)
        assert pwhash.argon2id.verify(h, b"pw")
        return f"SecretBox ok, argon2id hash={h[:24].decode()}..."

    def encrypt(pt: bytes, km=None) -> bytes:
        key = km or utils.random(secret.SecretBox.KEY_SIZE)
        return b"NAC1" + secret.SecretBox(key).encrypt(pt)

    def decrypt(blob: bytes, km=None) -> bytes:
        if not blob.startswith(b"NAC1"):
            raise ValueError("not a pynacl blob")
        return secret.SecretBox(km or b"\x00" * 32).decrypt(blob[4:])

    return {"self_test": self_test, "encrypt": encrypt, "decrypt": decrypt}


# --------------------------------------------------------------------------
# itsdangerous -- signing, not encryption
# --------------------------------------------------------------------------
@provider("itsdangerous", "itsdangerous", "tokens", ["signs_only"])
def _itsdangerous():
    from itsdangerous import URLSafeTimedSerializer

    def self_test() -> str:
        s = URLSafeTimedSerializer("skidncryption-secret", salt="demo")
        tok = s.dumps({"user": 42})
        back = s.loads(tok, max_age=60)
        assert back == {"user": 42}
        return f"signed token={tok[:20]}... verified payload={back}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# rsa
# --------------------------------------------------------------------------
@provider("rsa", "rsa", "public-key", [MAY_SEAL])
def _rsa():
    def self_test() -> str:
        import rsa

        pub, priv = rsa.newkeys(1024)
        ct = rsa.encrypt(b"rsa package", pub)
        assert rsa.decrypt(ct, priv) == b"rsa package"
        sig = rsa.sign(b"signed", priv, "SHA-256")
        assert rsa.verify(b"signed", sig, pub) == "SHA-256"
        return f"PKCS#1v1.5 encrypt + SHA-256 sign ok ({pub.n.bit_length()} bit)"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# bcrypt / argon2-cffi / passlib -- passwords
# --------------------------------------------------------------------------
@provider("bcrypt", "bcrypt", "password", ["password_hash"])
def _bcrypt():
    import bcrypt as b

    def self_test() -> str:
        h = b.hashpw(b"hunter2", b.gensalt(rounds=4))
        assert b.checkpw(b"hunter2", h) and not b.checkpw(b"wrong", h)
        return f"bcrypt hash={h[:29].decode()}... verify ok"

    return {"self_test": self_test}


@provider("argon2-cffi", "argon2-cffi", "password", ["password_hash"], module="argon2")
def _argon2():
    from argon2 import PasswordHasher
    from argon2.low_level import Type, hash_secret_raw

    def self_test() -> str:
        ph = PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)
        h = ph.hash("hunter2")
        assert ph.verify(h, "hunter2")
        raw = hash_secret_raw(b"pw", b"somesalt" * 2, time_cost=1, memory_cost=8192, parallelism=1, hash_len=32, type=Type.ID)
        return f"argon2id hash={h[:28]}... raw={raw[:6].hex()}"

    return {"self_test": self_test}


@provider("passlib", "passlib", "password", ["password_hash"])
def _passlib():
    def self_test() -> str:
        from passlib.context import CryptContext

        ctx = CryptContext(schemes=["pbkdf2_sha256", "sha256_crypt"], deprecated="auto")
        h = ctx.hash("hunter2", scheme="pbkdf2_sha256", rounds=5000)
        assert ctx.verify("hunter2", h) and ctx.identify(h) == "pbkdf2_sha256"
        return f"ctx={ctx.identify(h)} hash={h[:32]}..."

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# ecdsa (pure python)
# --------------------------------------------------------------------------
@provider("ecdsa", "ecdsa", "signatures", ["signs_only"])
def _ecdsa():
    def self_test() -> str:
        from ecdsa import NIST256p, SigningKey

        sk = SigningKey.generate(curve=NIST256p)
        sig = sk.sign(b"skidncryption")
        assert sk.get_verifying_key().verify(sig, b"skidncryption")
        return f"NIST256p sign/verify ok, sig={len(sig)}B, pub={sk.get_verifying_key().to_string()[:8].hex()}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# oscrypto -- OS-backed crypto layer
# --------------------------------------------------------------------------
@provider("oscrypto", "oscrypto", "public-key", ["signs_only"])
def _oscrypto():
    def self_test() -> str:
        import warnings

        warnings.filterwarnings("ignore")
        from oscrypto import asymmetric

        pub, priv = asymmetric.generate_pair("rsa", bit_size=1024)
        data = b"oscrypto"
        sig = asymmetric.rsa_pkcs1v15_sign(priv, data, "sha256")
        asymmetric.rsa_pkcs1v15_verify(pub, sig, data, "sha256")
        return f"rsa_pkcs1v15 sign/verify ok, lib={asymmetric.backend if hasattr(asymmetric,'backend') else 'os'}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# pyasn1 / pyasn1-modules / asn1crypto -- the parsing layer
# --------------------------------------------------------------------------
@provider("pyasn1", "pyasn1", "asn1", ["parses"])
def _pyasn1():
    def self_test() -> str:
        from pyasn1.codec.der.decoder import decode
        from pyasn1.codec.der.encoder import encode
        from pyasn1.type import univ

        obj = univ.Sequence()
        obj.setComponentByPosition(0, univ.Integer(65537))
        obj.setComponentByPosition(1, univ.OctetString(b"\xde\xad\xbe\xef"))
        der = encode(obj)
        assert decode(der)[0][0] == 65537
        return f"DER round-trip {len(der)}B: {der.hex()}"

    return {"self_test": self_test}


@provider("pyasn1-modules", "pyasn1-modules", "asn1", ["parses"], module="pyasn1_modules")
def _pyasn1_modules():
    def self_test() -> str:
        from pyasn1_modules import rfc5280, rfc5652

        names = sorted(n for n in dir(rfc5280) if n in {"Certificate", "TBSCertificate", "Name", "Extension"})
        return f"loaded rfc5280 ({', '.join(names)}) + rfc5652 (CMS)"

    return {"self_test": self_test}


@provider("asn1crypto", "asn1crypto", "asn1", ["parses"])
def _asn1crypto():
    def self_test() -> str:
        from asn1crypto import algos, keys

        alg = algos.DigestAlgorithm({"algorithm": "sha256"})
        der = alg.dump()
        back = algos.DigestAlgorithm.load(der)
        return f"DER {der.hex()} -> {back['algorithm'].native}; keys module has {len(dir(keys))} helpers"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# pyOpenSSL
# --------------------------------------------------------------------------
@provider("pyopenssl", "pyopenssl", "tls", ["signs_only"], module="OpenSSL")
def _pyopenssl():
    def self_test() -> str:
        import OpenSSL
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from OpenSSL import crypto

        pyca = ec.generate_private_key(ec.SECP256R1())
        key = crypto.PKey.from_cryptography_key(pyca)   # the modern path
        back = key.to_cryptography_key()
        sig = back.sign(b"pyopenssl", ec.ECDSA(hashes.SHA256()))
        back.public_key().verify(sig, b"pyopenssl", ec.ECDSA(hashes.SHA256()))
        rsa_key = crypto.PKey()
        rsa_key.generate_key(crypto.TYPE_RSA, 2048)
        return (
            f"PKey.from_cryptography_key ok (EC P-256, {key.bits()} bit, {len(sig)}B sig), "
            f"RSA-2048 ok, OpenSSL binding {OpenSSL.__version__}"
        )

    return {"self_test": self_test}
