"""Token (JOSE/JWT), transport, and FIDO2 providers."""

from __future__ import annotations

import json
import warnings

from ..registry import MAY_INVENT, MAY_SEAL, provider

_SECRET = b"skidncryption-demo-secret-32-bytes!"


# --------------------------------------------------------------------------
# PyJWT
# --------------------------------------------------------------------------
@provider("pyjwt", "pyjwt", "tokens", ["signs_only"], module="jwt")
def _pyjwt():
    import jwt as pyjwt

    def self_test() -> str:
        tok = pyjwt.encode({"sub": "alice", "scope": "demo"}, "secret", algorithm="HS256")
        claims = pyjwt.decode(tok, "secret", algorithms=["HS256"])
        assert claims["sub"] == "alice"
        return f"HS256 jwt={tok[:24]}... sub={claims['sub']}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# joserfc -- the modern JOSE implementation
# --------------------------------------------------------------------------
@provider("joserfc", "joserfc", "tokens", ["signs_only"])
def _joserfc():
    from joserfc import jwe, jws
    from joserfc.jwk import OctKey

    def self_test() -> str:
        key = OctKey.import_key(_SECRET)
        tok = jws.serialize_compact({"alg": "HS256"}, b"joserfc", key)
        got = jws.deserialize_compact(tok, key)
        assert got.payload == b"joserfc"
        enc = OctKey.generate_key(256)
        sealed = jwe.encrypt_compact({"alg": "A256KW", "enc": "A256GCM"}, b"secret", enc)
        opened = jwe.decrypt_compact(sealed, enc)
        assert opened.plaintext == b"secret"
        return f"JWS ok ({tok[:16]}...), JWE ok ({len(sealed)}B)"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# jwcrypto
# --------------------------------------------------------------------------
@provider("jwcrypto", "jwcrypto", "tokens", ["signs_only"])
def _jwcrypto():
    def self_test() -> str:
        from jwcrypto import jwe, jwk, jws

        key = jwk.JWK.generate(kty="oct", size=256)
        msg = b"jwcrypto"
        signed = jws.JWS(msg)
        signed.add_signature(key, alg="HS256", protected=json.dumps({"alg": "HS256"}))
        blob = signed.serialize(compact=True)
        ver = jws.JWS()
        ver.deserialize(blob, key=key)
        assert ver.payload == msg
        sealed = jwe.JWE(msg, recipient=key, protected={"alg": "A256KW", "enc": "A256GCM"})
        ser = sealed.serialize(compact=True)
        d = jwe.JWE()
        d.deserialize(ser, key=key)
        assert d.payload == msg
        return f"JWS ok ({blob[:16]}...), JWE ok ({len(ser)}B), ML-DSA registered={_has_mldsa()}"

    def _has_mldsa() -> bool:
        try:
            from jwcrypto.jwa import JWA

            return "ML-DSA-65" in getattr(JWA, "algorithms_registry", {}) or "ML-DSA" in str(JWA.registry.keys())
        except Exception:
            return False

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# python-jose
# --------------------------------------------------------------------------
@provider("python-jose", "python-jose", "tokens", ["signs_only"], module="jose")
def _python_jose():
    def self_test() -> str:
        from jose import jwt as jose_jwt

        tok = jose_jwt.encode({"sub": "bob"}, "secret", algorithm="HS256")
        claims = jose_jwt.decode(tok, "secret", algorithms=["HS256"])
        return f"HS256 ok, claims={claims}, token={tok[:20]}..."

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# Authlib -- OAuth/OIDC, JOSE under the hood
# --------------------------------------------------------------------------
@provider("authlib", "authlib", "tokens", ["signs_only"])
def _authlib():
    def self_test() -> str:
        warnings.filterwarnings("ignore")
        from authlib.jose import JsonWebToken

        key = {"kty": "oct", "k": "c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nLWFiY2RlZmdo"}
        jwt = JsonWebToken(["HS256"])
        tok = jwt.encode({"alg": "HS256"}, {"sub": "carol"}, key)
        claims = jwt.decode(tok, key)
        assert claims["sub"] == "carol"
        return f"OAuth/JOSE stack ok, token={str(tok)[:20]}... sub={claims['sub']}"

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# paramiko / asyncssh -- transport encryption
# --------------------------------------------------------------------------
@provider("paramiko", "paramiko", "transport", ["signs_only"])
def _paramiko():
    def self_test() -> str:
        import paramiko

        rsa_key = paramiko.RSAKey.generate(1024)
        sig = rsa_key.sign_ssh_data(b"paramiko-demo")
        blob = sig.asbytes() if hasattr(sig, "asbytes") else bytes(sig)
        kex = [k for k in paramiko.Transport._preferred_kex if "curve" in k or "mlkem" in k]
        return f"ssh-rsa {rsa_key.get_bits()} bit key, signature blob {len(blob)}B, kex preferred={kex[:2]}"

    return {"self_test": self_test}


@provider("asyncssh", "asyncssh", "transport", ["signs_only"])
def _asyncssh():
    def self_test() -> str:
        import asyncssh

        key = asyncssh.generate_private_key("ssh-ed25519")
        exported = key.export_private_key()
        reimported = asyncssh.import_private_key(exported)
        assert reimported.get_fingerprint() == key.get_fingerprint()
        from asyncssh.kex import get_default_kex_algs

        kex = [
            a.decode() if isinstance(a, bytes) else a
            for a in get_default_kex_algs()
            if b"mlkem" in (a if isinstance(a, bytes) else a.encode())
        ]
        return (
            f"ed25519 keypair export/import ok, fp={key.get_fingerprint()[:26]}..., "
            f"ML-KEM kex={kex}"
        )

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# OpenPGP
# --------------------------------------------------------------------------
@provider("python-gnupg", "python-gnupg", "openpgp", [MAY_SEAL], module="gnupg")
def _python_gnupg():
    def self_test() -> str:
        import shutil

        gpg = shutil.which("gpg")
        gpghome = "gpg not found on PATH"
        try:
            import gnupg
            from pathlib import Path

            home = Path.home() / ".skidncryption-gnupg-demo"
            home.mkdir(exist_ok=True)
            home.chmod(0o700)
            g = gnupg.GPG(gnupghome=str(home))
            have = g.list_keys(secret=True)
            if not have:
                gpg = f"{gpg} (no keyring yet; app can generate one)"
            return f"GPG wrapper ok, binary={gpg}, secret keys={len(have)}"
        except Exception as exc:
            raise RuntimeError(f"gpg unavailable: {gpghome}") from exc

    return {"self_test": self_test}


# --------------------------------------------------------------------------
# FIDO2 / WebAuthn
# --------------------------------------------------------------------------
@provider("webauthn", "webauthn", "webauthn", ["signs_only"])
def _webauthn():
    def self_test() -> str:
        import webauthn
        from webauthn.helpers import base64url_to_bytes, bytes_to_base64url

        rp_id, origin = "example.org", "https://example.org"
        reg = webauthn.generate_registration_options(
            rp_id=rp_id, rp_name="skidncryption", user_id=b"user-1", user_name="alice"
        )
        opts = webauthn.options_to_json(reg)
        assert "challenge" in json.loads(opts)
        b64 = bytes_to_base64url(b"\x01\x02\x03")
        assert base64url_to_bytes(b64) == b"\x01\x02\x03"
        return f"registration options generated ({len(opts)}B json), challenge b64url ok"

    return {"self_test": self_test}


@provider("fido2", "fido2", "webauthn", ["signs_only"])
def _fido2():
    def self_test() -> str:
        from fido2.server import Fido2Server
        from fido2.utils import websafe_decode, websafe_encode

        server = Fido2Server({"id": "example.org", "name": "skidncryption"})
        reg, state = server.register_begin(
            {"id": b"user-1", "name": "alice"}, user_verification=None
        )
        chal = reg["publicKey"]["challenge"]
        assert websafe_decode(websafe_encode(b"abc")) == b"abc"
        return f"Fido2Server ok, rp=example.org, challenge={len(chal)}B"
    return {"self_test": self_test}


# --------------------------------------------------------------------------
# Google Tink
# --------------------------------------------------------------------------
@provider("tink", "tink", "tokens", [MAY_INVENT])
def _tink():
    import tink
    from tink import aead

    def prepare() -> None:
        aead.register()

    def self_test() -> str:
        handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)
        prim = handle.primitive(aead.Aead)
        ct = prim.encrypt(b"tink", b"aad")
        assert prim.decrypt(ct, b"aad") == b"tink"
        return f"keyset AES256-GCM ok, ciphertext={len(ct)}B, keyset={len(tink.BinaryKeysetWriter and b'')}"

    def encrypt(pt: bytes, km=None) -> bytes:
        handle = tink.new_keyset_handle(aead.aead_key_templates.AES256_GCM)
        return b"TNK1" + handle.primitive(aead.Aead).encrypt(pt, b"skidncryption")

    return {"self_test": self_test, "encrypt": encrypt, "prepare": prepare}
