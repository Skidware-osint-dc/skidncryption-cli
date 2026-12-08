"""Tests: registry integrity, per-provider self-tests, pipeline, dashboard."""

from __future__ import annotations

import json
import urllib.request

import pytest

from skidncryption import REGISTRY, self_test_all
from skidncryption.pipeline import (
    layered_roundtrip,
    sign_and_verify,
    tamper_demo,
)

EXPECTED = {
    "argon2-cffi", "asn1crypto", "asyncssh", "authlib", "bcrypt", "coincurve",
    "cryptography", "ecdsa", "eth-keys", "fido2", "itsdangerous", "joserfc",
    "jwcrypto", "libnacl", "oscrypto", "paramiko", "passlib", "pgpy", "py-ecc",
    "pyasn1", "pyasn1-modules", "pycryptodome", "pyhpke", "pyjwt", "pynacl",
    "pyopenssl", "pysodium", "python-gnupg", "python-jose", "rsa",
    "secretsharing", "tink", "webauthn",
}


@pytest.fixture(scope="module", autouse=True)
def _loaded():
    REGISTRY.load_all()


def test_registry_covers_the_list():
    names = {p.name for p in REGISTRY.all()}
    assert EXPECTED <= names, f"missing providers: {EXPECTED - names}"
    assert len(names) >= 33


def test_provider_contract_is_uniform():
    for p in REGISTRY.all():
        assert p.name and p.package and p.category
        assert isinstance(p.capabilities, list)
        assert hasattr(p, "self_test")


def test_every_installed_provider_passes_self_test():
    results = self_test_all()
    hard_failures = {k: v for k, v in results.items() if v.startswith("FAILED")}
    assert not hard_failures, hard_failures
    assert sum(1 for v in results.values() if not v.startswith(("missing", "FAILED"))) >= 30


def test_pipeline_roundtrip():
    run = layered_roundtrip(b"attack at dawn")
    assert run.ok
    assert run.final != b"attack at dawn"
    assert len(run.layers) >= 3


def test_pipeline_rejects_tamper():
    for row in tamper_demo():
        assert "rejected" in row["result"], row


def test_signing_providers_verify_and_reject_forgeries():
    results = sign_and_verify(b"payload")
    assert results
    for name, info in results.items():
        assert info["verified"] is True, name
        assert info["forged_rejected"] is True, name


def test_dashboard_endpoints():
    from http.server import ThreadingHTTPServer
    import threading

    from skidncryption.dashboard import make_handler

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(REGISTRY))
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        for path, check in (
            ("/api/providers", lambda d: d["total"] >= 33),
            ("/api/selftest", lambda d: isinstance(d, list) and len(d) >= 33),
            ("/api/pipeline", lambda d: d["pipeline"]["plaintext_size"] > 0),
        ):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=30) as fh:
                data = json.load(fh)
            assert check(data), path
    finally:
        httpd.shutdown()


def test_compat_shims_are_idempotent():
    from skidncryption import _compat

    _compat.install_imghdr_shim()
    _compat.install_long_shim()
    first = _compat.install_sodium_preload()
    second = _compat.install_sodium_preload()
    assert first[0] == second[0]


# ---------------------------------------------------------------- file crypto
def test_filecrypt_hybrid_roundtrip(tmp_path):
    from skidncryption import filecrypt

    src = tmp_path / "note.txt"
    src.write_text("the eagle lands at midnight\n" * 50)
    priv, pub = filecrypt.generate_keypair(tmp_path, "alice")
    sealed = filecrypt.seal(src, public_key_path=pub)
    info = filecrypt.inspect_sealed(sealed)
    assert info["mode"] == "hybrid"
    assert info["quantum"] == "vulnerable"
    out = filecrypt.open_sealed(sealed, tmp_path / "out.txt", private_key_path=priv)
    assert out.read_text() == src.read_text()


def test_filecrypt_passphrase_roundtrip_and_rejection(tmp_path):
    from skidncryption import filecrypt

    src = tmp_path / "s.txt"
    src.write_text("passphrase protected")
    sealed = filecrypt.seal(src, passphrase="correct horse battery staple")
    assert filecrypt.inspect_sealed(sealed)["mode"] == "passphrase"
    with pytest.raises(filecrypt.FileCryptError):
        filecrypt.open_sealed(sealed, tmp_path / "bad", passphrase="wrong")
    out = filecrypt.open_sealed(sealed, tmp_path / "ok", passphrase="correct horse battery staple")
    assert out.read_text() == "passphrase protected"


def test_filecrypt_tamper_is_rejected(tmp_path):
    from skidncryption import filecrypt

    src = tmp_path / "t.bin"
    src.write_bytes(b"x" * 5000)
    priv, pub = filecrypt.generate_keypair(tmp_path, "k")
    sealed = filecrypt.seal(src, public_key_path=pub)
    data = bytearray(sealed.read_bytes())
    data[-4] ^= 0xFF
    bad = tmp_path / "bad.skid"
    bad.write_bytes(bytes(data))
    with pytest.raises(filecrypt.FileCryptError):
        filecrypt.open_sealed(bad, tmp_path / "out", private_key_path=priv)


def test_filecrypt_post_quantum_roundtrip(tmp_path):
    from skidncryption import filecrypt

    src = tmp_path / "pq.bin"
    src.write_bytes(b"quantum payload" * 1000)
    priv, pub = filecrypt.generate_keypair(tmp_path, "pq", pq=True)
    sealed = filecrypt.seal(src, public_key_path=pub, pq=True)
    info = filecrypt.inspect_sealed(sealed)
    assert info["mode"] == "post-quantum"
    assert info["quantum"] == "resistant"
    assert "ML-KEM" in str(info["algorithm"])
    out = filecrypt.open_sealed(sealed, tmp_path / "pq.out", private_key_path=priv)
    assert out.read_bytes() == src.read_bytes()


def test_filecrypt_key_type_mismatch_is_explained(tmp_path):
    from skidncryption import filecrypt

    src = tmp_path / "m.txt"
    src.write_text("mismatch")
    x_priv, x_pub = filecrypt.generate_keypair(tmp_path, "x")
    pq_priv, pq_pub = filecrypt.generate_keypair(tmp_path, "pq", pq=True)
    pq_file = filecrypt.seal(src, tmp_path / "a.skid", public_key_path=pq_pub, pq=True)
    with pytest.raises(filecrypt.FileCryptError):
        filecrypt.open_sealed(pq_file, tmp_path / "o1", private_key_path=x_priv)
    x_file = filecrypt.seal(src, tmp_path / "b.skid", public_key_path=x_pub)
    with pytest.raises(filecrypt.FileCryptError):
        filecrypt.open_sealed(x_file, tmp_path / "o2", private_key_path=pq_priv)


# ------------------------------------------------------------ crypto agility
def test_agility_scan_flags_vulnerable_and_safe(tmp_path):
    from skidncryption import agility

    (tmp_path / "bad.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "from hashlib import sha1\ndigest = sha1(b'x')\n"
    )
    (tmp_path / "good.py").write_text(
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "aes = AESGCM(key)\n"
    )
    # strings/comments must not count as usage
    (tmp_path / "docs.py").write_text('"""We used to call rsa.generate_key()."""\n# ECDSA gone\nx = 1\n')
    report = agility.scan_tree(tmp_path)
    prims = report.by_primitive()
    # import line + call line both match, so counts are per-hit
    assert prims.get("rsa") == 1
    assert prims.get("sha1") == 2
    assert prims.get("aesgcm") == 2
    assert "docs.py" not in {f.path for f in report.findings}
    assert 0 <= report.posture_score <= 100


def test_agility_provider_readiness_and_recommendations(tmp_path):
    from skidncryption import agility

    (tmp_path / "m.py").write_text("import rsa\n")
    report = agility.scan_tree(tmp_path)
    rows = agility.provider_readiness(REGISTRY)
    statuses = {r["provider"]: r["status"] for r in rows}
    assert len(rows) == len(REGISTRY.all())
    assert "quantum-vulnerable" in statuses.values()
    # cryptography ships ML-KEM/ML-DSA on modern versions
    pq_providers = {r["provider"] for r in rows if r["status"] == "post-quantum"}
    assert "cryptography" in pq_providers
    recs = agility.recommendations(report, rows)
    assert any("ML-KEM" in r for r in recs)


def test_agility_cli_json_and_badge(tmp_path, capsys):
    from skidncryption.cli import main

    (tmp_path / "m.py").write_text("import rsa\n")
    assert main(["agility", str(tmp_path), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scan"]["posture_score"] <= 100
    assert "recommendations" in payload

    badge = tmp_path / "badge.svg"
    assert main(["badge", str(tmp_path), "--out", str(badge)]) == 0
    assert "<svg" in badge.read_text()
