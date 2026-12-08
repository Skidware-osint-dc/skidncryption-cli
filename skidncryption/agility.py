"""Crypto-agility check: will this stack survive a quantum computer?

Two different jobs, kept separate:

1. **Static analysis** of *your* source tree -- walk ``.py`` files, match against a
   registry of quantum-vulnerable primitives (RSA, classic DH, ECDSA, ECDH,
   Ed25519/X25519, DSA, non-AEAD cipher modes) and report file:line hits with the
   algorithm and why it is exposed.
2. **Provider readiness** -- for the installed crypto packages, check whether the
   *code they ship* can reach a post-quantum algorithm (ML-KEM / ML-DSA /
   SLH-DSA) by introspecting their APIs, not by guessing.

The two are reported separately because they answer different questions:
"is my app using quantum-vulnerable crypto" vs "if I adopt this library, can it
give me post-quantum crypto today".
"""

from __future__ import annotations

import io
import re
import tokenize
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional

# --------------------------------------------------------------------------
# the vulnerability registry
# --------------------------------------------------------------------------
@dataclass
class Primitive:
    key: str
    label: str
    quantum: str          # "broken" | "weakened" | "safe"
    reason: str
    patterns: List[str]   # regexes matched against source lines
    replacement: str


PRIMITIVES: List[Primitive] = [
    Primitive("rsa", "RSA (encrypt/sign)", "broken",
              "Shor's algorithm factors the modulus", [r"\bRSA\w*Key\b", r"\brsa\.", r"\bgenerate_key\(.*TYPE_RSA"],
              "ML-KEM (encryption) / ML-DSA (signatures)"),
    Primitive("ecdsa", "ECDSA", "broken",
              "Shor's algorithm solves the discrete log on the curve",
              [r"\becdsa\b", r"\bECDSA\(", r"\bsign_ssh_data\b"],
              "ML-DSA-65 / SLH-DSA"),
    Primitive("ecdh", "ECDH / EC key agreement", "broken",
              "Same discrete-log break; harvested traffic becomes readable",
              [r"\becdh\b", r"\bECDH\(", r"\bexchange\(\s*recipient"],
              "ML-KEM-768, or X25519MLKEM768 hybrid"),
    Primitive("x25519", "X25519", "broken",
              "Discrete log on Curve25519 falls to Shor",
              [r"\bx25519\b"], "ML-KEM-768 / X25519MLKEM768"),
    Primitive("ed25519", "Ed25519", "broken",
              "Discrete-log signature scheme, broken by Shor",
              [r"\bed25519\b", r"\bEd25519\w*Key\b"], "ML-DSA-65 / SLH-DSA"),
    Primitive("ec", "Elliptic-curve crypto (NIST P-curves)", "broken",
              "Shor's algorithm",
              [r"\bSECP(256|384|521)R1\b", r"\bTYPE_EC\b"], "ML-KEM-768 / ML-DSA-65"),
    Primitive("dsa", "DSA", "broken",
              "Discrete-log signature scheme",
              [r"\bDSA\w*Key\b", r"\bDSAParameterNumbers\b"], "ML-DSA-65"),
    Primitive("dh", "Finite-field Diffie-Hellman", "broken",
              "Shor's algorithm",
              [r"\bDHParameterNumbers\b", r"\bdh\.generate_parameters\b"], "ML-KEM-768"),
    Primitive("secp256k1", "secp256k1", "broken",
              "Curve discrete log; also the curve behind most chain cryptography",
              [r"\bcoincurve\b", r"\bsecp256k1\b", r"\beth_keys\b"], "ML-DSA-65"),
    Primitive("cbc", "AES-CBC without a MAC", "weakened",
              "Not quantum-broken, but no integrity: padding oracles and bit-flipping",
              [r"\bMODE_CBC\b", r"\bCipher\(algorithms\.AES\(.*\), modes\.CBC\b"], "AES-GCM / ChaCha20-Poly1305"),
    Primitive("des", "3DES / DES", "weakened",
              "64-bit block, 112-bit effective key: birthday-bound after ~32 GB",
              [r"\bDES3?\b", r"\bTripleDES\b"], "AES-256-GCM"),
    Primitive("rc4", "RC4", "broken", "Statistically biased keystream; prohibited by RFC 7465",
              [r"\bARC4\b", r"\bRC4\b"], "ChaCha20-Poly1305"),
    Primitive("md5", "MD5", "broken", "Practical collisions since 2004",
              [r"\bmd5\b"], "SHA-256 / SHA-3"),
    Primitive("sha1", "SHA-1", "broken", "Chosen-prefix collisions (SHAttered, 2017)",
              [r"\bsha1\b", r"\bSHA1\b"], "SHA-256 / SHA-3"),
    Primitive("pkcs1v15", "RSA PKCS#1 v1.5 padding", "broken",
              "Bleichenbacher-style oracles; being retired alongside RSA",
              [r"\bPKCS1v15\b", r"\bRSA1_5\b"], "RSA-OAEP (short term), ML-KEM (long term)"),
    Primitive("mlkem", "ML-KEM (FIPS 203)", "safe",
              "Lattice KEM; NIST post-quantum standard", [r"\bML[-_]?KEM\b", r"\bmlkem\b"], "-"),
    Primitive("mldsa", "ML-DSA (FIPS 204)", "safe",
              "Lattice signature; NIST post-quantum standard", [r"\bML[-_]?DSA\b"], "-"),
    Primitive("slhdsa", "SLH-DSA (FIPS 205)", "safe",
              "Hash-based signature; conservative post-quantum backstop", [r"\bSLH[-_]?DSA\b"], "-"),
    Primitive("aesgcm", "AES-GCM", "safe",
              "Symmetric; Grover only halves the effective key length", [r"\bAESGCM\b", r"\bMODE_GCM\b"], "-"),
    Primitive("chacha", "ChaCha20-Poly1305", "safe",
              "Symmetric AEAD; quantum-resistant at 256-bit keys", [r"\bChaCha20Poly1305\b"], "-"),
    Primitive("argon2", "Argon2id", "safe", "Memory-hard password hashing; unaffected",
              [r"\bargon2\b", r"\bPasswordHasher\b"], "-"),
]

BY_KEY = {p.key: p for p in PRIMITIVES}
_COMPILED = [(p, [re.compile(pat) for pat in p.patterns]) for p in PRIMITIVES]

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "build", "dist",
             ".mypy_cache", ".pytest_cache", "site-packages", ".tox", ".ruff_cache"}


# --------------------------------------------------------------------------
# static analysis of a source tree
# --------------------------------------------------------------------------
@dataclass
class Finding:
    path: str
    line: int
    primitive: str
    label: str
    quantum: str
    reason: str
    replacement: str
    snippet: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "path": self.path, "line": self.line, "primitive": self.primitive,
            "label": self.label, "quantum": self.quantum, "reason": self.reason,
            "replacement": self.replacement, "snippet": self.snippet,
        }


@dataclass
class ScanReport:
    root: str
    files_scanned: int = 0
    findings: List[Finding] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)

    # ---- derived views ---------------------------------------------------
    @property
    def vulnerable(self) -> List[Finding]:
        return [f for f in self.findings if f.quantum in {"broken", "weakened"}]

    @property
    def safe(self) -> List[Finding]:
        return [f for f in self.findings if f.quantum == "safe"]

    def by_primitive(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in self.findings:
            counts[f.primitive] = counts.get(f.primitive, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    @property
    def posture_score(self) -> int:
        """0-100, ratio of quantum-safe to quantum-safe+vulnerable *usages*.

        Counted per (file, primitive) pair so one algorithm imported once and used
        ten times is not penalised ten times.
        """
        usages = {(f.path, f.primitive) for f in self.vulnerable}
        safe = {(f.path, f.primitive) for f in self.safe}
        total = len(usages) + len(safe)
        if total == 0:
            return 100
        return max(0, min(100, round(100 * len(safe) / total)))

    def to_dict(self) -> Dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "posture_score": self.posture_score,
            "counts": self.by_primitive(),
            "findings": [f.to_dict() for f in self.findings],
            "skipped": self.skipped,
        }


def _iter_python_files(root: Path) -> Iterable[Path]:
    for path in root.rglob("*.py"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def _mask_strings_and_comments(source: str) -> str:
    """Blank out strings/comments *in place*, preserving offsets and punctuation.

    A naive token join inserts spaces around every token, which breaks regexes
    like ``\brsa\.``; masking keeps the original layout so line numbers and
    punctuation still match while docstring mentions stop counting as usage.
    """
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return source

    chars = list(source)
    for tok in tokens:
        if tok.type not in {tokenize.STRING, tokenize.COMMENT}:
            continue
        (srow, scol), (erow, ecol) = tok.start, tok.end
        for row in range(srow, erow + 1):
            line_start = sum(len(line) + 1 for line in source.splitlines()[: row - 1])
            line = source.splitlines()[row - 1] if row - 1 < len(source.splitlines()) else ""
            start = scol if row == srow else 0
            end = ecol if row == erow else len(line)
            for col in range(start, end):
                idx = line_start + col
                if idx < len(chars) and chars[idx] != "\n":
                    chars[idx] = " "
    return "".join(chars)


def scan_tree(root: str | Path, include_safe: bool = True) -> ScanReport:
    root = Path(root)
    report = ScanReport(root=str(root))
    if not root.exists():
        raise FileNotFoundError(root)
    for path in _iter_python_files(root):
        try:
            raw = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.skipped.append(f"{path}: {exc}")
            continue
        report.files_scanned += 1
        clean = _mask_strings_and_comments(raw)
        clean_lines = clean.splitlines()
        raw_lines = raw.splitlines()
        for lineno, (line_clean, line_raw) in enumerate(zip(clean_lines, raw_lines), 1):
            for prim, patterns in _COMPILED:
                if prim.quantum == "safe" and not include_safe:
                    continue
                if any(p.search(line_clean) for p in patterns):
                    report.findings.append(
                        Finding(
                            path=str(path.relative_to(root)),
                            line=lineno,
                            primitive=prim.key,
                            label=prim.label,
                            quantum=prim.quantum,
                            reason=prim.reason,
                            replacement=prim.replacement,
                            snippet=line_raw.strip()[:120],
                        )
                    )
    report.findings.sort(key=lambda f: (f.quantum != "broken", f.quantum != "weakened", f.path, f.line))
    return report


# --------------------------------------------------------------------------
# provider readiness (code ships PQ?)
# --------------------------------------------------------------------------
PQ_MARKERS = ("ML-KEM", "MLKEM", "ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "KYBER", "DILITHIUM", "SPHINCS")


def probe_post_quantum(module) -> List[str]:
    """Which PQ algorithms can this installed module actually reach?"""
    found: List[str] = []
    needles = {
        "ML-KEM": ("ml_kem", "MLKEM", "mlkem", "ML_KEM", "MlKem"),
        "ML-DSA": ("ml_dsa", "MLDSA", "mldsa", "ML_DSA", "MlDsa"),
        "SLH-DSA": ("slh_dsa", "SLHDSA", "slhdsa", "SLH_DSA", "SlhDsa"),
    }
    names = set(dir(module))
    text = " ".join(names)
    try:
        import pkgutil

        if hasattr(module, "__path__"):
            for _finder, sub, _ispkg in pkgutil.iter_modules(module.__path__):
                text += " " + sub
    except Exception:
        pass
    for alg, keys in needles.items():
        if any(k in text for k in keys):
            found.append(alg)
    # cryptography >= 48 exposes them under modules, e.g. .hazmat.primitives.asymmetric.mlkem
    for sub in ("hazmat.primitives.asymmetric", "hazmat.primitives.kem"):
        try:
            parts = sub.split(".")
            obj = module
            for part in parts:
                obj = getattr(obj, part)
            text2 = " ".join(dir(obj)).lower()
            if "ml" in text2 and ("kem" in text2 or "dsa" in text2):
                for alg, keys in needles.items():
                    if any(k.lower() in text2 for k in keys) and alg not in found:
                        found.append(alg)
        except Exception:
            continue
    return found


def provider_readiness(registry) -> List[Dict[str, object]]:
    import importlib

    rows: List[Dict[str, object]] = []
    for p in registry.all():
        module_name = p.module or p.name.replace("-", "_")
        status = "not-installed"
        algs: List[str] = []
        note = p.error[:80] if not p.available else ""
        if p.available:
            try:
                mod = importlib.import_module(module_name)
                algs = probe_post_quantum(mod)
                if algs:
                    status = "post-quantum"
                elif _uses_public_key(mod):
                    status = "quantum-vulnerable"
                elif _is_symmetric_only(mod):
                    status = "symmetric-safe"
                else:
                    status = "neutral"
            except Exception as exc:
                status = "unknown"
                note = f"{type(exc).__name__}: {exc}"
        rows.append({
            "provider": p.name,
            "category": p.category,
            "status": status,
            "pq_algorithms": algs,
            "note": note,
        })
    order = {
        "post-quantum": 0, "quantum-vulnerable": 1, "neutral": 2,
        "symmetric-safe": 3, "unknown": 4, "not-installed": 5,
    }
    return sorted(rows, key=lambda r: (order.get(r["status"], 9), r["provider"]))


def _module_surface(module) -> str:
    text = " ".join(dir(module))
    try:
        import pkgutil

        if hasattr(module, "__path__"):
            text += " " + " ".join(sub for _f, sub, _p in pkgutil.iter_modules(module.__path__))
    except Exception:
        pass
    return text.lower()


#: names that indicate a public-key scheme (the quantum-broken half of crypto)
_PK_MARKERS = ("rsa", "ecdsa", "ecdh", "ed25519", "x25519", "secp256k1", "curve25519",
               "dsa", "diffie", "pkey", "pubkey", "publickey", "signingkey", "verifyingkey",
               "certificate", "x509")

#: names that indicate symmetric / hashing work, which survives a quantum computer
_SYM_MARKERS = ("cipher", "aes", "chacha", "hmac", "hash", "sha256", "sha512", "blake2",
                "aead", "secretbox", "poly1305", "argon2", "bcrypt", "pbkdf2", "scrypt",
                "kdf", "password", "digest", "import_key")


def _uses_public_key(module) -> bool:
    surface = _module_surface(module)
    return any(k in surface for k in _PK_MARKERS)


def _is_symmetric_only(module) -> bool:
    surface = _module_surface(module)
    return any(k in surface for k in _SYM_MARKERS) and not _uses_public_key(module)


# --------------------------------------------------------------------------
# recommendations
# --------------------------------------------------------------------------
def recommendations(report: ScanReport, readiness: List[Dict[str, object]]) -> List[str]:
    recs: List[str] = []
    counts = report.by_primitive()
    if counts.get("rsa") or counts.get("ecdsa") or counts.get("ecdh") or counts.get("ec"):
        recs.append(
            "Public-key cryptography is the exposed part: RSA/ECDSA/ECDH are broken outright by Shor. "
            "Migrate key exchange to ML-KEM-768 (or the X25519MLKEM768 hybrid) and signatures to ML-DSA-65."
        )
    if counts.get("x25519") or counts.get("ed25519"):
        recs.append(
            "X25519/Ed25519 fall to Shor too. Keep them for compatibility, but add a PQ half "
            "(hybrid KEX now, ML-DSA signatures where verifiers support it)."
        )
    if counts.get("cbc"):
        recs.append(
            "AES-CBC without a MAC is not quantum-broken but is a padding-oracle magnet. "
            "Switch to AES-GCM or ChaCha20-Poly1305 -- one call gives you confidentiality + integrity."
        )
    if counts.get("sha1") or counts.get("md5"):
        recs.append("Replace MD5/SHA-1 with SHA-256/SHA-3; both are practically broken today, qubits not required.")
    if counts.get("pkcs1v15"):
        recs.append("RSA PKCS#1 v1.5 padding has oracle history (Bleichenbacher). Prefer RSA-OAEP, then ML-KEM.")
    pq_providers = [r["provider"] for r in readiness if r["status"] == "post-quantum"]
    if pq_providers:
        recs.append(
            f"PQ-capable code is already installed via: {', '.join(pq_providers)}. "
            "Wire ML-KEM (key establishment) and ML-DSA (signatures) from those into the "
            "paths that currently use RSA/ECDSA/X25519."
        )
    else:
        recs.append(
            "No installed provider ships PQ primitives. Upgrade cryptography>=48 (ML-KEM, ML-DSA) "
            "or pycryptodome (adds SLH-DSA)."
        )
    if not report.vulnerable:
        recs.append("Static scan found no quantum-vulnerable primitives -- keep it that way in CI.")
    recs.append(
        "Harvest-now-decrypt-later applies to anything already on the wire: rotate long-lived keys and "
        "re-encrypt archived data once PQ paths are available."
    )
    return recs
