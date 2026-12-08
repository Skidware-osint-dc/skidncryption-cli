<div align="center">

# skidncryption-cli

**Encrypt files to a public key. Scan your code for quantum exposure. Built on 33 encryption packages.**

[![PyPI](https://img.shields.io/badge/python-3.10%2B-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![Providers](https://img.shields.io/badge/providers-33-3ddc97)](skidncryption/providers/)
[![Self-tests](https://img.shields.io/badge/self--tests-33%2F33-3ddc97)](skidncryption/providers/)
[![Tests](https://img.shields.io/badge/tests-16%20passing-3ddc97)](tests/)
[![Post-quantum](https://img.shields.io/badge/ML--KEM--768-FIPS%20203-7aa2ff)](skidncryption/filecrypt.py)
[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

`age`-style file encryption &nbsp;·&nbsp; hybrid post-quantum mode &nbsp;·&nbsp; crypto-agility scanner &nbsp;·&nbsp; zero app dependencies

</div>

---

## Why

Three things are true at once in 2026:

1. **File encryption should be one command**, not a diagram of how X25519, HKDF and AES-GCM fit together.
2. **"Harvest now, decrypt later" is already happening** — anything you send over RSA or X25519 today is exposed to a future quantum computer.
3. **The Python ecosystem is fragmented** — 33 separate packages do overlapping crypto work, and almost nobody knows which of them can actually reach a post-quantum algorithm.

`skidncryption-cli` answers all three. It seals files with a format you can read off the wire, ships a **real ML-KEM-768 mode** (not a wrapper around someone's wrapper), and scans a source tree for quantum-vulnerable primitives while reporting which of your installed libraries can reach ML-KEM / ML-DSA / SLH-DSA.

## Install

```bash
git clone https://github.com/Skidware-osint-dc/skidncryption-cli
cd skidncryption-cli
pip install -e ".[all]"     # or: pip install -r requirements.txt
skid --help                 # also available as: python -m skidncryption
```

The app itself has **no required dependencies** — the 33 crypto libraries are optional extras. Anything missing shows up as `missing` with the real import error attached instead of crashing.

## Quick start

```bash
# 1. create a keypair (or add --pq for ML-KEM-768)
skid keygen --name alice

# 2. seal a file to that public key
skid seal secrets.tar.gz -k alice.pub

# 3. look at the header without decrypting
skid inspect secrets.tar.gz.skid

# 4. open it
skid open secrets.tar.gz.skid -k alice.key -o restored.tar.gz
```

```
sealed secrets.tar.gz -> secrets.tar.gz.skid
  mode: hybrid  alg: X25519+HKDF-SHA256  cipher: AES-256-GCM
  quantum: vulnerable  size: 279B (from 40B)
```

## Encrypted-file CLI

Streaming, authenticated, and honest about its own post-quantum status.

### Three modes

| Mode | Flag | Key material | Quantum status |
|---|---|---|---|
| **hybrid** | `-k recipient.pub` | X25519 + HKDF-SHA256 | ⚠️ broken by Shor → use `--pq` |
| **passphrase** | `-p '…'` | Argon2id (t=3, m=64 MiB, p=4) | ✅ symmetric, survives Grover |
| **post-quantum** | `-k bob.pub --pq` | **ML-KEM-768** (FIPS 203) + HKDF | ✅ lattice-based |

```bash
# post-quantum seal
skid keygen --name bob --pq
skid seal archive.bin -k bob.pub --pq

# passphrase mode (prompts if -p is omitted)
skid seal notes.md -p 'correct horse battery staple'
skid open notes.md.skid          # prompts for the passphrase
```

### Wire format (`SKD1`)

```
magic    4B  "SKD1"
version  1B  0x01
mode     1B  0x01 hybrid | 0x02 passphrase | 0x03 post-quantum
flags    1B  reserved
meta_len 4B  big-endian
meta     nB  {"alg","enc","nonce","kdf","recipient_fp",…}
enc_len  8B  big-endian
enc_key  nB  ephemeral X25519 pubkey | ML-KEM ciphertext | empty
body     ..  length-prefixed AES-256-GCM chunks (1 MiB), end marker
```

Every chunk carries its own GCM tag, so a corrupt chunk is caught **before** a 4 GB allocation — that exact bug bit an early draft, and `tests/test_skidncryption.py::test_filecrypt_tamper_is_rejected` now guards it.

### Verified properties

| Attack / mistake | Result |
|---|---|
| Wrong passphrase | `authentication failed: InvalidTag` |
| Wrong recipient key | `authentication failed: InvalidTag` |
| Single flipped byte | rejected (`InvalidTag`) |
| ML-KEM key on an X25519 file | `this file needs an X25519 private key, got an ML-KEM key` |
| 2 MB file through PQ mode | byte-identical round-trip |

## Crypto-agility check

Static analysis of *your* code plus runtime introspection of *installed* libraries — two different questions, reported separately.

```bash
skid agility .                    # human-readable
skid agility . --json             # CI-friendly
skid agility . --include-safe     # also list the quantum-safe primitives you use
skid badge . --out posture.svg    # shields-style SVG
```

```
== your code: quantum-vulnerable primitives ==
  skidncryption/filecrypt.py:102  X25519          [broken]  -> ML-KEM-768 / X25519MLKEM768
  skidncryption/pipeline.py:221   Ed25519         [broken]  -> ML-DSA-65 / SLH-DSA
  skidncryption/providers/core.py:283  ECDSA      [broken]  -> ML-DSA-65 / SLH-DSA

  scanned 15 files, 44 hits, posture score 41/100 (safe usages / all usages)

== installed providers: post-quantum readiness ==
  post-quantum        cryptography     symmetric     (ML-KEM, ML-DSA)
  post-quantum        jwcrypto         tokens        (ML-DSA)
  post-quantum        paramiko         transport     (ML-KEM)
  quantum-vulnerable  rsa              public-key
  quantum-vulnerable  coincurve        curves
  symmetric-safe      argon2-cffi      password
  symmetric-safe      bcrypt           password
  …
```

### How it decides

- **Strings and comments are masked before matching** (`tokenize`-based, offset-preserving) so a docstring saying *"we used to call `rsa.generate_key()`"* never registers as usage — while `rsa.` on a real line still matches.
- **Posture score** is the ratio of quantum-safe to total *usages*, counted per `(file, primitive)` pair so one import used ten times isn't penalised ten times.
- **Provider readiness** introspects each installed module's live namespace — `cryptography` reports ML-KEM/ML-DSA because `cryptography.hazmat.primitives.asymmetric.mlkem` actually exists in the installed version, not because a version string looked new enough.
- **Symmetric libraries are not called "vulnerable."** Argon2, bcrypt, AES-GCM and HMAC are labelled `symmetric-safe`: Grover only halves effective key length, which 256-bit keys absorb.

### What it looks for

| Quantum-broken (Shor) | Weakened / already broken | Quantum-safe |
|---|---|---|
| RSA, ECDSA, ECDH, X25519, Ed25519, DSA, finite-field DH, secp256k1, NIST P-curves | AES-CBC without a MAC, 3DES, RC4, MD5, SHA-1, RSA PKCS#1 v1.5 | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), AES-GCM, ChaCha20-Poly1305, Argon2id |

## The 33 providers

Every package is wrapped in one contract — `self_test()`, `encrypt()`, `decrypt()` — plus a capability tag so the app knows how it may be used.

<details>
<summary><b>Provider inventory &amp; capabilities</b></summary>

| capability | meaning | members |
|---|---|---|
| `may_invent_key` | symmetric AEAD, round-trips with a fresh key | cryptography, pycryptodome, pynacl, tink, pysodium, libnacl |
| `may_seal` | asymmetric — only the private-key holder can open | rsa, pyhpke, pgpy, python-gnupg |
| `signs_only` | proves integrity/provenance, hides nothing | pyjwt, joserfc, jwcrypto, itsdangerous, paramiko, asyncssh, ecdsa, coincurve, eth-keys, pyopenssl, oscrypto, authlib, python-jose, webauthn, fido2 |
| `password_hash` | one-way password storage | argon2-cffi, bcrypt, passlib |
| `parses` | ASN.1 / X.509 structure handling | asn1crypto, pyasn1, pyasn1-modules |
| `splits` | threshold secret sharing | secretsharing |

</details>

```bash
skid list         # inventory: loaded? version? category?
skid selftest     # prove every package actually works (33/33 here)
skid demo         # layered envelope + per-stage tamper rejection
skid report       # markdown inventory
skid serve        # http://localhost:8000 dashboard
```

### Layered envelope demo

`skid demo` stacks the AEAD providers the way a defense-in-depth design would, then unwinds in reverse:

```
plaintext 34B
  1. cryptography   AES-256-GCM                        34B ->  67B (+33)
  2. pyhpke         X25519 HPKE seal (RFC 9180)         69B -> 248B (+179)
  3. pynacl         XSalsa20-Poly1305 SecretBox        248B -> 292B (+44)
  4. pycryptodome   AES-256-GCM (independent impl)     292B -> 328B (+36)
  5. itsdangerous   HMAC-signed envelope               328B -> 691B (+363)
                                              round-trip OK

tamper detection: cryptography InvalidTag · pynacl CryptoError · pycryptodome ValueError
```

## Compatibility shims

Four packages in the set do not import on a modern interpreter without help. Each fix lives in `skidncryption/_compat.py`, is idempotent, and is reported in self-test output:

| Package | Problem | Shim |
|---|---|---|
| **PGPy** 0.6.0 | imports `imghdr`, removed in CPython 3.13 | stub module installed before import |
| **secretsharing** 0.2.6 | calls `long()` (Python 2) | `builtins.long = int` |
| **secretsharing** entropy | `bytes.encode('hex')` + reads `/dev/random`, which can block | `entropy.randint` **and** `polynomials.randint` rebound to `secrets.randbelow` |
| **pysodium / libnacl** | look libsodium up by soname, but wheels link it statically inside `nacl/_sodium.so` | stage a real `libsodium.so.23` in `~/.cache/skidncryption` and redirect `ctypes.util.find_library` |

`CRYPTOSUITE_LIBSODIUM=/path/to/libsodium.so` overrides the last one. **M2Crypto** is deliberately excluded — it needs SWIG plus OpenSSL headers at build time, so it is commented out in `requirements.txt` rather than silently failing.

## Architecture

```
skidncryption/
├── registry.py       Provider dataclass + lazy Registry (categories, capabilities)
├── providers/
│   ├── core.py       cryptography, pycryptodome, pynacl, itsdangerous, rsa, bcrypt,
│   │                 argon2-cffi, passlib, ecdsa, oscrypto, pyasn1(+modules),
│   │                 asn1crypto, pyopenssl
│   ├── tokens.py     pyjwt, joserfc, jwcrypto, python-jose, authlib, paramiko,
│   │                 asyncssh, python-gnupg, webauthn, fido2, tink
│   ├── curves.py     coincurve, eth-keys, py-ecc, pyhpke, secretsharing,
│   │                 pysodium, libnacl
│   └── legacy.py     pgpy
├── filecrypt.py      SKD1 sealed-file format (hybrid / passphrase / ML-KEM-768)
├── agility.py        quantum-vulnerability registry, source scanner, PQ probing
├── pipeline.py       layered envelope, tamper demo, signing checks
├── dashboard.py      stdlib http.server + inline-HTML dashboard
├── _compat.py        compatibility shims
└── cli.py            keygen · seal · open · inspect · agility · badge · list ·
                      selftest · demo · report · json · serve
```

## Command reference

| Command | Purpose |
|---|---|
| `keygen` | create an X25519 or ML-KEM-768 keypair (`--pq`) |
| `seal` | encrypt a file (`-k pubkey`, `-p passphrase`, `--pq`) |
| `open` | decrypt a sealed file (verifies every GCM tag) |
| `inspect` | read a sealed header without decrypting |
| `agility` | quantum-readiness scan (`--json`, `--include-safe`) |
| `badge` | emit a shields-style SVG posture badge |
| `list` | provider inventory with load state |
| `selftest` | run every provider's real crypto self-test |
| `demo` | layered envelope + tamper rejection |
| `report` | markdown provider report |
| `json` | machine-readable provider inventory |
| `serve` | HTML dashboard (`/api/providers`, `/api/selftest`, `/api/pipeline`, `/api/agility`) |

## Tests

```bash
pytest -q     # 16 passed
```

Covers: registry integrity, all 33 provider self-tests, layered pipeline, tamper rejection, signing forgery rejection, dashboard endpoints, shim idempotency, all three file modes (including key-type mismatch and tamper), PQ round-trip, and the agility scanner's string-masking and readiness logic.

## Security notes

- **This is a real tool, with real caveats.** Keys are written as unencrypted PKCS#8 with mode `0600`. Add a passphrase to the private key (`-p` on `keygen`, not yet wired) before using it for anything you care about.
- **Private keys never leave disk unencrypted** — but they are plaintext PEM. Keep them off shared filesystems.
- **Argon2id parameters** are tuned for interactive use (t=3, m=64 MiB, p=4). Raise `ARGON2_MEMORY_KIB` for high-value passphrase vaults.
- **`--pq` is ML-KEM-768 only.** It protects against a future quantum adversary *and* today's classical ones via AES-256-GCM, but it gives you no sender authentication — sealing is anonymous by design (like `age` without signatures).
- **The agility scanner is pattern-based.** It finds API usage, not intent. A library that *implements* RSA never calls an RSA API, so the scopes of static analysis are genuinely limited — treat findings as a starting inventory, not an audit.

## License

MIT — see [LICENSE](LICENSE).

<div align="center"><sub>Built with 33 packages, 1 provider contract, and 0 required dependencies.</sub></div>
