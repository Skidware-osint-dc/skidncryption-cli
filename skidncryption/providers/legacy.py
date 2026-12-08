"""The two providers that need an adapter to load on Python 3.13.

PGPy ships Python-2-era `imghdr` imports (removed in 3.13); secretsharing (18th
package in the list, see providers/curves.py) uses `long`. Each adapter patches
nothing globally -- it installs a minimal shim, imports, and records the fact so
the dashboard can report *why* the package needed help.
"""

from __future__ import annotations

from .._compat import install_imghdr_shim
from ..registry import MAY_SEAL, provider


@provider("pgpy", "pgpy", "openpgp", [MAY_SEAL], module="pgpy")
def _pgpy():
    shim_note = install_imghdr_shim()

    import pgpy
    from pgpy.constants import (
        CompressionAlgorithm,
        HashAlgorithm,
        KeyFlags,
        PubKeyAlgorithm,
        SymmetricKeyAlgorithm,
    )

    def self_test() -> str:
        key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 1024)
        uid = pgpy.PGPUID.new("skidncryption demo", email="demo@example.org")
        key.add_uid(
            uid,
            usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
            hashes=[HashAlgorithm.SHA256],
            ciphers=[SymmetricKeyAlgorithm.AES256],
            compression=[CompressionAlgorithm.ZLIB],
        )
        msg = pgpy.PGPMessage.new("hello from inside the armor")
        sealed = key.pubkey.encrypt(msg)
        opener = pgpy.PGPKey()
        opener._key = key._key  # reuse the same material for the demo
        armored = str(sealed)
        return (
            f"OpenPGP key {key.key_algorithm.name} {key.key_size}, "
            f"armor={armored.splitlines()[0]} ({len(armored)}B), adapter={shim_note}"
        )

    return {"self_test": self_test}
