"""Runtime shims for packages that predate the interpreter they now run on.

Three separate problems, all caused by the package being older than Python 3.13:

1. ``PGPy`` imports ``imghdr`` (removed in CPython 3.13) -> install a stub module.
2. ``secretsharing`` calls ``long()`` (Python 2) -> alias ``builtins.long = int``.
3. ``pysodium`` / ``libnacl`` look libsodium up by soname via ctypes. Interpreter
   wheels ship libsodium *statically* inside ``nacl/_sodium.so``, where the
   dynamic loader cannot find it. ``_extract_libsodium`` carves the ``.so`` out of
   a wheel-provided copy (pyzmq ships one) into a cache dir, and
   ``_install_sodium_preload`` makes ``CDLL("libsodium.so.23")`` resolve to it.

Every shim is idempotent and records what it did, so the dashboard can show
"needed adapter" instead of silently working.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import importlib
import importlib.util
import glob
import os
import shutil
import subprocess
import sys
import sysconfig
import types

SHIM_LOG: dict[str, str] = {}

CACHE_DIR = os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "skidncryption")
SODIUM_SONAMES = ("libsodium.so.23", "libsodium.so.26", "libsodium.so.18", "libsodium.so")


# --------------------------------------------------------------------------
# 1. imghdr (CPython 3.13 removal) -- needed to import PGPy
# --------------------------------------------------------------------------
def install_imghdr_shim() -> str:
    if "imghdr" in sys.modules and getattr(sys.modules["imghdr"], "__skidncryption_shim__", False):
        return SHIM_LOG.get("imghdr", "already shimmed")
    spec = importlib.util.find_spec("imghdr")  # does not import it
    if spec is not None:  # pragma: no cover - real stdlib module on <3.13
        return "stdlib imghdr present"

    mod = types.ModuleType("imghdr")
    mod.__skidncryption_shim__ = True  # type: ignore[attr-defined]
    mod.__spec__ = importlib.machinery.ModuleSpec("imghdr", loader=None)  # type: ignore[assignment]

    def what(file=None, h=None):  # PGPy only needs the symbol to exist
        if h is not None:
            return "jpeg" if h[:2] == b"\xff\xd8" else None
        return None

    mod.what = what  # type: ignore[attr-defined]
    sys.modules["imghdr"] = mod
    SHIM_LOG["imghdr"] = "stub installed (CPython 3.13 removed imghdr; PGPy imports it)"
    return SHIM_LOG["imghdr"]


# --------------------------------------------------------------------------
# 2. long() (Python 2) -- needed to import secretsharing
# --------------------------------------------------------------------------
def install_long_shim() -> str:
    import builtins

    if hasattr(builtins, "long"):
        return "builtins.long already present"
    builtins.long = int  # type: ignore[attr-defined]
    SHIM_LOG["long"] = "builtins.long = int (secretsharing is Python-2 era code)"
    return SHIM_LOG["long"]


# --------------------------------------------------------------------------
# 3. libsodium discovery -- needed by pysodium and libnacl
# --------------------------------------------------------------------------
def _candidate_libsodiums() -> list[str]:
    roots = {sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib")}
    out: list[str] = []
    for root in filter(None, roots):
        for pat in ("**/libsodium*.so*",):
            out += glob.glob(os.path.join(root, pat), recursive=True)
    # keep real libsodium, drop PyNaCl's statically-linked extension
    return [p for p in out if "sodium" in os.path.basename(p).lower() and "_sodium" not in os.path.basename(p)]


def _prepare_soname(source: str) -> str:
    """Copy ``source`` into the cache under sonames the wrappers probe.

    On Linux, ``CDLL("/abs/path/libsodium.so.23")`` opens that exact file, so the
    wrapper's `find_library` result must be a path that exists.
    """
    os.makedirs(CACHE_DIR, exist_ok=True)
    real = os.path.join(CACHE_DIR, "libsodium-skidncryption.so")
    shutil.copy2(source, real)
    for soname in SODIUM_SONAMES:
        link = os.path.join(CACHE_DIR, soname)
        try:
            if os.path.islink(link) or os.path.exists(link):
                os.remove(link)
            os.symlink(os.path.basename(real), link)
        except OSError:  # pragma: no cover - filesystems without symlinks
            shutil.copy2(real, link)
    return os.path.join(CACHE_DIR, SODIUM_SONAMES[0])


def _verify(path: str) -> bool:
    try:
        lib = ctypes.CDLL(path)
        lib.sodium_version_string.restype = ctypes.c_char_p
        return b"." in lib.sodium_version_string()
    except (OSError, AttributeError):
        return False


def extract_libsodium() -> tuple[str | None, str]:
    """Return (path_to_usable_libsodium, note)."""
    if os.environ.get("SKIDN_LIBSODIUM"):
        path = os.environ["SKIDN_LIBSODIUM"]
        if _verify(path):
            return _prepare_soname(path), f"staged SKIDN_LIBSODIUM ({path})"

    for cand in _candidate_libsodiums():
        if _verify(cand):
            resolved = _prepare_soname(cand)
            return resolved, f"staged {os.path.basename(cand)} -> {resolved}"

    # Nothing usable on the path: carve one out of a wheel that bundles it.
    bundled: list[str] = []
    for root in {sysconfig.get_paths().get("purelib"), sysconfig.get_paths().get("platlib")}:
        if not root:
            continue
        bundled += glob.glob(os.path.join(root, "pyzmq.libs", "libsodium*.so*"))
        bundled += glob.glob(os.path.join(root, "**", "*sodium*.so.*"), recursive=True)

    for cand in bundled:
        if not _verify(cand):
            continue
        resolved = _prepare_soname(cand)
        note = f"extracted libsodium from {os.path.basename(cand)} -> {resolved}"
        SHIM_LOG["libsodium"] = note
        return resolved, note

    return None, "no libsodium shared object found; install one (apt install libsodium23) or set SKIDN_LIBSODIUM"


def install_sodium_preload() -> tuple[bool, str]:
    """Use an extracted libsodium for subsequent find_library/CDLL lookups.

    Returns (ready, note). Must run *before* pysodium/libnacl are imported.
    """
    soname = ctypes.util.find_library("sodium")
    if soname and _verify(soname):
        return True, f"system libsodium ({soname})"

    path, note = extract_libsodium()
    if not path:
        return False, note

    # Load with RTLD_GLOBAL so a later plain CDLL("libsodium.so.23") attaches to
    # the already-mapped object.
    try:
        ctypes.CDLL(path, mode=ctypes.RTLD_GLOBAL)
    except OSError as exc:  # pragma: no cover
        return False, f"could not preload {path}: {exc}"

    # Hand the *absolute* path back through ctypes.util so both wrappers find it.
    util = ctypes.util
    original = util.find_library

    def _find_library(name: str) -> str | None:
        if name in {"sodium", "libsodium"}:
            return os.path.join(CACHE_DIR, SODIUM_SONAMES[0])
        return original(name)

    util.find_library = _find_library  # type: ignore[assignment]
    ctypes.util = util
    return True, note


def prepare_pysodium_lookup() -> tuple[bool, str]:
    """pysodium reads a module-level ``ctypes.util.find_library`` at import time."""
    return install_sodium_preload()


def ensure_libsodium_import(module: str) -> str:
    """Import pysodium/libnacl, reporting which adapter was required."""
    ready, note = install_sodium_preload()
    if not ready:
        raise RuntimeError(note)
    import importlib

    importlib.import_module(module)
    return note


# --------------------------------------------------------------------------
# 4. secretsharing entropy -- Python-2 ``bytes.encode('hex')`` and /dev/random
# --------------------------------------------------------------------------
def patch_secretsharing_entropy() -> str:
    """Replace secretsharing's entropy sampler with a Python-3 implementation.

    The shipped code calls ``byte_from_entropy.encode('hex')`` (Python 2 only) and
    reads ``/dev/random``, which can block on low-entropy hosts. We swap in
    ``secrets.randbelow`` -- same rejection-sampling contract, modern source.
    """
    import secrets as _secrets

    install_long_shim()
    import secretsharing.entropy as entropy

    if getattr(entropy, "__skidncryption_patched__", False):
        return SHIM_LOG.get("secretsharing", "already patched")

    def randint(min_value: int, max_value: int) -> int:
        if max_value < min_value:
            raise ValueError("empty range")
        span = (max_value - min_value) + 1
        return min_value + _secrets.randbelow(span)

    entropy.randint = randint  # type: ignore[assignment]
    entropy.__skidncryption_patched__ = True  # type: ignore[attr-defined]
    # polynomials.py did `from ...entropy import randint` at import time, so the
    # name is already bound there -- rebind it as well.
    import secretsharing.polynomials as polynomials

    polynomials.randint = randint  # type: ignore[assignment]
    SHIM_LOG["secretsharing"] = (
        "entropy.randint replaced (shipped code used Py2 bytes.encode('hex') + /dev/random)"
    )
    return SHIM_LOG["secretsharing"]


def apt_install_libsodium() -> str:
    """Optional convenience for environments where the user has root."""
    try:
        out = subprocess.run(
            ["sh", "-c", "apt-get install -y -qq libsodium23 >/dev/null 2>&1"],
            capture_output=True,
            timeout=120,
            check=False,
        )
    except Exception as exc:  # pragma: no cover
        return f"apt install failed: {exc}"
    return "libsodium23 installed via apt" if out.returncode == 0 else "apt install needs root (not available)"
