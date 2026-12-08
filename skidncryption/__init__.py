"""skidncryption -- one Python app that wires up the top 35 encryption packages.

Usage::

    python -m skidncryption list         # inventory: loads? version? category?
    python -m skidncryption selftest     # prove each package actually works
    python -m skidncryption demo         # layered encrypt -> decrypt + tamper test
    python -m skidncryption report       # markdown inventory
    python -m skidncryption serve        # http://localhost:8000 dashboard

Design notes:

* Every package is exposed through the same tiny Provider contract
  (``self_test`` / ``encrypt`` / ``decrypt``) in :mod:`skidncryption.registry`.
* Providers load lazily, so a partial install still runs: missing packages show
  up as ``missing`` with the real import error attached instead of crashing.
* Two packages need adapters to import on Python 3.13 at all -- PGPy (uses the
  removed ``imghdr`` module) and secretsharing (uses ``long``); see
  ``providers/legacy.py`` and ``providers/curves.py``.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .registry import REGISTRY, Provider  # noqa: E402
from . import providers  # noqa: F401,E402  (register everything on import)

__all__ = ["REGISTRY", "Provider", "__version__", "list_providers", "self_test_all"]


def list_providers(load: bool = True):
    if load:
        REGISTRY.load_all()
    return REGISTRY.all()


def self_test_all():
    results = {}
    for p in REGISTRY.load_all().all():
        if not p.available:
            results[p.name] = f"missing: {p.error}"
            continue
        try:
            results[p.name] = p.self_test()
        except Exception as exc:
            results[p.name] = f"FAILED: {type(exc).__name__}: {exc}"
    return results
