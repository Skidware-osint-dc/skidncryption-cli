"""Plugin registry backing :mod:`skidncryption`.

Every package from the "Top 35 Python encryption packages" list is exposed as a
*provider* -- a small callable object with a uniform contract:

    provider.name        unique slug, e.g. "cryptography"
    provider.package     the PyPI distribution it needs
    provider.category    coarse bucket ("symmetric", "jwt", "asn1", ...)
    provider.self_test() -> str   human-readable proof it actually works
    provider.encrypt(plaintext: bytes, key_material: bytes|None) -> bytes
    provider.decrypt(blob: bytes, key_material: bytes|None) -> bytes

``MAY_INVENT`` marks providers where round-tripping through a fresh key is the
honest test (symmetric AEAD). ``MAY_SEAL`` marks key-encapsulation /
public-key providers whose ciphertext is only openable by the holder of the
private half.

Providers are loaded lazily: importing an unavailable package marks the
provider ``available == False`` with a recorded reason instead of exploding, so
the dashboard runs on a bare interpreter and lights up as deps are installed.
"""

from __future__ import annotations

import os
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

MAY_INVENT = "may_invent_key"
MAY_SEAL = "may_seal"


@dataclass
class Provider:
    name: str
    package: str
    category: str
    capabilities: List[str] = field(default_factory=list)
    module: str = ""
    _self_test: Optional[Callable[[], str]] = None
    _encrypt: Optional[Callable[[bytes, Optional[bytes]], bytes]] = None
    _decrypt: Optional[Callable[[bytes, Optional[bytes]], bytes]] = None
    _prepare: Optional[Callable[[], Any]] = None

    # populated at load time
    available: bool = False
    version: str = ""
    error: str = ""

    def load(self) -> "Provider":
        import importlib

        try:
            mod = importlib.import_module(self.module or self.name.replace("-", "_"))
        except Exception as exc:  # pragma: no cover - env dependent
            self.available = False
            self.error = f"{type(exc).__name__}: {exc}"
            return self
        self.available = True
        self.version = _version_of(mod)
        if self._prepare is not None:
            try:
                self._prepare()
            except Exception as exc:  # pragma: no cover
                self.available = False
                self.error = f"prepare: {type(exc).__name__}: {exc}"
        return self

    # ---- uniform surface -------------------------------------------------
    def self_test(self) -> str:
        if not self.available:
            raise RuntimeError(f"{self.package} unavailable ({self.error})")
        return self._self_test() if self._self_test else "no self-test"

    def encrypt(self, plaintext: bytes, key_material: Optional[bytes] = None) -> bytes:
        if not self.available:
            raise RuntimeError(f"{self.package} unavailable ({self.error})")
        if self._encrypt is None:
            raise NotImplementedError(f"{self.name} does not offer a generic encrypt()")
        return self._encrypt(plaintext, key_material)

    def decrypt(self, blob: bytes, key_material: Optional[bytes] = None) -> bytes:
        if not self.available:
            raise RuntimeError(f"{self.package} unavailable ({self.error})")
        if self._decrypt is None:
            raise NotImplementedError(f"{self.name} does not offer a generic decrypt()")
        return self._decrypt(blob, key_material)

    def describe(self) -> str:
        state = "ready" if self.available else "unavailable"
        return f"{self.name:<16} {self.version:<12} {self.category:<12} {state}"


def _version_of(mod) -> str:
    for attr in ("__version__", "VERSION", "version"):
        v = getattr(mod, attr, None)
        if isinstance(v, str):
            return v.split(" ")[0][:12]
    return "?"


class Registry:
    def __init__(self) -> None:
        self._providers: Dict[str, Provider] = {}

    def register(self, provider: Provider) -> Provider:
        self._providers[provider.name] = provider
        return provider

    def get(self, name: str) -> Provider:
        try:
            return self._providers[name]
        except KeyError:
            raise KeyError(f"unknown provider {name!r}; known: {', '.join(sorted(self._providers))}")

    def all(self) -> List[Provider]:
        return sorted(self._providers.values(), key=lambda p: p.name)

    def load_all(self) -> "Registry":
        for p in self._providers.values():
            p.load()
        return self

    def available(self) -> List[Provider]:
        return [p for p in self.all() if p.available]

    def missing(self) -> List[Provider]:
        return [p for p in self.all() if not p.available]

    def by_category(self) -> Dict[str, List[Provider]]:
        out: Dict[str, List[Provider]] = {}
        for p in self.all():
            out.setdefault(p.category, []).append(p)
        return dict(sorted(out.items()))

    def find(self, capability: str) -> List[Provider]:
        return [p for p in self.available() if capability in p.capabilities]


REGISTRY = Registry()


def provider(name: str, package: str, category: str, capabilities=None, module: str = ""):
    """Decorator registering a Provider factory built by ``_build(env)``.

    Heavier providers (M2Crypto, PGPy, ...) live in ``providers/adapters.py`` and
    are attached at import time from there.
    """

    def wrap(builder: Callable[[], Dict[str, Any]]) -> Provider:
        p = Provider(
            name=name,
            package=package,
            category=category,
            capabilities=list(capabilities or []),
            module=module or name.replace("-", "_"),
        )
        try:
            spec = builder()
        except Exception as exc:  # pragma: no cover
            p.error = f"builder: {type(exc).__name__}: {exc}"
            return REGISTRY.register(p)
        p._self_test = spec.get("self_test")
        p._encrypt = spec.get("encrypt")
        p._decrypt = spec.get("decrypt")
        p._prepare = spec.get("prepare")
        return REGISTRY.register(p)

    return wrap


def debug_trace() -> str:
    return traceback.format_exc()


def env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}
