"""Command-line dashboard over every registered crypto provider."""

from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

from . import registry
from . import agility, filecrypt
from .pipeline import layered_roundtrip, roundtrip_payload, sign_and_verify, tamper_demo

BANNER = r"""
  ___                  _          ___         _ _
 / __|_ _ _  _ _ __ _ _| |_ ___   / __|_  _ _(_) |_ ___
| (__| '_| || | '_ \ '_|  _/ _ \  \__ \ || (_| |  _/ -_)
 \___|_|  \_, | .__/_|  \__\___/  |___/\_,_|_|_|\___|
          |__/|_|
"""


def _load() -> registry.Registry:
    import skidncryption  # noqa: F401  (importing the package registers providers)

    return registry.REGISTRY.load_all()


def cmd_list(args: argparse.Namespace) -> int:
    reg = _load()
    width = 0
    rows = []
    for p in reg.all():
        rows.append(p)
        width = max(width, len(p.name))
    print(BANNER)
    current = None
    for p in rows:
        if p.category != current:
            current = p.category
            print(f"\n[{current}]")
        status = "ready" if p.available else "MISSING"
        cap = ",".join(p.capabilities) or "-"
        print(f"  {p.name:<{width}}  {p.version:<11} {status:<7} {cap:<22} {'' if p.available else p.error[:52]}")
    print(f"\n{len(reg.available())}/{len(reg.all())} providers ready")
    return 0 if not reg.missing() else 0


def cmd_selftest(args: argparse.Namespace) -> int:
    reg = _load()
    failures = 0
    for p in reg.all():
        if args.category and p.category != args.category:
            continue
        if not p.available:
            print(f"  SKIP  {p.name:<16} {p.error[:70]}")
            continue
        try:
            note = p.self_test()
            print(f"  PASS  {p.name:<16} {note}")
        except Exception as exc:
            failures += 1
            print(f"  FAIL  {p.name:<16} {type(exc).__name__}: {exc}")
    print(f"\n{failures} failure(s)")
    return 1 if failures else 0


def cmd_demo(args: argparse.Namespace) -> int:
    reg = _load()
    run = layered_roundtrip(args.payload.encode())
    print("== layered envelope ==")
    print(run.report())
    print("\n== tamper detection (one flipped bit per AEAD stage) ==")
    for row in tamper_demo():
        print(f"  {row['provider']:<14} {row['result']}")
    print("\n== signing (provenance, not secrecy) ==")
    for name, info in sign_and_verify(args.payload.encode()).items():
        print(f"  {name:<22} verified={info['verified']} forged_rejected={info['forged_rejected']}")
    print("\n== capability map ==")
    for cap in ("may_invent_key", "may_seal", "signs_only", "password_hash", "parses", "splits"):
        names = [p.name for p in reg.find(cap)]
        print(f"  {cap:<16} {', '.join(names) if names else '-'}")
    return 0 if run.ok else 1



# ---------------------------------------------------------------- file crypto
def cmd_keygen(args: argparse.Namespace) -> int:
    priv, pub = filecrypt.generate_keypair(args.dir, args.name, pq=args.pq)
    fp = filecrypt.fingerprint(filecrypt.load_public_key(pub))
    kind = "ML-KEM-768 (post-quantum)" if args.pq else "X25519"
    print(f"generated {kind} keypair")
    print(f"  private: {priv}  (mode 0600)")
    print(f"  public:  {pub}")
    print(f"  fingerprint: {fp}")
    print(f"\nshare {pub.name} with anyone who should be able to seal files for you.")
    return 0


def cmd_seal(args: argparse.Namespace) -> int:
    if args.passphrase_stdin:
        import getpass

        passphrase = getpass.getpass("passphrase: ")
        if passphrase != getpass.getpass("confirm: "):
            print("passphrases do not match", file=sys.stderr)
            return 2
    else:
        passphrase = args.passphrase
    if not args.key and not passphrase:
        print("error: pass --key <recipient.pub> or --passphrase", file=sys.stderr)
        return 2
    try:
        out = filecrypt.seal(args.file, args.out, public_key_path=args.key,
                             passphrase=passphrase, pq=args.pq)
    except filecrypt.FileCryptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    info = filecrypt.inspect_sealed(out)
    print(f"sealed {args.file} -> {out}")
    print(f"  mode: {info['mode']}  alg: {info['algorithm']}  cipher: {info['cipher']}")
    if info.get("kdf"):
        print(f"  kdf: {info['kdf']}")
    print(f"  quantum: {info['quantum']}  size: {info['size']}B (from {Path(args.file).stat().st_size}B)")
    return 0


def cmd_open(args: argparse.Namespace) -> int:
    import getpass

    passphrase = args.passphrase
    try:
        info = filecrypt.inspect_sealed(args.file)
    except filecrypt.FileCryptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if info["mode"] == "passphrase" and not passphrase:
        passphrase = getpass.getpass("passphrase: ")
    try:
        out = filecrypt.open_sealed(
            args.file, args.out,
            private_key_path=args.key,
            passphrase=passphrase,
        )
    except filecrypt.FileCryptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"opened {args.file} -> {out}  ({Path(out).stat().st_size}B)")
    print("  every chunk authenticated (AES-256-GCM tag verified)")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    try:
        info = filecrypt.inspect_sealed(args.file)
    except filecrypt.FileCryptError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    width = max(len(k) for k in info)
    print(f"sealed file: {args.file}")
    for k, v in info.items():
        print(f"  {k:<{width}} {v}")
    return 0


# ------------------------------------------------------------- crypto agility
def _print_agility(report, readiness, show_safe: bool = False) -> None:
    print("== your code: quantum-vulnerable primitives ==")
    if not report.vulnerable:
        print("  none found")
    seen = set()
    for f in report.vulnerable:
        key = (f.path, f.primitive)
        if key in seen:
            continue
        seen.add(key)
        print(f"  {f.path}:{f.line}  {f.label:<32} [{f.quantum}]  -> {f.replacement}")
    if show_safe and report.safe:
        print("\n  quantum-safe primitives in use:")
        for prim in sorted({f.label for f in report.safe}):
            print(f"    + {prim}")
    print(f"\n  scanned {report.files_scanned} files, {len(report.findings)} hits, "
          f"posture score {report.posture_score}/100 (safe usages / all usages)")
    print("\n== installed providers: post-quantum readiness ==")
    for row in readiness:
        algs = f"  ({', '.join(row['pq_algorithms'])})" if row["pq_algorithms"] else ""
        print(f"  {row['status']:<19} {row['provider']:<16} {row['category']:<12}{algs}")
    print("\n== recommendations ==")
    for rec in agility.recommendations(report, readiness):
        print(f"  * {textwrap.fill(rec, 100, subsequent_indent='    ')}")


def cmd_agility(args: argparse.Namespace) -> int:
    reg = _load()
    report = agility.scan_tree(args.path, include_safe=True)
    readiness = agility.provider_readiness(reg)
    if args.json:
        import json

        print(json.dumps({"scan": report.to_dict(), "providers": readiness,
                          "recommendations": agility.recommendations(report, readiness)}, indent=2))
        return 0
    _print_agility(report, readiness, show_safe=args.include_safe)
    return 0


def cmd_badge(args: argparse.Namespace) -> int:
    reg = _load()
    report = agility.scan_tree(args.path, include_safe=True)
    score = report.posture_score
    color = "brightgreen" if score >= 90 else "yellow" if score >= 60 else "red"
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="230" height="20" role="img" aria-label="quantum posture: {score}/100">
  <title>quantum posture: {score}/100</title>
  <linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
  <clipPath id="r"><rect width="230" height="20" rx="3" fill="#fff"/></clipPath>
  <g clip-path="url(#r)"><rect width="140" height="20" fill="#555"/><rect x="140" width="90" height="20" fill="{'#4c1' if color=='brightgreen' else '#dfb317' if color=='yellow' else '#e05d44'}"/><rect width="230" height="20" fill="url(#s)"/></g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
    <text x="70" y="15" fill="#010101" fill-opacity=".3">quantum posture</text><text x="70" y="14">quantum posture</text>
    <text x="185" y="15" fill="#010101" fill-opacity=".3">{score}/100</text><text x="185" y="14">{score}/100</text>
  </g></svg>"""
    if args.out:
        Path(args.out).write_text(svg)
        print(f"wrote {args.out} (score {score}/100)")
    else:
        print(svg)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    reg = _load()
    lines = ["# skidncryption provider report", ""]
    for cat, provs in reg.by_category().items():
        lines.append(f"## {cat}")
        lines.append("")
        lines.append("| provider | package | version | state | notes |")
        lines.append("|---|---|---|---|---|")
        for p in provs:
            state = "ready" if p.available else "missing"
            note = "" if p.available else p.error[:60].replace("|", "\\|")
            lines.append(f"| {p.name} | {p.package} | {p.version} | {state} | {note} |")
        lines.append("")
    text = "\n".join(lines)
    if args.out:
        with open(args.out, "w") as fh:
            fh.write(text)
        print(f"wrote {args.out} ({len(reg.available())}/{len(reg.all())} ready)")
    else:
        print(text)
    return 0


def cmd_json(args: argparse.Namespace) -> int:
    import json

    reg = _load()
    print(json.dumps([{
        "name": p.name, "package": p.package, "category": p.category,
        "version": p.version, "available": p.available,
        "capabilities": p.capabilities, "error": p.error,
    } for p in reg.all()], indent=2))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .dashboard import serve

    reg = _load()
    serve(reg, host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="skidncryption", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="show all providers and whether they load")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("selftest", help="run every provider's self-test")
    p.add_argument("--category", help="limit to one category")
    p.set_defaults(func=cmd_selftest)

    p = sub.add_parser("demo", help="layered encrypt/decrypt + tamper demo")
    p.add_argument("--payload", default="attack at dawn -- skidncryption demo")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("keygen", help="create an X25519 or ML-KEM-768 keypair")
    p.add_argument("--dir", default=".", help="output directory (default: .)")
    p.add_argument("--name", default="id", help="key name (default: id)")
    p.add_argument("--pq", action="store_true", help="generate post-quantum ML-KEM-768 keys")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("seal", help="encrypt a file to a recipient or passphrase")
    p.add_argument("file", help="file to encrypt")
    p.add_argument("-o", "--out", help="output path (default: <file>.skid)")
    p.add_argument("-k", "--key", help="recipient public key (PEM)")
    p.add_argument("-p", "--passphrase", help="passphrase instead of a public key")
    p.add_argument("--pq", action="store_true", help="seal with ML-KEM-768 (post-quantum)")
    p.add_argument("--passphrase-stdin", action="store_true", help="prompt for the passphrase")
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("open", help="decrypt a sealed file")
    p.add_argument("file", help="sealed file (.skid)")
    p.add_argument("-o", "--out", help="output path")
    p.add_argument("-k", "--key", help="your private key (PEM)")
    p.add_argument("-p", "--passphrase", help="passphrase (prompted if omitted)")
    p.set_defaults(func=cmd_open)

    p = sub.add_parser("inspect", help="read a sealed file's header without decrypting")
    p.add_argument("file")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("agility", help="quantum-readiness scan of a codebase + providers")
    p.add_argument("path", nargs="?", default=".", help="source tree to scan (default: .)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--include-safe", action="store_true", help="also list quantum-safe primitives found")
    p.set_defaults(func=cmd_agility)

    p = sub.add_parser("badge", help="emit a shields-style SVG posture badge")
    p.add_argument("path", nargs="?", default=".")
    p.add_argument("--out", help="write the SVG to this path")
    p.set_defaults(func=cmd_badge)

    p = sub.add_parser("report", help="emit a markdown provider report")
    p.add_argument("--out", help="write to file instead of stdout")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("json", help="machine-readable provider inventory")
    p.set_defaults(func=cmd_json)

    p = sub.add_parser("serve", help="start the HTML dashboard")
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    p.set_defaults(func=cmd_serve)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
