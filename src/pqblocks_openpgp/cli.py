"""pqblocks-openpgp CLI entry point.

Exposes:
    pqblocks-openpgp compliance --check=cnsa2.0,fips203

Exit code 0 on success; exit code 2 on usage error, unknown check name, or unavailable backend.
"""

from __future__ import annotations

import argparse
import sys

from pqblocks_openpgp import __version__

KNOWN_CHECKS = frozenset({"cnsa2.0", "fips203"})


def _verify_fips203_backend() -> tuple[bool, str]:
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
    except ImportError as exc:
        return False, f"cryptography mlkem module unavailable ({exc})"

    has_768 = hasattr(mlkem, "MLKEM768PrivateKey")
    has_1024 = hasattr(mlkem, "MLKEM1024PrivateKey")
    if has_768 and has_1024:
        return True, "ML-KEM-768 and ML-KEM-1024 available via cryptography"
    return False, "ML-KEM-768/1024 backend missing from cryptography"


def _verify_cnsa20_backend() -> tuple[bool, str]:
    from pqblocks_openpgp import mk_pqcbom

    ok_203, msg_203 = _verify_fips203_backend()
    if not ok_203:
        return False, msg_203
    try:
        from pqblocks_openpgp.signatures import _oqs

        oqs = _oqs()
    except Exception as exc:
        return False, f"liboqs-python backend unavailable ({exc})"
    enabled = set(oqs.get_enabled_sig_mechanisms())
    if "ML-DSA-87" not in enabled or "ML-DSA-65" not in enabled:
        return False, "ML-DSA-65/87 not enabled in liboqs"
    bom = mk_pqcbom.generate(include_classical=False)
    if not bom.get("components"):
        return False, "CBOM PQC inventory empty"
    return True, "ML-KEM-1024, ML-DSA-87, and CBOM inventory verified"


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argparse parser."""
    parser = argparse.ArgumentParser(
        prog="pqblocks-openpgp",
        description="Post-Quantum OpenPGP SDK per RFC 9980 and NIST FIPS 203/204/205",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command")

    p_comp = sub.add_parser(
        "compliance",
        help="Run backend availability and CBOM compliance checks (cnsa2.0, fips203)",
    )
    p_comp.add_argument(
        "--check",
        required=True,
        metavar="NAMES",
        help="comma-separated compliance checks, e.g. cnsa2.0,fips203",
    )
    return parser


def cmd_compliance(check_names: str) -> int:
    """Handle `compliance --check=<names>`; return process exit code."""
    names = [n.strip().lower() for n in check_names.split(",") if n.strip()]
    if not names:
        print("error: --check requires at least one check name", file=sys.stderr)
        return 2
    unknown = [n for n in names if n not in KNOWN_CHECKS]
    if unknown:
        print(
            f"error: unknown check(s): {', '.join(unknown)}; known: "
            + ", ".join(sorted(KNOWN_CHECKS)),
            file=sys.stderr,
        )
        return 2

    verifiers = {
        "fips203": _verify_fips203_backend,
        "cnsa2.0": _verify_cnsa20_backend,
    }
    for name in names:
        ok, detail = verifiers[name]()
        if not ok:
            print(f"compliance check '{name}': FAILED ({detail})", file=sys.stderr)
            return 2
        print(f"compliance check '{name}': OK ({detail})")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Console entry point for pqblocks-openpgp."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "compliance":
        return cmd_compliance(args.check)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
