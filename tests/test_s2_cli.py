"""CLI tests for `pqblocks-openpgp` compliance entry point."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

from pqblocks_openpgp.cli import build_parser, main

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _cli_env() -> dict[str, str]:
    env = dict(os.environ)
    src = str(_REPO_ROOT / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src}{os.pathsep}{existing}" if existing else src
    py_bin = str(Path(sys.executable).parent)
    existing_path = env.get("PATH", "")
    env["PATH"] = f"{py_bin}{os.pathsep}{existing_path}" if existing_path else py_bin
    return env


def test_cli_compliance_cnsa2_fips203_invocation_returns_exit_0():
    """`python -m pqblocks_openpgp compliance --check cnsa2.0,fips203` exits 0 with clean stdout."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp", "compliance", "--check", "cnsa2.0,fips203"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 0, f"Expected exit 0, got {result.returncode}: stderr={result.stderr}"
    assert "cnsa2.0" in result.stdout
    assert "fips203" in result.stdout
    assert "faulthandler" not in result.stdout


def test_cli_help_works():
    """CLI --help works for both `python -m pqblocks_openpgp` and `bin/pqblocks-openpgp`."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp", "--help"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 0
    assert "compliance" in result.stdout.lower()

    bin_path = _REPO_ROOT / "bin" / "pqblocks-openpgp"
    res_bin = subprocess.run(
        [str(bin_path), "--help"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert res_bin.returncode == 0
    assert "compliance" in res_bin.stdout.lower()


def test_cli_version_works():
    """CLI --version exits 0 and prints package version."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp", "--version"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 0
    assert "0.1.0" in result.stdout


def test_cli_compliance_help_works():
    """Compliance subcommand help works."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp.cli", "compliance", "--help"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 0
    assert "--check" in result.stdout


def test_cli_unknown_check_subprocess_returns_2():
    """Invalid check flag via subprocess exits 2."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp", "compliance", "--check=bogus"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 2
    assert "unknown" in result.stderr.lower()


def test_console_script_entry_point_resolves():
    """Verify console script entry point matches pqblocks_openpgp.cli:main."""
    import importlib.metadata as meta

    eps = [e for e in meta.entry_points(group="console_scripts") if e.name == "pqblocks-openpgp"]
    if eps:
        assert eps[0].value == "pqblocks_openpgp.cli:main"
    else:
        pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        scripts = pyproject.get("project", {}).get("scripts", {})
        assert scripts.get("pqblocks-openpgp") == "pqblocks_openpgp.cli:main"
        assert callable(main)


def test_console_script_invocation_exit_0():
    """Invoke `python -m pqblocks_openpgp.cli compliance --check cnsa2.0,fips203` -> exit 0."""
    result = subprocess.run(
        [sys.executable, "-m", "pqblocks_openpgp.cli", "compliance", "--check", "cnsa2.0,fips203"],
        capture_output=True,
        text=True,
        env=_cli_env(),
    )
    assert result.returncode == 0, f"console script exit {result.returncode}: {result.stderr}"


def test_cli_inprocess_main_success():
    """main(['compliance','--check=cnsa2.0,fips203']) returns 0 and prints OK."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check=cnsa2.0,fips203"])
    assert rc == 0
    assert "cnsa2.0" in out.getvalue() and "fips203" in out.getvalue()


def test_cli_inprocess_main_single_check():
    """A single known check also exits 0."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check=fips203"])
    assert rc == 0


def test_cli_inprocess_main_space_separated_check():
    """--check with space-separated argument works."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check", "cnsa2.0,fips203"])
    assert rc == 0


def test_cli_inprocess_main_unknown_check_returns_2():
    """Unknown check name exits 2 loudly."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check=nonexistent"])
    assert rc == 2
    assert "unknown" in err.getvalue().lower()


def test_cli_inprocess_main_empty_check_returns_2():
    """Empty --check value exits 2."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check="])
    assert rc == 2
    assert "at least one" in err.getvalue()


def test_cli_inprocess_main_mixed_known_unknown_returns_2():
    """Mixed known/unknown list fails loudly."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check=cnsa2.0,bogus"])
    assert rc == 2


def test_cli_inprocess_main_no_command_returns_0_with_help():
    """No subcommand prints help and exits 0."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main([])
    assert rc == 0
    assert "compliance" in out.getvalue().lower()


def test_cli_missing_required_check_flag_exits_2():
    """compliance without --check is a usage error (SystemExit 2)."""
    with pytest.raises(SystemExit) as exc:
        main(["compliance"])
    assert exc.value.code == 2


def test_cli_case_insensitive_check_name():
    """Check names are normalized to lower-case: CNSA2.0,FIPS203 -> ok."""
    out, err = io.StringIO(), io.StringIO()
    with patch("sys.stdout", out), patch("sys.stderr", err):
        rc = main(["compliance", "--check=CNSA2.0,FIPS203"])
    assert rc == 0


def test_build_parser_has_compliance_subcommand():
    """build_parser() registers the compliance subparser."""
    parser = build_parser()
    ns = parser.parse_args(["compliance", "--check=cnsa2.0,fips203"])
    assert ns.command == "compliance"
    assert ns.check == "cnsa2.0,fips203"
