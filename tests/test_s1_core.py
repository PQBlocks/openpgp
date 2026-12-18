"""Core tests for ML-KEM-768 engine facade."""

from __future__ import annotations

import pytest

from pqblocks_openpgp.ml_kem_768 import (
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    ml_kem_768_keypair,
)
from vector_fixtures import load_acvp_groups


def test_keypair_returns_ek_dk_sizes():
    ek, dk = ml_kem_768_keypair()
    assert len(ek) == 1184, f"ek len {len(ek)} != 1184"
    assert len(dk) == 64, f"dk len {len(dk)} != 64"


def test_encapsulate_returns_ct_ss_sizes():
    ek, _dk = ml_kem_768_keypair()
    ct, ss = ml_kem_768_encapsulate(ek)
    assert len(ct) == 1088, f"ct len {len(ct)} != 1088"
    assert len(ss) == 32, f"ss len {len(ss)} != 32"


def test_decapsulate_roundtrip_matches_ss():
    ek, dk = ml_kem_768_keypair()
    ct, ss = ml_kem_768_encapsulate(ek)
    ss2 = ml_kem_768_decapsulate(dk, ct)
    assert len(ss2) == 32
    assert ss2 == ss


def test_decapsulate_tampered_ct_implicit_rejection():
    ek, dk = ml_kem_768_keypair()
    ct, ss = ml_kem_768_encapsulate(ek)
    tampered = bytearray(ct)
    tampered[0] ^= 0x01
    ss_rejected = ml_kem_768_decapsulate(dk, bytes(tampered))
    assert len(ss_rejected) == 32
    assert ss_rejected != ss


def test_keypair_raises_value_error_if_backend_missing(monkeypatch):
    """ValueError raised if backend lacks ML-KEM-768."""
    import pqblocks_openpgp.ml_kem_768 as mod

    monkeypatch.setattr(mod, "_backend_available", lambda: False)
    with pytest.raises(ValueError, match="ML-KEM-768"):
        ml_kem_768_keypair()


def test_encapsulate_raises_value_error_on_wrong_ek_length():
    with pytest.raises(ValueError, match="ek"):
        ml_kem_768_encapsulate(b"\x00" * 1183)


def test_decapsulate_raises_value_error_on_wrong_dk_length():
    ek, _dk = ml_kem_768_keypair()
    ct, _ = ml_kem_768_encapsulate(ek)
    with pytest.raises(ValueError, match="dk"):
        ml_kem_768_decapsulate(b"\x00" * 63, ct)


def test_decapsulate_raises_value_error_on_wrong_ct_length():
    _ek, dk = ml_kem_768_keypair()
    with pytest.raises(ValueError, match="ct"):
        ml_kem_768_decapsulate(dk, b"\x00" * 1087)


def test_type_confusion_raises_type_error():
    with pytest.raises(TypeError):
        ml_kem_768_encapsulate("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ml_kem_768_decapsulate(None, b"\x00" * 1088)  # type: ignore[arg-type]


def test_empty_inputs_raise():
    with pytest.raises(ValueError):
        ml_kem_768_encapsulate(b"")
    with pytest.raises(ValueError):
        ml_kem_768_decapsulate(b"", b"")


def test_oversized_inputs_raise():
    with pytest.raises(ValueError):
        ml_kem_768_encapsulate(b"\x00" * 1185)
    with pytest.raises(ValueError):
        ml_kem_768_decapsulate(b"\x00" * 64, b"\x00" * 1089)


def test_wrong_length_ct_raises():
    _ek, dk = ml_kem_768_keypair()
    with pytest.raises(ValueError):
        ml_kem_768_decapsulate(dk, b"\x00" * 767)


def test_official_vector_kats_roundtrip():
    """Re-derive official NIST ACVP vectors from ~/.cache/pqc-vectors and roundtrip."""
    try:
        groups = load_acvp_groups("ML-KEM-encapDecap-FIPS203-tr1")
    except FileNotFoundError as exc:
        pytest.skip(f"External ACVP vectors unavailable: {exc}")

    dec_groups = [
        g
        for g in groups
        if g.get("parameterSet") == "ML-KEM-768"
        and g.get("function") == "decapsulation"
        and g.get("keyFormat") == "seed"
    ]
    assert dec_groups, "no ML-KEM-768 decapsulation seed group found"

    group = dec_groups[0]
    for t in group["tests"][:3]:
        dk = bytes.fromhex(t["d"] + t["z"])
        assert len(dk) == 64, f"seed len {len(dk)} != 64"
        ct = bytes.fromhex(t["c"])
        expected_ss = bytes.fromhex(t["k"])

        ss = ml_kem_768_decapsulate(dk, ct)
        assert len(ss) == 32
        assert ss == expected_ss, f"KAT mismatch tcId={t['tcId']}"


def test_encapsulate_output_matches_ek_bytes():
    """Encapsulate(ek) must produce ct of 1088 bytes and ss of 32 bytes."""
    ek, _dk = ml_kem_768_keypair()
    ct, ss = ml_kem_768_encapsulate(ek)
    assert len(ct) == 1088
    assert len(ss) == 32
