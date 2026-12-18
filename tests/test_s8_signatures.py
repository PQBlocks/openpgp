"""Tests for Signature operations: ML-DSA-65/87 and SLH-DSA (IDs 30-34)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pqblocks_openpgp.signatures import (
    ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
    ML_DSA_87_PK_LEN,
    ML_DSA_87_SIG_LEN,
    SLH_DSA_PARAMS,
    composite_sign,
    composite_verify,
    ml_dsa_65_keypair,
    ml_dsa_65_sign,
    ml_dsa_65_verify,
    ml_dsa_87_keypair,
    ml_dsa_87_sign,
    ml_dsa_87_verify,
    slh_dsa_keypair,
    slh_dsa_sign,
    slh_dsa_verify,
)


def _ed25519_keypair():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes_raw()
    return pk, sk


def test_signature_len_constants():
    assert ML_DSA_65_SIG_LEN == 3309
    assert ML_DSA_87_SIG_LEN == 4627
    assert ML_DSA_65_PK_LEN == 1952
    assert ML_DSA_87_PK_LEN == 2592


def test_slh_dsa_param_ids():
    assert set(SLH_DSA_PARAMS.keys()) == {32, 33, 34}


def test_ml_dsa_65_sign_verify_roundtrip():
    pk, sk = ml_dsa_65_keypair()
    assert len(pk) == ML_DSA_65_PK_LEN
    msg = b"hello world"
    sig = ml_dsa_65_sign(msg, sk)
    assert len(sig) == ML_DSA_65_SIG_LEN
    assert ml_dsa_65_verify(sig, msg, pk) is True


def test_ml_dsa_65_keypair_sizes():
    pk, sk = ml_dsa_65_keypair()
    assert len(pk) == ML_DSA_65_PK_LEN
    assert len(sk) == 4032


def test_ml_dsa_87_sign_verify_roundtrip():
    pk, sk = ml_dsa_87_keypair()
    assert len(pk) == ML_DSA_87_PK_LEN
    msg = b"the quick brown fox"
    sig = ml_dsa_87_sign(msg, sk)
    assert len(sig) == ML_DSA_87_SIG_LEN
    assert ml_dsa_87_verify(sig, msg, pk) is True


@pytest.mark.parametrize("param_id", [32, 33, 34])
def test_slh_dsa_sign_verify_roundtrip(param_id):
    pk, sk = slh_dsa_keypair(param_id)
    msg = b"slh-dsa message"
    sig = slh_dsa_sign(param_id, msg, sk)
    assert len(sig) == SLH_DSA_PARAMS[param_id]["sig_len"]
    assert slh_dsa_verify(param_id, sig, msg, pk) is True


def test_composite_sign_verify_roundtrip_id30():
    pk_ed, sk_ed = _ed25519_keypair()
    pk_ml, sk_ml = ml_dsa_65_keypair()
    msg = b"composite message"
    composite_sig = composite_sign(msg, sk_ed, sk_ml)
    assert len(composite_sig) == 64 + ML_DSA_65_SIG_LEN == 3373
    assert composite_verify(msg, composite_sig, pk_ed, pk_ml) is True


def test_ml_dsa_65_verify_rejects_tampered_signature():
    pk, sk = ml_dsa_65_keypair()
    msg = b"integrity"
    sig = bytearray(ml_dsa_65_sign(msg, sk))
    sig[0] ^= 0x01
    assert ml_dsa_65_verify(bytes(sig), msg, pk) is False


def test_ml_dsa_65_verify_rejects_tampered_message():
    pk, sk = ml_dsa_65_keypair()
    sig = ml_dsa_65_sign(b"original", sk)
    assert ml_dsa_65_verify(sig, b"forged", pk) is False


def test_ml_dsa_87_verify_rejects_tampered_and_wrong_key():
    pk, sk = ml_dsa_87_keypair()
    pk2, _ = ml_dsa_87_keypair()
    msg = b"integrity-87"
    sig = bytearray(ml_dsa_87_sign(msg, sk))
    sig[0] ^= 0x01
    assert ml_dsa_87_verify(bytes(sig), msg, pk) is False
    valid_sig = ml_dsa_87_sign(msg, sk)
    assert ml_dsa_87_verify(valid_sig, msg, pk2) is False
    with pytest.raises(ValueError, match="2592"):
        ml_dsa_87_verify(valid_sig, msg, b"\x00" * 100)


def test_slh_dsa_verify_rejects_tampered_and_wrong_pk():
    pk, sk = slh_dsa_keypair(32)
    msg = b"slh-integrity"
    sig = bytearray(slh_dsa_sign(32, msg, sk))
    sig[0] ^= 0x01
    assert slh_dsa_verify(32, bytes(sig), msg, pk) is False
    with pytest.raises(ValueError):
        slh_dsa_verify(32, bytes(sig), msg, b"\x00" * 10)


def test_composite_verify_fails_if_either_component_tampered():
    pk_ml, sk_ml = ml_dsa_65_keypair()
    ed_sk = Ed25519PrivateKey.generate()
    ed_pk = ed_sk.public_key().public_bytes_raw()
    msg = b"both components"
    comp = bytearray(composite_sign(msg, ed_sk, sk_ml))

    comp_ed = bytearray(comp)
    comp_ed[0] ^= 0xFF
    assert composite_verify(msg, bytes(comp_ed), ed_pk, pk_ml) is False

    comp_ml = bytearray(comp)
    comp_ml[100] ^= 0xFF
    assert composite_verify(msg, bytes(comp_ml), ed_pk, pk_ml) is False

    # Trailing bytes or truncated signature rejected
    assert composite_verify(msg, bytes(comp) + b"\x00", ed_pk, pk_ml) is False
    assert composite_verify(msg, bytes(comp[:100]), ed_pk, pk_ml) is False


def test_ml_dsa_65_verify_rejects_wrong_pk_length():
    _pk, sk = ml_dsa_65_keypair()
    sig = ml_dsa_65_sign(b"x", sk)
    with pytest.raises(ValueError):
        ml_dsa_65_verify(sig, b"x", b"\x00" * 100)


def test_slh_dsa_sign_rejects_unknown_param_id():
    with pytest.raises(ValueError):
        slh_dsa_sign(99, b"x", b"\x00" * 64)


def test_signatures_type_confusion_raises_type_error():
    with pytest.raises(TypeError):
        ml_dsa_65_sign("not-bytes", b"\x00" * 4032)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ml_dsa_87_verify(b"\x00" * 4627, "not-bytes", b"\x00" * 2592)  # type: ignore[arg-type]
