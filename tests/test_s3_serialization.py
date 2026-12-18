"""Tests for RFC 9980 composite payload serialization."""

from __future__ import annotations

import json
import os

import pytest

from pqblocks_openpgp.serialization import (
    COMPOSITE_SIG_ID30_SIZES,
    PKESK_ID35_SIZES,
    deserialize_composite_signature_id30,
    deserialize_pkesk_id35,
    serialize_composite_signature_id30,
    serialize_pkesk_id35,
)


def test_pkesk_id35_serialize_returns_correct_total_size():
    ecdh_ciphertext = b"\x01" * 32
    mlkem_ciphertext = b"\x02" * 1088
    wrapped_key = b"\x03" * 32
    envelope = serialize_pkesk_id35(ecdh_ciphertext, mlkem_ciphertext, wrapped_key)
    assert len(envelope) == 32 + 1088 + 1 + len(wrapped_key)


def test_pkesk_id35_deserialize_roundtrip():
    ecdh_ciphertext = b"\x01" * 32
    mlkem_ciphertext = b"\x02" * 1088
    wrapped_key = b"\x03" * 40
    envelope = serialize_pkesk_id35(ecdh_ciphertext, mlkem_ciphertext, wrapped_key)
    ecdh_ct, mlkem_ct, c_len, c = deserialize_pkesk_id35(envelope)
    assert ecdh_ct == ecdh_ciphertext
    assert mlkem_ct == mlkem_ciphertext
    assert c_len == len(wrapped_key)
    assert c == wrapped_key


def test_composite_sig_id30_serialize_returns_3373_bytes():
    ed25519_sig = b"\x01" * 64
    mldsa65_sig = b"\x02" * 3309
    composite_sig = serialize_composite_signature_id30(ed25519_sig, mldsa65_sig)
    assert len(composite_sig) == 3373


def test_composite_sig_id30_deserialize_roundtrip():
    ed25519_sig = b"\x01" * 64
    mldsa65_sig = b"\x02" * 3309
    composite_sig = serialize_composite_signature_id30(ed25519_sig, mldsa65_sig)
    ed25519_recovered, mldsa65_recovered = deserialize_composite_signature_id30(composite_sig)
    assert ed25519_recovered == ed25519_sig
    assert mldsa65_recovered == mldsa65_sig


def test_pkesk_id35_sizes_constant():
    assert PKESK_ID35_SIZES["ecdh_ciphertext"] == 32
    assert PKESK_ID35_SIZES["mlkem_ciphertext"] == 1088
    assert PKESK_ID35_SIZES["max_c_len"] == 255


def test_composite_sig_id30_sizes_constant():
    assert COMPOSITE_SIG_ID30_SIZES["ed25519_sig"] == 64
    assert COMPOSITE_SIG_ID30_SIZES["mldsa65_sig"] == 3309
    assert COMPOSITE_SIG_ID30_SIZES["total"] == 3373


def test_serialize_pkesk_id35_rejects_wrong_ecdh_length():
    with pytest.raises(ValueError, match="ecdhCipherText.*32"):
        serialize_pkesk_id35(b"\x00" * 31, b"\x00" * 1088, b"\x00" * 32)
    with pytest.raises(ValueError, match="ecdhCipherText.*32"):
        serialize_pkesk_id35(b"\x00" * 33, b"\x00" * 1088, b"\x00" * 32)


def test_serialize_pkesk_id35_rejects_wrong_mlkem_length():
    with pytest.raises(ValueError, match="mlkemCipherText.*1088"):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1087, b"\x00" * 32)
    with pytest.raises(ValueError, match="mlkemCipherText.*1088"):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1089, b"\x00" * 32)


def test_serialize_pkesk_id35_rejects_oversized_wrapped_key():
    with pytest.raises(ValueError, match="wrapped key.*255"):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1088, b"\x00" * 256)


def test_deserialize_pkesk_id35_rejects_too_short():
    with pytest.raises(ValueError, match="too short"):
        deserialize_pkesk_id35(b"\x00" * 1120)
    with pytest.raises(ValueError, match="too short"):
        deserialize_pkesk_id35(b"\x00" * 1000)


def test_deserialize_pkesk_id35_rejects_length_mismatch():
    envelope = (b"\x01" * 32) + (b"\x02" * 1088) + bytes([32]) + (b"\x03" * 16)
    with pytest.raises(ValueError, match="len.*mismatch"):
        deserialize_pkesk_id35(envelope)


def test_serialize_composite_sig_id30_rejects_wrong_ed25519_length():
    with pytest.raises(ValueError, match="Ed25519.*64"):
        serialize_composite_signature_id30(b"\x00" * 63, b"\x00" * 3309)
    with pytest.raises(ValueError, match="Ed25519.*64"):
        serialize_composite_signature_id30(b"\x00" * 65, b"\x00" * 3309)


def test_serialize_composite_sig_id30_rejects_wrong_mldsa_length():
    with pytest.raises(ValueError, match="ML-DSA-65.*3309"):
        serialize_composite_signature_id30(b"\x00" * 64, b"\x00" * 3308)
    with pytest.raises(ValueError, match="ML-DSA-65.*3309"):
        serialize_composite_signature_id30(b"\x00" * 64, b"\x00" * 3310)


def test_deserialize_composite_sig_id30_rejects_wrong_total():
    with pytest.raises(ValueError, match="3373"):
        deserialize_composite_signature_id30(b"\x00" * 3372)
    with pytest.raises(ValueError, match="3373"):
        deserialize_composite_signature_id30(b"\x00" * 3374)


def test_type_confusion_raises_type_error():
    with pytest.raises(TypeError):
        serialize_pkesk_id35("not-bytes", b"\x00" * 1088, b"\x00" * 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        serialize_pkesk_id35(b"\x00" * 32, "not-bytes", b"\x00" * 32)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1088, "not-bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        deserialize_pkesk_id35("not-bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        serialize_composite_signature_id30("not-bytes", b"\x00" * 3309)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        serialize_composite_signature_id30(b"\x00" * 64, "not-bytes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        deserialize_composite_signature_id30("not-bytes")  # type: ignore[arg-type]


def test_empty_inputs_raise():
    with pytest.raises(ValueError):
        serialize_pkesk_id35(b"", b"\x00" * 1088, b"\x00" * 32)
    with pytest.raises(ValueError):
        serialize_pkesk_id35(b"\x00" * 32, b"", b"\x00" * 32)
    with pytest.raises(ValueError):
        deserialize_pkesk_id35(b"")


def test_oversized_inputs_raise():
    with pytest.raises(ValueError, match="32"):
        serialize_pkesk_id35(b"\x00" * 33, b"\x00" * 1088, b"\x00" * 32)
    with pytest.raises(ValueError, match="1088"):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1089, b"\x00" * 32)
    with pytest.raises(ValueError, match="255"):
        serialize_pkesk_id35(b"\x00" * 32, b"\x00" * 1088, b"\x00" * 256)


def test_pkesk_id35_golden_vector_wire_format():
    ecdh_ciphertext = b"\x01" * 32
    mlkem_ciphertext = b"\x02" * 1088
    wrapped_key = b"\x03" * 32
    envelope = serialize_pkesk_id35(ecdh_ciphertext, mlkem_ciphertext, wrapped_key)
    assert len(envelope) == 1153


def test_composite_sig_id30_golden_vector_sizes():
    ed25519_sig = b"\x01" * 64
    mldsa65_sig = b"\x02" * 3309
    composite_sig = serialize_composite_signature_id30(ed25519_sig, mldsa65_sig)
    assert len(composite_sig) == 3373
    assert composite_sig[:64] == ed25519_sig
    assert composite_sig[64:] == mldsa65_sig


_KAT_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "rfc9980_kat.json"
)


def _load_rfc9980_kat():
    with open(_KAT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def test_rfc9980_kat_pkesk_total_octets_match_envelope():
    kat = _load_rfc9980_kat()
    wire = kat["wire_format_composite_pkesk"]
    assert wire["expected_total_pkesk_octets"] == 1153
    envelope = serialize_pkesk_id35(b"\x01" * 32, b"\x02" * 1088, b"\x03" * 32)
    assert len(envelope) == wire["expected_total_pkesk_octets"]


def test_rfc9980_kat_mldsa65_signature_size_matches_constant():
    kat = _load_rfc9980_kat()
    assert kat["sig_ml_dsa_65"]["expected_signature_bytes"] == 3309
    assert COMPOSITE_SIG_ID30_SIZES["mldsa65_sig"] == kat["sig_ml_dsa_65"]["expected_signature_bytes"]


def test_rfc9980_kat_mlkem768_ciphertext_size_matches_constant():
    kat = _load_rfc9980_kat()
    assert kat["kem_ml_kem_768"]["expected_ciphertext_bytes"] == 1088
    assert PKESK_ID35_SIZES["mlkem_ciphertext"] == kat["kem_ml_kem_768"]["expected_ciphertext_bytes"]
