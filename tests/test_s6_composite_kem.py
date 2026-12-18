"""Tests for Composite KEM ID 35 (RFC 9980 §4.2)."""

from __future__ import annotations

import hashlib
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from pqblocks_openpgp.composite_kem import (
    ALG_ID_35,
    DOM_SEP,
    CompositeKemID35Sizes,
    composite_decrypt,
    composite_encrypt,
    multi_key_combine,
)
from pqblocks_openpgp.ml_kem_768 import ml_kem_768_decapsulate, ml_kem_768_keypair
from pqblocks_openpgp.serialization import deserialize_pkesk_id35
from vector_fixtures import load_acvp_groups

X25519_PK = 32
X25519_SK = 32
X25519_CT = 32
MLKEM_EK = 1184
MLKEM_DK = 64
MLKEM_CT = 1088
MLKEM_SS = 32
COMPOSITE_PK = X25519_PK + MLKEM_EK
COMPOSITE_SK = X25519_SK + MLKEM_DK
SESSION_KEY = 32


def _make_composite_keypair():
    x_sk_obj = x25519.X25519PrivateKey.generate()
    x_pk = x_sk_obj.public_key().public_bytes_raw()
    x_sk = x_sk_obj.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    m_ek, m_dk = ml_kem_768_keypair()
    pk = x_pk + m_ek
    sk = x_sk + m_dk
    assert len(pk) == COMPOSITE_PK
    assert len(sk) == COMPOSITE_SK
    return pk, sk


def test_multi_key_combine_deterministic_sizes():
    mlkem_ss = os.urandom(MLKEM_SS)
    ecdh_ss = os.urandom(X25519_CT)
    ecdh_ct = os.urandom(X25519_CT)
    ecdh_pk = os.urandom(X25519_PK)
    kek1 = multi_key_combine(mlkem_ss, ecdh_ss, ecdh_ct, ecdh_pk, ALG_ID_35)
    kek2 = multi_key_combine(mlkem_ss, ecdh_ss, ecdh_ct, ecdh_pk, ALG_ID_35)
    assert len(kek1) == 32
    assert kek1 == kek2


def test_multi_key_combine_matches_rfc9980_formula():
    mlkem_ss = os.urandom(MLKEM_SS)
    ecdh_ss = os.urandom(X25519_CT)
    ecdh_ct = os.urandom(X25519_CT)
    ecdh_pk = os.urandom(X25519_PK)
    alg_id = bytes([ALG_ID_35])
    dom_sep = b"OpenPGPCompositeKDFv1"
    expected = hashlib.sha3_256(
        mlkem_ss + ecdh_ss + ecdh_ct + ecdh_pk + alg_id + dom_sep + bytes([len(dom_sep)])
    ).digest()
    got = multi_key_combine(mlkem_ss, ecdh_ss, ecdh_ct, ecdh_pk, ALG_ID_35)
    assert got == expected


def test_multi_key_combine_rejects_wrong_share_lengths():
    with pytest.raises(ValueError, match="mlkemKeyShare"):
        multi_key_combine(os.urandom(31), os.urandom(32), os.urandom(32), os.urandom(32), ALG_ID_35)
    with pytest.raises(ValueError, match="ecdhKeyShare"):
        multi_key_combine(os.urandom(32), os.urandom(33), os.urandom(32), os.urandom(32), ALG_ID_35)
    with pytest.raises(ValueError, match="ecdhCipherText"):
        multi_key_combine(os.urandom(32), os.urandom(32), os.urandom(31), os.urandom(32), ALG_ID_35)
    with pytest.raises(ValueError, match="ecdhPublicKey"):
        multi_key_combine(os.urandom(32), os.urandom(32), os.urandom(32), os.urandom(31), ALG_ID_35)


def test_dom_sep_is_rfc9980_constant():
    assert DOM_SEP == b"OpenPGPCompositeKDFv1"
    assert len(DOM_SEP) == 21


def test_composite_encrypt_pkesk_structure():
    pk, _sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = composite_encrypt(pk, session_key)
    assert len(pkesk) == X25519_CT + MLKEM_CT + 1 + 40
    e_ct, m_ct, c_len, wrapped = deserialize_pkesk_id35(pkesk)
    assert len(e_ct) == X25519_CT
    assert len(m_ct) == MLKEM_CT
    assert c_len == 40
    assert len(wrapped) == 40


def test_composite_encrypt_rejects_bad_pk_length():
    session_key = os.urandom(SESSION_KEY)
    with pytest.raises(ValueError, match="1216"):
        composite_encrypt(os.urandom(1215), session_key)
    with pytest.raises(ValueError, match="1216"):
        composite_encrypt(os.urandom(1217), session_key)


def test_composite_encrypt_rejects_bad_session_key_length():
    pk, _sk = _make_composite_keypair()
    with pytest.raises(ValueError):
        composite_encrypt(pk, os.urandom(15))
    with pytest.raises(ValueError):
        composite_encrypt(pk, os.urandom(0))
    with pytest.raises(ValueError):
        composite_encrypt(pk, os.urandom(17))


def test_composite_encrypt_type_confusion_raises_type_error():
    with pytest.raises(TypeError):
        composite_encrypt("not-bytes", os.urandom(32))  # type: ignore[arg-type]
    pk, _sk = _make_composite_keypair()
    with pytest.raises(TypeError):
        composite_encrypt(pk, "not-bytes")  # type: ignore[arg-type]


def test_composite_encrypt_randomized_pkesk():
    pk, _sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    a = composite_encrypt(pk, session_key)
    b = composite_encrypt(pk, session_key)
    assert a != b


def test_composite_roundtrip_recovers_session_key():
    pk, sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = composite_encrypt(pk, session_key)
    recovered = composite_decrypt(sk, pkesk)
    assert recovered == session_key


def test_composite_decrypt_rejects_bad_sk_length():
    pk, _sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = composite_encrypt(pk, session_key)
    with pytest.raises(ValueError, match="96"):
        composite_decrypt(os.urandom(95), pkesk)
    with pytest.raises(ValueError, match="96"):
        composite_decrypt(os.urandom(97), pkesk)


def test_composite_decrypt_rejects_malformed_pkesk():
    _pk, sk = _make_composite_keypair()
    with pytest.raises(ValueError):
        composite_decrypt(sk, os.urandom(100))
    with pytest.raises(ValueError):
        composite_decrypt(sk, b"")


def test_composite_decrypt_tampered_ciphertext_fails_loudly():
    pk, sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = bytearray(composite_encrypt(pk, session_key))
    pkesk[-1] ^= 0xFF
    with pytest.raises((InvalidUnwrap, ValueError)):
        composite_decrypt(sk, bytes(pkesk))
    pkesk2 = bytearray(composite_encrypt(pk, session_key))
    pkesk2[32 + 1088 + 1] ^= 0x01
    with pytest.raises((InvalidUnwrap, ValueError)):
        composite_decrypt(sk, bytes(pkesk2))


def test_composite_decrypt_tampered_mlkem_ct_fails_loudly():
    pk, sk = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = bytearray(composite_encrypt(pk, session_key))
    pkesk[32] ^= 0x01
    with pytest.raises((InvalidUnwrap, ValueError)):
        composite_decrypt(sk, bytes(pkesk))


def test_composite_decrypt_wrong_recipient_fails():
    pk_a, _sk_a = _make_composite_keypair()
    _pk_b, sk_b = _make_composite_keypair()
    session_key = os.urandom(SESSION_KEY)
    pkesk = composite_encrypt(pk_a, session_key)
    with pytest.raises((InvalidUnwrap, ValueError)):
        composite_decrypt(sk_b, pkesk)


def test_kat_roundtrip_encaps_decrypt_unwrap():
    """Official NIST ACVP decapsulation KATs feed the composite decrypt path."""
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
        x_sk_obj = x25519.X25519PrivateKey.generate()
        x_pk = x_sk_obj.public_key().public_bytes_raw()
        x_sk = x_sk_obj.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        m_dk = bytes.fromhex(t["d"] + t["z"])
        assert len(m_dk) == MLKEM_DK

        sk_obj = mlkem.MLKEM768PrivateKey.from_seed_bytes(m_dk)
        m_ek = sk_obj.public_key().public_bytes_raw()

        pk = x_pk + m_ek
        sk = x_sk + m_dk

        session_key = os.urandom(SESSION_KEY)
        pkesk = composite_encrypt(pk, session_key)
        assert composite_decrypt(sk, pkesk) == session_key

        expected_ss = bytes.fromhex(t["k"])
        assert ml_kem_768_decapsulate(m_dk, bytes.fromhex(t["c"])) == expected_ss


def test_composite_sizes_table():
    s = CompositeKemID35Sizes
    assert s.ecdh_pk == 32
    assert s.mlkem_ek == 1184
    assert s.mlkem_ct == 1088
    assert s.composite_pk == 1216
    assert s.composite_sk == 96
