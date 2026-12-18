"""Tests for key generation: ML-KEM-768/1024 + X25519/X448 (IDs 35/36)."""

from __future__ import annotations

import os

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, x448

from pqblocks_openpgp.composite_kem import composite_decrypt, composite_encrypt
from pqblocks_openpgp.keygen import (
    composite_keypair_id35,
    composite_keypair_id36,
    ml_kem_1024_decapsulate,
    ml_kem_1024_keypair,
    x25519_keypair,
    x448_keypair,
)
from pqblocks_openpgp.ml_kem_768 import (
    DK_BYTES as ML768_DK_BYTES,
    EK_BYTES as ML768_EK_BYTES,
    ml_kem_768_keypair,
)
from vector_fixtures import load_acvp_groups

X25519_PK = 32
X25519_SK = 32
MLKEM_768_EK = ML768_EK_BYTES
MLKEM_768_DK = ML768_DK_BYTES
COMPOSITE_PK_ID35 = X25519_PK + MLKEM_768_EK
COMPOSITE_SK_ID35 = X25519_SK + MLKEM_768_DK

X448_PK = 56
X448_SK = 56
MLKEM_1024_EK = 1568
MLKEM_1024_DK = 64
COMPOSITE_PK_ID36 = X448_PK + MLKEM_1024_EK
COMPOSITE_SK_ID36 = X448_SK + MLKEM_1024_DK

SESSION_KEY = 32


def test_ml_kem_768_keypair_sizes():
    ek, dk = ml_kem_768_keypair()
    assert len(ek) == MLKEM_768_EK
    assert len(dk) == MLKEM_768_DK


def test_ml_kem_1024_keypair_sizes():
    ek, dk = ml_kem_1024_keypair()
    assert len(ek) == MLKEM_1024_EK
    assert len(dk) == MLKEM_1024_DK


def test_x25519_keypair_sizes():
    pk, sk = x25519_keypair()
    assert len(pk) == X25519_PK
    assert len(sk) == X25519_SK


def test_x448_keypair_sizes():
    pk, sk = x448_keypair()
    assert len(pk) == X448_PK
    assert len(sk) == X448_SK


def test_composite_keypair_id35_sizes():
    pk, sk = composite_keypair_id35()
    assert len(pk) == COMPOSITE_PK_ID35
    assert len(sk) == COMPOSITE_SK_ID35


def test_composite_keypair_id36_sizes():
    pk, sk = composite_keypair_id36()
    assert len(pk) == COMPOSITE_PK_ID36
    assert len(sk) == COMPOSITE_SK_ID36


def test_composite_keypair_output_layout_id35():
    pk, sk = composite_keypair_id35()
    assert len(pk[:X25519_PK]) == X25519_PK
    assert len(pk[X25519_PK:]) == MLKEM_768_EK
    assert len(sk[:X25519_SK]) == X25519_SK
    assert len(sk[X25519_SK:]) == MLKEM_768_DK


def test_composite_keypair_output_layout_id36():
    pk, sk = composite_keypair_id36()
    assert len(pk[:X448_PK]) == X448_PK
    assert len(pk[X448_PK:]) == MLKEM_1024_EK
    assert len(sk[:X448_SK]) == X448_SK
    assert len(sk[X448_SK:]) == MLKEM_1024_DK


def test_ml_kem_1024_seed_roundtrip():
    ek, dk = ml_kem_1024_keypair()
    sk_obj = mlkem.MLKEM1024PrivateKey.from_seed_bytes(dk)
    assert sk_obj.private_bytes_raw() == dk
    assert sk_obj.public_key().public_bytes_raw() == ek


def test_x25519_roundtrip_derive_pk_from_sk():
    pk, sk = x25519_keypair()
    sk_obj = x25519.X25519PrivateKey.from_private_bytes(sk)
    assert sk_obj.public_key().public_bytes_raw() == pk


def test_x448_roundtrip_derive_pk_from_sk():
    pk, sk = x448_keypair()
    sk_obj = x448.X448PrivateKey.from_private_bytes(sk)
    assert sk_obj.public_key().public_bytes_raw() == pk


def test_composite_id35_keypair_roundtrip_via_encrypt_decrypt():
    pk, sk = composite_keypair_id35()
    session_key = os.urandom(SESSION_KEY)
    pkesk = composite_encrypt(pk, session_key)
    assert composite_decrypt(sk, pkesk) == session_key


def test_composite_id36_keypair_component_consistency():
    pk, sk = composite_keypair_id36()
    x4_sk_raw, mlkem_seed = sk[:X448_SK], sk[X448_SK:]
    derived_x4_pk = x448.X448PrivateKey.from_private_bytes(x4_sk_raw).public_key().public_bytes_raw()
    derived_ek = mlkem.MLKEM1024PrivateKey.from_seed_bytes(mlkem_seed).public_key().public_bytes_raw()
    assert pk == derived_x4_pk + derived_ek


def test_composite_id35_keypair_component_consistency():
    pk, sk = composite_keypair_id35()
    x_sk_raw, mlkem_seed = sk[:X25519_SK], sk[X25519_SK:]
    derived_x_pk = x25519.X25519PrivateKey.from_private_bytes(x_sk_raw).public_key().public_bytes_raw()
    derived_ek = mlkem.MLKEM768PrivateKey.from_seed_bytes(mlkem_seed).public_key().public_bytes_raw()
    assert pk == derived_x_pk + derived_ek


def test_ml_kem_1024_rejects_bad_seed_length():
    with pytest.raises(Exception):
        mlkem.MLKEM1024PrivateKey.from_seed_bytes(os.urandom(63))
    with pytest.raises(Exception):
        mlkem.MLKEM1024PrivateKey.from_seed_bytes(os.urandom(65))
    with pytest.raises(ValueError):
        ml_kem_1024_decapsulate(os.urandom(63), os.urandom(1568))
    with pytest.raises(ValueError):
        ml_kem_1024_decapsulate(os.urandom(64), os.urandom(1567))


def test_x448_rejects_bad_sk_length():
    with pytest.raises(Exception):
        x448.X448PrivateKey.from_private_bytes(os.urandom(55))
    with pytest.raises(Exception):
        x448.X448PrivateKey.from_private_bytes(os.urandom(57))


def test_kat_ml_kem_1024_decapsulation_seed():
    try:
        groups = load_acvp_groups("ML-KEM-encapDecap-FIPS203-tr1")
    except FileNotFoundError as exc:
        pytest.skip(f"External ACVP vectors unavailable: {exc}")

    dec_groups = [
        g
        for g in groups
        if g.get("parameterSet") == "ML-KEM-1024"
        and g.get("function") == "decapsulation"
        and g.get("keyFormat") == "seed"
    ]
    assert dec_groups, "no ML-KEM-1024 decapsulation seed group found"

    for t in dec_groups[0]["tests"][:3]:
        dk_seed = bytes.fromhex(t["d"] + t["z"])
        ct = bytes.fromhex(t["c"])
        expected_ss = bytes.fromhex(t["k"])
        assert ml_kem_1024_decapsulate(dk_seed, ct) == expected_ss


def test_kat_ml_kem_1024_keygen_sizes():
    try:
        groups = load_acvp_groups("ML-KEM-encapDecap-FIPS203-tr1")
    except FileNotFoundError as exc:
        pytest.skip(f"External ACVP vectors unavailable: {exc}")

    enc_groups = [
        g
        for g in groups
        if g.get("parameterSet") == "ML-KEM-1024"
        and g.get("function") == "encapsulation"
    ]
    assert enc_groups, "no ML-KEM-1024 encapsulation group found"
    t = enc_groups[0]["tests"][0]
    assert len(bytes.fromhex(t["ek"])) == MLKEM_1024_EK
    assert len(bytes.fromhex(t["c"])) == 1568
