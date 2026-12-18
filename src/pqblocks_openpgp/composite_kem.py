"""Composite KEM ID 35 (X25519 + ML-KEM-768) per RFC 9980 §4.2.

Key combiner (RFC 9980 §4.2.1, KDF = SHA3-256 for ID 35):

    KEK = SHA3-256( mlkemKeyShare(32) || ecdhKeyShare(32)
                    || ecdhCipherText(32) || ecdhPublicKey(32)
                    || algId(1) || domSep(21) || len(domSep)(1) )

    domSep = UTF-8 "OpenPGPCompositeKDFv1" (21 octets)
    algId  = 1 for algorithm ID 35

Public key  (1216 octets): x25519_pk(32) || mlkem_ek(1184)
Secret key  (96 octets):   x25519_sk(32) || mlkem_dk_seed(64)

PKESK algorithm-specific field (RFC 9980 §4.2.3 step 9):
    ecdhCipherText(32) || mlkemCipherText(1088) || len(C)(1) || C
    C = AES-256-KW(KEK, session_key)  (RFC 3394, 64-bit integrity check)
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

from pqblocks_openpgp.ml_kem_768 import (
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
)
from pqblocks_openpgp.serialization import deserialize_pkesk_id35, serialize_pkesk_id35

ALG_ID_35 = 1
DOM_SEP = b"OpenPGPCompositeKDFv1"

X25519_PK_BYTES = 32
X25519_SK_BYTES = 32
MLKEM_EK_BYTES = 1184
MLKEM_DK_SEED_BYTES = 64
MLKEM_CT_BYTES = 1088
MLKEM_SS_BYTES = 32

COMPOSITE_PK_BYTES = X25519_PK_BYTES + MLKEM_EK_BYTES  # 1216
COMPOSITE_SK_BYTES = X25519_SK_BYTES + MLKEM_DK_SEED_BYTES  # 96


class CompositeKemID35Sizes:
    """Size table for composite KEM ID 35 (RFC 9980 Tables 3-4)."""

    ecdh_pk = X25519_PK_BYTES  # 32
    mlkem_ek = MLKEM_EK_BYTES  # 1184
    mlkem_ct = MLKEM_CT_BYTES  # 1088
    composite_pk = COMPOSITE_PK_BYTES  # 1216
    composite_sk = COMPOSITE_SK_BYTES  # 96


def multi_key_combine(
    mlkem_key_share: bytes,
    ecdh_key_share: bytes,
    ecdh_ciphertext: bytes,
    ecdh_public_key: bytes,
    alg_id: int = ALG_ID_35,
) -> bytes:
    """RFC 9980 §4.2.1 multiKeyCombine with KDF = SHA3-256 (ID 35)."""
    if not isinstance(mlkem_key_share, (bytes, bytearray)):
        raise TypeError("mlkemKeyShare must be bytes")
    if not isinstance(ecdh_key_share, (bytes, bytearray)):
        raise TypeError("ecdhKeyShare must be bytes")
    if not isinstance(ecdh_ciphertext, (bytes, bytearray)):
        raise TypeError("ecdhCipherText must be bytes")
    if not isinstance(ecdh_public_key, (bytes, bytearray)):
        raise TypeError("ecdhPublicKey must be bytes")

    mlkem_key_share = bytes(mlkem_key_share)
    ecdh_key_share = bytes(ecdh_key_share)
    ecdh_ciphertext = bytes(ecdh_ciphertext)
    ecdh_public_key = bytes(ecdh_public_key)

    if len(mlkem_key_share) != MLKEM_SS_BYTES:
        raise ValueError(f"mlkemKeyShare must be {MLKEM_SS_BYTES} bytes, got {len(mlkem_key_share)}")
    if len(ecdh_key_share) != X25519_PK_BYTES:
        raise ValueError(f"ecdhKeyShare must be {X25519_PK_BYTES} bytes, got {len(ecdh_key_share)}")
    if len(ecdh_ciphertext) != X25519_PK_BYTES:
        raise ValueError(f"ecdhCipherText must be {X25519_PK_BYTES} bytes, got {len(ecdh_ciphertext)}")
    if len(ecdh_public_key) != X25519_PK_BYTES:
        raise ValueError(f"ecdhPublicKey must be {X25519_PK_BYTES} bytes, got {len(ecdh_public_key)}")
    if not 0 <= alg_id <= 255:
        raise ValueError(f"alg_id must fit in one octet, got {alg_id}")

    data = (
        mlkem_key_share
        + ecdh_key_share
        + ecdh_ciphertext
        + ecdh_public_key
        + bytes([alg_id])
        + DOM_SEP
        + bytes([len(DOM_SEP)])
    )
    return hashlib.sha3_256(data).digest()


def _check_pk(pk: bytes) -> tuple[bytes, bytes]:
    if not isinstance(pk, (bytes, bytearray)):
        raise TypeError("composite public key must be bytes")
    pk_bytes = bytes(pk)
    if len(pk_bytes) != COMPOSITE_PK_BYTES:
        raise ValueError(
            f"composite public key must be {COMPOSITE_PK_BYTES} bytes "
            f"(32 X25519 + 1184 ML-KEM), got {len(pk_bytes)}"
        )
    return pk_bytes[:X25519_PK_BYTES], pk_bytes[X25519_PK_BYTES:]


def _check_sk(sk: bytes) -> tuple[bytes, bytes]:
    if not isinstance(sk, (bytes, bytearray)):
        raise TypeError("composite secret key must be bytes")
    sk_bytes = bytes(sk)
    if len(sk_bytes) != COMPOSITE_SK_BYTES:
        raise ValueError(
            f"composite secret key must be {COMPOSITE_SK_BYTES} bytes "
            f"(32 X25519 + 64 ML-KEM seed), got {len(sk_bytes)}"
        )
    return sk_bytes[:X25519_SK_BYTES], sk_bytes[X25519_SK_BYTES:]


def _check_session_key(session_key: bytes) -> bytes:
    if not isinstance(session_key, (bytes, bytearray)):
        raise TypeError("session_key must be bytes")
    session_bytes = bytes(session_key)
    if len(session_bytes) < 16 or len(session_bytes) % 8 != 0:
        raise ValueError(
            f"session_key must be a multiple of 8 bytes and >= 16 bytes (RFC 3394), got {len(session_bytes)}"
        )
    return session_bytes


def composite_encrypt(public_key: bytes, session_key: bytes) -> bytes:
    """Produce the ID 35 PKESK algorithm-specific field per RFC 9980 §4.2.3."""
    recipient_x25519_pk, recipient_mlkem_ek = _check_pk(public_key)
    session_bytes = _check_session_key(session_key)

    e_sk = x25519.X25519PrivateKey.generate()
    ecdh_ciphertext = e_sk.public_key().public_bytes_raw()

    recipient_x_pk = x25519.X25519PublicKey.from_public_bytes(recipient_x25519_pk)
    ecdh_key_share = e_sk.exchange(recipient_x_pk)

    mlkem_ciphertext, mlkem_key_share = ml_kem_768_encapsulate(recipient_mlkem_ek)

    kek = multi_key_combine(
        mlkem_key_share, ecdh_key_share, ecdh_ciphertext, recipient_x25519_pk, ALG_ID_35
    )
    wrapped = aes_key_wrap(kek, session_bytes)
    return serialize_pkesk_id35(ecdh_ciphertext, mlkem_ciphertext, wrapped)


def composite_decrypt(secret_key: bytes, pkesk: bytes) -> bytes:
    """Recover the session key from an ID 35 PKESK envelope per RFC 9980 §4.2.3."""
    x25519_sk_raw, mlkem_dk_seed = _check_sk(secret_key)
    if not isinstance(pkesk, (bytes, bytearray)):
        raise TypeError("pkesk must be bytes")
    pkesk_bytes = bytes(pkesk)

    ecdh_ciphertext, mlkem_ciphertext, _c_len, wrapped = deserialize_pkesk_id35(pkesk_bytes)

    x_sk = x25519.X25519PrivateKey.from_private_bytes(x25519_sk_raw)
    recipient_x25519_pk = x_sk.public_key().public_bytes_raw()

    e_pk = x25519.X25519PublicKey.from_public_bytes(ecdh_ciphertext)
    ecdh_key_share = x_sk.exchange(e_pk)

    mlkem_key_share = ml_kem_768_decapsulate(mlkem_dk_seed, mlkem_ciphertext)

    kek = multi_key_combine(
        mlkem_key_share, ecdh_key_share, ecdh_ciphertext, recipient_x25519_pk, ALG_ID_35
    )
    return aes_key_unwrap(kek, wrapped)
