"""Key generation: ML-KEM-768/1024 (FIPS 203) + X25519/X448 (RFC 7748),
and composite keypair assembly (RFC 9980 IDs 35/36) using 64-octet seed format.

Output format: ecdh_pk || mlkem_pk (concatenation, length per composite KEM ID).
All primitives delegate to the maintained `cryptography` library.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519, x448

from pqblocks_openpgp.ml_kem_768 import (
    DK_BYTES as ML768_DK_BYTES,
    EK_BYTES as ML768_EK_BYTES,
    ml_kem_768_keypair,
)

# ---------- ML-KEM-1024 (FIPS 203 Table 3) ----------

MLKEM1024_EK_BYTES = 1568
MLKEM1024_DK_BYTES = 64
MLKEM1024_CT_BYTES = 1568
MLKEM1024_SS_BYTES = 32


def ml_kem_1024_keypair() -> tuple[bytes, bytes]:
    """Return (ek: 1568-octet encapsulation key, dk: 64-octet seed d||z).

    Raises ValueError if the cryptography backend lacks ML-KEM-1024.
    """
    if not hasattr(mlkem, "MLKEM1024PrivateKey"):
        raise ValueError("ML-KEM-1024 backend not available in cryptography library.")
    sk = mlkem.MLKEM1024PrivateKey.generate()
    ek = sk.public_key().public_bytes_raw()
    dk = sk.private_bytes_raw()
    if len(ek) != MLKEM1024_EK_BYTES or len(dk) != MLKEM1024_DK_BYTES:
        raise ValueError(
            f"ML-KEM-1024 output sizes unexpected: ek={len(ek)} (expect {MLKEM1024_EK_BYTES}), "
            f"dk={len(dk)} (expect {MLKEM1024_DK_BYTES})"
        )
    return ek, dk


def ml_kem_1024_decapsulate(dk: bytes, ct: bytes) -> bytes:
    """Return ss: 32-octet shared secret; implicit rejection per FIPS 203 §7.3 on tamper.

    Raises TypeError on non-bytes inputs and ValueError if len(dk) != 64 or len(ct) != 1568.
    """
    if not isinstance(dk, (bytes, bytearray)):
        raise TypeError("dk must be bytes")
    if not isinstance(ct, (bytes, bytearray)):
        raise TypeError("ct must be bytes")
    dk_bytes = bytes(dk)
    ct_bytes = bytes(ct)
    if len(dk_bytes) != MLKEM1024_DK_BYTES:
        raise ValueError(f"dk: expected {MLKEM1024_DK_BYTES} bytes, got {len(dk_bytes)}")
    if len(ct_bytes) != MLKEM1024_CT_BYTES:
        raise ValueError(f"ct: expected {MLKEM1024_CT_BYTES} bytes, got {len(ct_bytes)}")
    sk = mlkem.MLKEM1024PrivateKey.from_seed_bytes(dk_bytes)
    return sk.decapsulate(ct_bytes)


# ---------- X25519 (RFC 7748) ----------

X25519_PK_BYTES = 32
X25519_SK_BYTES = 32


def x25519_keypair() -> tuple[bytes, bytes]:
    """Return (pk: 32-octet X25519 public key, sk: 32-octet X25519 private key)."""
    sk_obj = x25519.X25519PrivateKey.generate()
    pk = sk_obj.public_key().public_bytes_raw()
    sk = sk_obj.private_bytes_raw()
    if len(pk) != X25519_PK_BYTES or len(sk) != X25519_SK_BYTES:
        raise ValueError(
            f"X25519 output sizes unexpected: pk={len(pk)} (expect {X25519_PK_BYTES}), "
            f"sk={len(sk)} (expect {X25519_SK_BYTES})"
        )
    return pk, sk


# ---------- X448 (RFC 7748) ----------

X448_PK_BYTES = 56
X448_SK_BYTES = 56


def x448_keypair() -> tuple[bytes, bytes]:
    """Return (pk: 56-octet X448 public key, sk: 56-octet X448 private key)."""
    sk_obj = x448.X448PrivateKey.generate()
    pk = sk_obj.public_key().public_bytes_raw()
    sk = sk_obj.private_bytes_raw()
    if len(pk) != X448_PK_BYTES or len(sk) != X448_SK_BYTES:
        raise ValueError(
            f"X448 output sizes unexpected: pk={len(pk)} (expect {X448_PK_BYTES}), "
            f"sk={len(sk)} (expect {X448_SK_BYTES})"
        )
    return pk, sk


# ---------- Composite keypair assembly (ID 35 / ID 36) ----------

COMPOSITE_PK_ID35_BYTES = X25519_PK_BYTES + ML768_EK_BYTES  # 32 + 1184 = 1216
COMPOSITE_SK_ID35_BYTES = X25519_SK_BYTES + ML768_DK_BYTES  # 32 + 64 = 96

COMPOSITE_PK_ID36_BYTES = X448_PK_BYTES + MLKEM1024_EK_BYTES  # 56 + 1568 = 1624
COMPOSITE_SK_ID36_BYTES = X448_SK_BYTES + MLKEM1024_DK_BYTES  # 56 + 64 = 120


def composite_keypair_id35() -> tuple[bytes, bytes]:
    """Composite KEM ID 35 (X25519 + ML-KEM-768) per RFC 9980 §4.2.

    Public key (1216 octets): x25519_pk(32) || mlkem_ek(1184)
    Secret key (96 octets): x25519_sk(32) || mlkem_dk_seed(64)
    """
    ek, dk = ml_kem_768_keypair()
    x_pk, x_sk = x25519_keypair()
    pk = x_pk + ek
    sk = x_sk + dk
    if len(pk) != COMPOSITE_PK_ID35_BYTES or len(sk) != COMPOSITE_SK_ID35_BYTES:
        raise ValueError(
            f"ID 35 composite sizes unexpected: pk={len(pk)} (expect {COMPOSITE_PK_ID35_BYTES}), "
            f"sk={len(sk)} (expect {COMPOSITE_SK_ID35_BYTES})"
        )
    return pk, sk


def composite_keypair_id36() -> tuple[bytes, bytes]:
    """Composite KEM ID 36 (X448 + ML-KEM-1024) per RFC 9980 §4.3.

    Public key (1624 octets): x448_pk(56) || mlkem_ek(1568)
    Secret key (120 octets): x448_sk(56) || mlkem_dk_seed(64)
    """
    ek, dk = ml_kem_1024_keypair()
    x_pk, x_sk = x448_keypair()
    pk = x_pk + ek
    sk = x_sk + dk
    if len(pk) != COMPOSITE_PK_ID36_BYTES or len(sk) != COMPOSITE_SK_ID36_BYTES:
        raise ValueError(
            f"ID 36 composite sizes unexpected: pk={len(pk)} (expect {COMPOSITE_PK_ID36_BYTES}), "
            f"sk={len(sk)} (expect {COMPOSITE_SK_ID36_BYTES})"
        )
    return pk, sk
