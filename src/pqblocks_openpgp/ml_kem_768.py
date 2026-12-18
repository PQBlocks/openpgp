"""ML-KEM-768 core engine facade.

Implements the public ML-KEM-768 API using the cryptography library bindings
(ML-KEM per NIST FIPS 203), per RFC 9980 Section 3.2 key material convention
(64-octet seed-format private keys d||z on the wire/API boundary).
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import mlkem

EK_BYTES = 1184
DK_BYTES = 64
CT_BYTES = 1088
SS_BYTES = 32


def _backend_available() -> bool:
    """Return True if the cryptography backend exposes MLKEM768PrivateKey."""
    return hasattr(mlkem, "MLKEM768PrivateKey")


def ml_kem_768_keypair() -> tuple[bytes, bytes]:
    """Return (ek: 1184-octet encapsulation key, dk: 64-octet seed d||z per RFC 9980 §3.2)."""
    if not _backend_available():
        raise ValueError("ML-KEM-768 backend not available in cryptography library.")
    sk = mlkem.MLKEM768PrivateKey.generate()
    ek = sk.public_key().public_bytes_raw()
    dk = sk.private_bytes_raw()
    if len(ek) != EK_BYTES or len(dk) != DK_BYTES:
        raise ValueError(
            f"ML-KEM-768 output sizes unexpected: ek={len(ek)} (expect {EK_BYTES}), "
            f"dk={len(dk)} (expect {DK_BYTES})"
        )
    return ek, dk


def ml_kem_768_encapsulate(ek: bytes) -> tuple[bytes, bytes]:
    """Return (ct: 1088-octet ciphertext, ss: 32-octet shared secret)."""
    if not isinstance(ek, (bytes, bytearray)):
        raise TypeError("ek must be bytes")
    ek_bytes = bytes(ek)
    if len(ek_bytes) != EK_BYTES:
        raise ValueError(f"ek: expected {EK_BYTES} bytes, got {len(ek_bytes)}")
    pk = mlkem.MLKEM768PublicKey.from_public_bytes(ek_bytes)
    ss, ct = pk.encapsulate()
    return ct, ss


def ml_kem_768_decapsulate(dk: bytes, ct: bytes) -> bytes:
    """Return ss: 32-octet shared secret; implicit rejection per FIPS 203 §7.3 on tamper."""
    if not isinstance(dk, (bytes, bytearray)):
        raise TypeError("dk must be bytes")
    if not isinstance(ct, (bytes, bytearray)):
        raise TypeError("ct must be bytes")
    dk_bytes = bytes(dk)
    ct_bytes = bytes(ct)
    if len(dk_bytes) != DK_BYTES:
        raise ValueError(f"dk: expected {DK_BYTES} bytes, got {len(dk_bytes)}")
    if len(ct_bytes) != CT_BYTES:
        raise ValueError(f"ct: expected {CT_BYTES} bytes, got {len(ct_bytes)}")
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(dk_bytes)
    return sk.decapsulate(ct_bytes)
