"""RFC 9980 composite payload serialization.

Implements:
- ID 35 (ML-KEM-768+X25519) PKESK envelope: ecdhCipherText(32) || mlkemCipherText(1088) || len(C)(1) || C
- ID 30 (ML-DSA-65+Ed25519) composite signature: Ed25519 sig(64) || ML-DSA-65 sig(3309) = 3373 octets
"""

from __future__ import annotations

PKESK_ID35_SIZES = {
    "ecdh_ciphertext": 32,
    "mlkem_ciphertext": 1088,
    "max_c_len": 255,
}

COMPOSITE_SIG_ID30_SIZES = {
    "ed25519_sig": 64,
    "mldsa65_sig": 3309,
    "total": 3373,
}


def serialize_pkesk_id35(
    ecdh_ciphertext: bytes,
    mlkem_ciphertext: bytes,
    wrapped_key: bytes,
) -> bytes:
    """Serialize RFC 9980 ID 35 PKESK envelope: ecdhCipherText(32) || mlkemCipherText(1088) || len(C)(1) || C."""
    if not isinstance(ecdh_ciphertext, (bytes, bytearray)):
        raise TypeError("ecdh_ciphertext must be bytes")
    if not isinstance(mlkem_ciphertext, (bytes, bytearray)):
        raise TypeError("mlkem_ciphertext must be bytes")
    if not isinstance(wrapped_key, (bytes, bytearray)):
        raise TypeError("wrapped_key must be bytes")

    ecdh_ciphertext = bytes(ecdh_ciphertext)
    mlkem_ciphertext = bytes(mlkem_ciphertext)
    wrapped_key = bytes(wrapped_key)

    expected_ecdh = PKESK_ID35_SIZES["ecdh_ciphertext"]
    expected_mlkem = PKESK_ID35_SIZES["mlkem_ciphertext"]
    max_c = PKESK_ID35_SIZES["max_c_len"]

    if len(ecdh_ciphertext) != expected_ecdh:
        raise ValueError(
            f"ecdhCipherText: expected {expected_ecdh} bytes, got {len(ecdh_ciphertext)}"
        )
    if len(mlkem_ciphertext) != expected_mlkem:
        raise ValueError(
            f"mlkemCipherText: expected {expected_mlkem} bytes, got {len(mlkem_ciphertext)}"
        )
    if len(wrapped_key) > max_c:
        raise ValueError(
            f"wrapped key (C) exceeds maximum {max_c} bytes, got {len(wrapped_key)}"
        )

    return ecdh_ciphertext + mlkem_ciphertext + bytes([len(wrapped_key)]) + wrapped_key


def deserialize_pkesk_id35(envelope: bytes) -> tuple[bytes, bytes, int, bytes]:
    """Deserialize RFC 9980 ID 35 PKESK envelope into (ecdh_ciphertext, mlkem_ciphertext, c_len, wrapped_key)."""
    if not isinstance(envelope, (bytes, bytearray)):
        raise TypeError("envelope must be bytes")

    envelope = bytes(envelope)
    expected_ecdh = PKESK_ID35_SIZES["ecdh_ciphertext"]
    expected_mlkem = PKESK_ID35_SIZES["mlkem_ciphertext"]
    min_size = expected_ecdh + expected_mlkem + 1
    if len(envelope) < min_size:
        raise ValueError(
            f"envelope too short: minimum {min_size} bytes, got {len(envelope)}"
        )

    ecdh_ciphertext = envelope[:expected_ecdh]
    mlkem_ciphertext = envelope[expected_ecdh : expected_ecdh + expected_mlkem]
    c_len = envelope[expected_ecdh + expected_mlkem]

    c_start = expected_ecdh + expected_mlkem + 1
    c_end = c_start + c_len
    if c_end > len(envelope):
        raise ValueError(
            f"len(C) mismatch: declared {c_len}, but only {len(envelope) - c_start} bytes remain"
        )
    wrapped_key = envelope[c_start:c_end]
    return ecdh_ciphertext, mlkem_ciphertext, c_len, wrapped_key


def serialize_composite_signature_id30(
    ed25519_sig: bytes,
    mldsa65_sig: bytes,
) -> bytes:
    """Serialize RFC 9980 ID 30 composite signature: Ed25519 sig(64) || ML-DSA-65 sig(3309)."""
    if not isinstance(ed25519_sig, (bytes, bytearray)):
        raise TypeError("ed25519_sig must be bytes")
    if not isinstance(mldsa65_sig, (bytes, bytearray)):
        raise TypeError("mldsa65_sig must be bytes")

    ed25519_sig = bytes(ed25519_sig)
    mldsa65_sig = bytes(mldsa65_sig)

    expected_ed = COMPOSITE_SIG_ID30_SIZES["ed25519_sig"]
    expected_mldsa = COMPOSITE_SIG_ID30_SIZES["mldsa65_sig"]

    if len(ed25519_sig) != expected_ed:
        raise ValueError(
            f"Ed25519 signature: expected {expected_ed} bytes, got {len(ed25519_sig)}"
        )
    if len(mldsa65_sig) != expected_mldsa:
        raise ValueError(
            f"ML-DSA-65 signature: expected {expected_mldsa} bytes, got {len(mldsa65_sig)}"
        )

    return ed25519_sig + mldsa65_sig


def deserialize_composite_signature_id30(
    composite_sig: bytes,
) -> tuple[bytes, bytes]:
    """Deserialize RFC 9980 ID 30 composite signature (3373 bytes) into (ed25519_sig, mldsa65_sig)."""
    if not isinstance(composite_sig, (bytes, bytearray)):
        raise TypeError("composite_sig must be bytes")

    composite_sig = bytes(composite_sig)
    expected_total = COMPOSITE_SIG_ID30_SIZES["total"]
    if len(composite_sig) != expected_total:
        raise ValueError(
            f"composite signature: expected {expected_total} bytes, got {len(composite_sig)}"
        )

    ed_len = COMPOSITE_SIG_ID30_SIZES["ed25519_sig"]
    return composite_sig[:ed_len], composite_sig[ed_len:]
