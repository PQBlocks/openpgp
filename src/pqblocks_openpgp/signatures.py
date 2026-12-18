"""Signatures: ML-DSA-65/87 (IDs 30/31) and SLH-DSA (IDs 32/33/34)
sign + verify per FIPS 204/205 + RFC 9980 Section 5.

Backing libraries: `liboqs-python` (`oqs`) for ML-DSA and SLH-DSA primitives;
`cryptography` for Ed25519.
"""

from __future__ import annotations

import contextlib
import io
import sys
from typing import Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# --- Size constants (FIPS 204 Tables 1/2; RFC 9980 Section 5) ---
ML_DSA_65_PK_LEN = 1952
ML_DSA_65_SK_LEN = 4032
ML_DSA_65_SIG_LEN = 3309

ML_DSA_87_PK_LEN = 2592
ML_DSA_87_SK_LEN = 4896
ML_DSA_87_SIG_LEN = 4627

ED25519_PK_LEN = 32
ED25519_SIG_LEN = 64

# --- SLH-DSA parameter sets keyed by RFC 9980 Table 2 IDs ---
SLH_DSA_PARAMS = {
    32: {"algo": "SLH_DSA_PURE_SHAKE_128S", "pk_len": 32, "sk_len": 64, "sig_len": 7856},
    33: {"algo": "SLH_DSA_PURE_SHA2_128S", "pk_len": 32, "sk_len": 64, "sig_len": 7856},
    34: {"algo": "SLH_DSA_PURE_SHAKE_256S", "pk_len": 64, "sk_len": 128, "sig_len": 29792},
}

_ML_DSA_65_ALGO = "ML-DSA-65"
_ML_DSA_87_ALGO = "ML-DSA-87"


def _oqs():
    """Lazily import `oqs` without letting its startup banner pollute stdout."""
    mod = sys.modules.get("oqs")
    if mod is not None:
        return mod
    with contextlib.redirect_stdout(io.StringIO()):
        import oqs  # type: ignore import-not-found

    return oqs


def _require_bytes(val: object, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes")
    return bytes(val)


def _keypair(algo: str) -> tuple[bytes, bytes]:
    oqs = _oqs()
    s = oqs.Signature(algo)
    pk = s.generate_keypair()
    sk = s.export_secret_key()
    return pk, sk


# ---------- ML-DSA-65 ----------

def ml_dsa_65_keypair() -> tuple[bytes, bytes]:
    """Return (pk: 1952 bytes, sk: 4032 bytes) for ML-DSA-65."""
    return _keypair(_ML_DSA_65_ALGO)


def ml_dsa_65_sign(msg: bytes, sk: bytes) -> bytes:
    """Return a 3309-octet ML-DSA-65 signature over msg."""
    msg_b = _require_bytes(msg, "msg")
    sk_b = _require_bytes(sk, "sk")
    if len(sk_b) != ML_DSA_65_SK_LEN:
        raise ValueError(f"sk: expected {ML_DSA_65_SK_LEN} bytes, got {len(sk_b)}")
    s = _oqs().Signature(_ML_DSA_65_ALGO, secret_key=sk_b)
    return s.sign(msg_b)


def ml_dsa_65_verify(sig: bytes, msg: bytes, pk: bytes) -> bool:
    """Return True iff the ML-DSA-65 signature is valid; False otherwise."""
    sig_b = _require_bytes(sig, "sig")
    msg_b = _require_bytes(msg, "msg")
    pk_b = _require_bytes(pk, "pk")
    if len(pk_b) != ML_DSA_65_PK_LEN:
        raise ValueError(f"pk: expected {ML_DSA_65_PK_LEN} bytes, got {len(pk_b)}")
    s = _oqs().Signature(_ML_DSA_65_ALGO)
    return bool(s.verify(msg_b, sig_b, pk_b))


# ---------- ML-DSA-87 ----------

def ml_dsa_87_keypair() -> tuple[bytes, bytes]:
    """Return (pk: 2592 bytes, sk: 4896 bytes) for ML-DSA-87."""
    return _keypair(_ML_DSA_87_ALGO)


def ml_dsa_87_sign(msg: bytes, sk: bytes) -> bytes:
    """Return a 4627-octet ML-DSA-87 signature over msg."""
    msg_b = _require_bytes(msg, "msg")
    sk_b = _require_bytes(sk, "sk")
    if len(sk_b) != ML_DSA_87_SK_LEN:
        raise ValueError(f"sk: expected {ML_DSA_87_SK_LEN} bytes, got {len(sk_b)}")
    s = _oqs().Signature(_ML_DSA_87_ALGO, secret_key=sk_b)
    return s.sign(msg_b)


def ml_dsa_87_verify(sig: bytes, msg: bytes, pk: bytes) -> bool:
    """Return True iff the ML-DSA-87 signature is valid; False otherwise."""
    sig_b = _require_bytes(sig, "sig")
    msg_b = _require_bytes(msg, "msg")
    pk_b = _require_bytes(pk, "pk")
    if len(pk_b) != ML_DSA_87_PK_LEN:
        raise ValueError(f"pk: expected {ML_DSA_87_PK_LEN} bytes, got {len(pk_b)}")
    s = _oqs().Signature(_ML_DSA_87_ALGO)
    return bool(s.verify(msg_b, sig_b, pk_b))


# ---------- SLH-DSA ----------

def _slh_spec(param_id: int) -> dict:
    if isinstance(param_id, bool) or not isinstance(param_id, int) or param_id not in SLH_DSA_PARAMS:
        raise ValueError(
            f"param_id must be one of {sorted(SLH_DSA_PARAMS)}, got {param_id!r}"
        )
    return SLH_DSA_PARAMS[param_id]


def slh_dsa_keypair(param_id: int) -> tuple[bytes, bytes]:
    """Return (pk, sk) for the SLH-DSA parameter set named by param_id."""
    spec = _slh_spec(param_id)
    return _keypair(spec["algo"])


def slh_dsa_sign(param_id: int, msg: bytes, sk: bytes) -> bytes:
    """Return an SLH-DSA signature over msg for the given parameter set."""
    spec = _slh_spec(param_id)
    msg_b = _require_bytes(msg, "msg")
    sk_b = _require_bytes(sk, "sk")
    if len(sk_b) != spec["sk_len"]:
        raise ValueError(f"sk: expected {spec['sk_len']} bytes, got {len(sk_b)}")
    s = _oqs().Signature(spec["algo"], secret_key=sk_b)
    return s.sign(msg_b)


def slh_dsa_verify(param_id: int, sig: bytes, msg: bytes, pk: bytes) -> bool:
    """Return True iff the SLH-DSA signature is valid; False otherwise."""
    spec = _slh_spec(param_id)
    sig_b = _require_bytes(sig, "sig")
    msg_b = _require_bytes(msg, "msg")
    pk_b = _require_bytes(pk, "pk")
    if len(pk_b) != spec["pk_len"]:
        raise ValueError(f"pk: expected {spec['pk_len']} bytes, got {len(pk_b)}")
    s = _oqs().Signature(spec["algo"])
    return bool(s.verify(msg_b, sig_b, pk_b))


# ---------- Composite Signature ID 30 (RFC 9980 Section 5.2.3) ----------

def composite_sign(
    msg: bytes,
    sk_ed25519: Union[Ed25519PrivateKey, bytes],
    sk_mldsa: bytes,
) -> bytes:
    """Return Ed25519 sig(64) || ML-DSA-65 sig(3309) = 3373 octets."""
    msg_b = _require_bytes(msg, "msg")
    if isinstance(sk_ed25519, Ed25519PrivateKey):
        ed_key = sk_ed25519
    elif isinstance(sk_ed25519, (bytes, bytearray)):
        ed_raw = bytes(sk_ed25519)
        if len(ed_raw) != ED25519_PK_LEN:
            raise ValueError(f"sk_ed25519: expected {ED25519_PK_LEN} bytes, got {len(ed_raw)}")
        ed_key = Ed25519PrivateKey.from_private_bytes(ed_raw)
    else:
        raise TypeError("sk_ed25519 must be Ed25519PrivateKey or 32-byte raw key")

    ed_sig = ed_key.sign(msg_b)
    mldsa_sig = ml_dsa_65_sign(msg_b, sk_mldsa)
    return ed_sig + mldsa_sig


def composite_verify(
    msg: bytes,
    sig_bytes: bytes,
    pk_ed25519: bytes,
    pk_mldsa: bytes,
) -> bool:
    """Verify BOTH Ed25519 and ML-DSA-65 components; return True only if both verify."""
    msg_b = _require_bytes(msg, "msg")
    sig_b = _require_bytes(sig_bytes, "sig_bytes")
    pk_ed_b = _require_bytes(pk_ed25519, "pk_ed25519")
    pk_ml_b = _require_bytes(pk_mldsa, "pk_mldsa")

    if len(pk_ed_b) != ED25519_PK_LEN:
        raise ValueError(f"pk_ed25519: expected {ED25519_PK_LEN} bytes, got {len(pk_ed_b)}")
    if len(pk_ml_b) != ML_DSA_65_PK_LEN:
        raise ValueError(f"pk_mldsa: expected {ML_DSA_65_PK_LEN} bytes, got {len(pk_ml_b)}")

    if len(sig_b) != ED25519_SIG_LEN + ML_DSA_65_SIG_LEN:
        return False

    ed_sig = sig_b[:ED25519_SIG_LEN]
    mldsa_sig = sig_b[ED25519_SIG_LEN:]
    try:
        ed_pk_obj = Ed25519PublicKey.from_public_bytes(pk_ed_b)
        ed_pk_obj.verify(ed_sig, msg_b)
    except Exception:
        return False
    return ml_dsa_65_verify(mldsa_sig, msg_b, pk_ml_b)
