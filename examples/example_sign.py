"""Example: RFC 9980 Composite Signature ID 30 (Ed25519 || ML-DSA-65) roundtrip."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from pqblocks_openpgp.signatures import (
    composite_sign,
    composite_verify,
    ml_dsa_65_keypair,
)


def run_sign_example() -> None:
    sk_ed = Ed25519PrivateKey.generate()
    pk_ed = sk_ed.public_key().public_bytes_raw()
    pk_ml, sk_ml = ml_dsa_65_keypair()
    msg = b"product release artifact digest"
    sig = composite_sign(msg, sk_ed, sk_ml)
    assert composite_verify(msg, sig, pk_ed, pk_ml) is True
    print("OK")


if __name__ == "__main__":
    run_sign_example()
