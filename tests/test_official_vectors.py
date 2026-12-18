"""Official NIST ACVP and Project Wycheproof vector compliance tests."""

from __future__ import annotations

import pytest

from pqblocks_openpgp.keygen import ml_kem_1024_decapsulate
from pqblocks_openpgp.ml_kem_768 import (
    CT_BYTES,
    DK_BYTES,
    EK_BYTES,
    SS_BYTES,
    _backend_available,
    ml_kem_768_decapsulate,
    ml_kem_768_encapsulate,
    ml_kem_768_keypair,
)
from pqblocks_openpgp.signatures import (
    ml_dsa_65_verify,
    ml_dsa_87_verify,
    slh_dsa_verify,
)
from vector_fixtures import load_acvp_groups, load_wycheproof_groups


def _load_acvp_or_skip(name: str) -> list[dict]:
    try:
        return load_acvp_groups(name)
    except FileNotFoundError as exc:
        pytest.skip(f"External ACVP vectors unavailable: {exc}")


def _load_wycheproof_or_skip(name: str) -> list[dict]:
    try:
        return load_wycheproof_groups(name)
    except FileNotFoundError as exc:
        pytest.skip(f"External Wycheproof vectors unavailable: {exc}")


class TestMLKEMOfficialVectors:
    """NIST ACVP FIPS 203 vector compliance tests."""

    @pytest.mark.parametrize("test_idx", range(15))
    def test_kat_encryption_output_sizes(self, test_idx):
        """Verify encapsulate produces correct byte lengths per FIPS 203 Table 3."""
        ek, dk = ml_kem_768_keypair()
        ct, ss = ml_kem_768_encapsulate(ek)
        assert len(ek) == EK_BYTES
        assert len(dk) == DK_BYTES
        assert len(ct) == CT_BYTES
        assert len(ss) == SS_BYTES

    def test_official_ml_kem_768_decapsulation_kat(self):
        """Roundtrip via official NIST ACVP ML-KEM-encapDecap-FIPS203 vectors (ML-KEM-768)."""
        groups = _load_acvp_or_skip("ML-KEM-encapDecap-FIPS203-tr1")
        dec_group = [
            g
            for g in groups
            if g.get("parameterSet") == "ML-KEM-768"
            and g.get("function") == "decapsulation"
            and g.get("keyFormat") == "seed"
        ]
        assert dec_group, "ML-KEM-768 seed decapsulation group not found"

        for t in dec_group[0]["tests"]:
            dk_seed = bytes.fromhex(t["d"]) + bytes.fromhex(t["z"])
            ct = bytes.fromhex(t["c"])
            expected_ss = bytes.fromhex(t["k"])
            assert ml_kem_768_decapsulate(dk_seed, ct) == expected_ss, (
                f"KAT mismatch tcId={t['tcId']}"
            )

    def test_official_ml_kem_1024_decapsulation_kat(self):
        """Roundtrip via official NIST ACVP ML-KEM-encapDecap-FIPS203 vectors (ML-KEM-1024)."""
        groups = _load_acvp_or_skip("ML-KEM-encapDecap-FIPS203-tr1")
        dec_group = [
            g
            for g in groups
            if g.get("parameterSet") == "ML-KEM-1024"
            and g.get("function") == "decapsulation"
            and g.get("keyFormat") == "seed"
        ]
        assert dec_group, "ML-KEM-1024 seed decapsulation group not found"

        for t in dec_group[0]["tests"]:
            dk_seed = bytes.fromhex(t["d"]) + bytes.fromhex(t["z"])
            ct = bytes.fromhex(t["c"])
            expected_ss = bytes.fromhex(t["k"])
            assert ml_kem_1024_decapsulate(dk_seed, ct) == expected_ss, (
                f"KAT mismatch tcId={t['tcId']}"
            )

    def test_seed_roundtrip(self):
        """Verify private seed roundtrip via MLKEM768PrivateKey.from_seed_bytes."""
        ek, dk = ml_kem_768_keypair()
        if not _backend_available():
            pytest.skip("ML-KEM-768 backend not available")
        from cryptography.hazmat.primitives.asymmetric import mlkem

        sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(dk)
        assert sk.private_bytes_raw() == dk
        assert sk.public_key().public_bytes_raw() == ek

    def test_public_key_bytes_roundtrip(self):
        """Verify ek roundtrip via MLKEM768PublicKey.from_public_bytes."""
        ek, dk = ml_kem_768_keypair()
        from cryptography.hazmat.primitives.asymmetric import mlkem

        pk = mlkem.MLKEM768PublicKey.from_public_bytes(ek)
        ss_lib, ct_lib = pk.encapsulate()
        ct_wrap, ss_wrap = ml_kem_768_encapsulate(ek)
        assert ml_kem_768_decapsulate(dk, ct_wrap) == ss_wrap
        assert ml_kem_768_decapsulate(dk, ct_lib) == ss_lib


class TestMLDSAOfficialVectors:
    """NIST ACVP FIPS 204 and Project Wycheproof ML-DSA verification tests."""

    @pytest.mark.parametrize(
        "param_set,verify_fn",
        [("ML-DSA-65", ml_dsa_65_verify), ("ML-DSA-87", ml_dsa_87_verify)],
    )
    def test_acvp_ml_dsa_sigver(self, param_set, verify_fn):
        """Verify pure external no-context ML-DSA cases from NIST ACVP ML-DSA-sigVer-FIPS204."""
        groups = _load_acvp_or_skip("ML-DSA-sigVer-FIPS204")
        matching = [
            g
            for g in groups
            if g.get("parameterSet") == param_set
            and g.get("signatureInterface") == "external"
            and g.get("preHash") == "pure"
            and not g.get("externalMu", False)
        ]
        assert matching, f"no matching ACVP group for {param_set}"
        checked = 0
        for g in matching:
            for t in g["tests"]:
                if t.get("context"):
                    continue
                pk = bytes.fromhex(t["pk"])
                msg = bytes.fromhex(t["message"])
                sig = bytes.fromhex(t["signature"])
                expected = bool(t["testPassed"])
                assert verify_fn(sig, msg, pk) is expected, f"tcId={t['tcId']}"
                checked += 1
        assert checked > 0

    @pytest.mark.parametrize(
        "set_name,verify_fn",
        [
            ("mldsa_65_verify_test", ml_dsa_65_verify),
            ("mldsa_87_verify_test", ml_dsa_87_verify),
        ],
    )
    def test_wycheproof_ml_dsa_verify(self, set_name, verify_fn):
        """Verify all empty-context Project Wycheproof vectors for ML-DSA-65 and ML-DSA-87."""
        groups = _load_wycheproof_or_skip(set_name)
        checked = 0
        for g in groups:
            pk = bytes.fromhex(g["publicKey"])
            for t in g["tests"]:
                if t.get("ctx"):
                    continue
                msg = bytes.fromhex(t["msg"])
                sig = bytes.fromhex(t["sig"])
                expected_valid = t["result"] == "valid"
                try:
                    got = verify_fn(sig, msg, pk)
                except ValueError:
                    assert not expected_valid, f"valid tcId={t['tcId']} raised ValueError"
                    checked += 1
                    continue
                assert got is expected_valid, f"{set_name} tcId={t['tcId']} expected {expected_valid}"
                checked += 1
        assert checked >= 200


class TestSLHDSAOfficialVectors:
    """NIST ACVP FIPS 205 SLH-DSA verification tests."""

    @pytest.mark.parametrize(
        "param_id,acvp_name",
        [
            (32, "SLH-DSA-SHAKE-128s"),
            (33, "SLH-DSA-SHA2-128s"),
            (34, "SLH-DSA-SHAKE-256s"),
        ],
    )
    def test_acvp_slh_dsa_sigver(self, param_id, acvp_name):
        """Verify pure external no-context SLH-DSA cases from NIST ACVP SLH-DSA-sigVer-FIPS205."""
        groups = _load_acvp_or_skip("SLH-DSA-sigVer-FIPS205")
        matching = [
            g
            for g in groups
            if g.get("parameterSet") == acvp_name
            and g.get("signatureInterface") == "external"
            and g.get("preHash") == "pure"
        ]
        assert matching, f"no matching ACVP group for {acvp_name}"
        checked = 0
        for g in matching:
            for t in g["tests"]:
                if t.get("context"):
                    continue
                pk = bytes.fromhex(t["pk"])
                msg = bytes.fromhex(t["message"])
                sig = bytes.fromhex(t["signature"])
                expected = bool(t["testPassed"])
                assert slh_dsa_verify(param_id, sig, msg, pk) is expected, (
                    f"{acvp_name} tcId={t['tcId']}"
                )
                checked += 1
        assert checked > 0
