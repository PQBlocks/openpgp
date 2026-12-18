"""Tests for mk_pqcbom.generate() CycloneDX 1.6 CBOM compliance inventory."""

from __future__ import annotations

import json
import re

import pytest

from pqblocks_openpgp import mk_pqcbom
from pqblocks_openpgp.mk_pqcbom import generate


def test_generate_returns_dict():
    bom = generate()
    assert isinstance(bom, dict)


def test_cbom_format_verification_cyclonedx_header():
    bom = generate()
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"


def test_cbom_has_serial_number_urn_uuid():
    bom = generate()
    sn = bom.get("serialNumber", "")
    assert sn.startswith("urn:uuid:")
    uuid_part = sn[len("urn:uuid:") :]
    assert re.fullmatch(r"[0-9a-fA-F-]{36}", uuid_part), f"bad serialNumber uuid: {uuid_part}"


def test_cbom_serial_numbers_unique_across_calls():
    assert generate()["serialNumber"] != generate()["serialNumber"]


def test_cbom_has_metadata_with_tool_and_component():
    bom = generate()
    meta = bom["metadata"]
    assert isinstance(meta, dict)
    assert any(t.get("name") == "pqblocks-openpgp" for t in meta["tools"])
    assert meta["component"]["name"] == "pqblocks-openpgp"


def test_cbom_components_is_nonempty_list():
    bom = generate()
    comps = bom["components"]
    assert isinstance(comps, list)
    assert len(comps) > 0


def test_cbom_components_include_pqc_algorithms():
    bom = generate()
    names = {c["name"] for c in bom["components"]}
    assert "ML-KEM-768" in names
    assert "ML-DSA-65" in names
    assert any("SLH-DSA" in n for n in names)


def test_cbom_components_include_hybrid_classical():
    bom = generate()
    names = {c["name"] for c in bom["components"]}
    assert "X25519" in names
    assert "Ed25519" in names


def test_cbom_exclude_classical_flag():
    bom = generate(include_classical=False)
    names = {c["name"] for c in bom["components"]}
    assert "ML-KEM-768" in names
    assert "X25519" not in names
    assert "Ed25519" not in names


def _component_by_name(bom, name):
    for c in bom["components"]:
        if c["name"] == name:
            return c
    raise AssertionError(f"component {name!r} not found")


def test_component_has_crypto_properties_algorithm():
    bom = generate()
    for c in bom["components"]:
        cp = c["cryptoProperties"]
        assert cp["assetType"] == "algorithm"
        assert "algorithmProperties" in cp


def test_mlkem768_component_standards_and_cnsa():
    bom = generate()
    c = _component_by_name(bom, "ML-KEM-768")
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    assert props.get("standard") == "FIPS 203"
    assert props.get("cnsa2.0") == "approved"
    ap = c["cryptoProperties"]["algorithmProperties"]
    assert ap["primitive"] in ("KEM", "keme")
    assert ap.get("nistQuantumSecurityLevel") == 3


def test_mldsa65_component_standards_and_cnsa():
    bom = generate()
    c = _component_by_name(bom, "ML-DSA-65")
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    assert props.get("standard") == "FIPS 204"
    assert props.get("cnsa2.0") == "approved"
    ap = c["cryptoProperties"]["algorithmProperties"]
    assert ap["primitive"] in ("signature", "dsa")
    assert ap.get("nistQuantumSecurityLevel") == 3


def test_slhdsa_component_standards_and_cnsa():
    bom = generate()
    c = next(c for c in bom["components"] if "SLH-DSA" in c["name"])
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    assert props.get("standard") == "FIPS 205"
    assert props.get("cnsa2.0") == "approved"


def test_classical_x25519_cnsa_not_approved():
    bom = generate()
    c = _component_by_name(bom, "X25519")
    props = {p["name"]: p["value"] for p in c.get("properties", [])}
    assert props.get("cnsa2.0") != "approved"
    assert props.get("cnsa2.0") in ("legacy", "not-approved", "hybrid-only")


def test_every_component_has_pci_dss_4_mapping():
    bom = generate()
    for c in bom["components"]:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        assert "pci-dss-4.0" in props


def test_every_component_has_fips_mapping():
    bom = generate()
    for c in bom["components"]:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        assert "standard" in props


def test_pqc_components_pci_dss_satisfied():
    bom = generate()
    for c in bom["components"]:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        if props.get("cnsa2.0") == "approved":
            assert props.get("pci-dss-4.0") in ("satisfied", "compliant", "met")


def test_cbom_is_json_serializable():
    bom = generate()
    assert json.loads(json.dumps(bom)) == bom


def test_cbom_has_version_field():
    bom = generate()
    assert isinstance(bom.get("version"), int)


def test_generate_type_confusion_raises_type_error():
    with pytest.raises(TypeError):
        generate(include_classical="yes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        generate(include_classical=1)  # type: ignore[arg-type]


def test_generate_rejects_unknown_kwarg():
    with pytest.raises(TypeError):
        generate(bogus_option=True)  # type: ignore[call-arg]


def test_generate_component_count_matches_inventory():
    full = generate()
    pq_only = generate(include_classical=False)
    assert len(full["components"]) >= len(pq_only["components"])
    pq_names = {c["name"] for c in pq_only["components"]}
    assert {"ML-KEM-768", "ML-DSA-65"} <= pq_names
    assert mk_pqcbom.generate(include_classical=False)["specVersion"] == "1.6"
