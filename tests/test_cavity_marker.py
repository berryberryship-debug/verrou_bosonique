"""Tests unitaires de cavity_marker.py."""

from __future__ import annotations

import pytest

import cavity_marker as cm


# ----- signature -----

def test_signature_rejects_zero_emitters() -> None:
    with pytest.raises(ValueError, match="émetteur"):
        cm.signature(emitters=0)


def test_signature_rejects_nonpositive_q() -> None:
    with pytest.raises(ValueError, match="Q et le volume"):
        cm.signature(q=0.0)


def test_signature_rejects_nonpositive_volume() -> None:
    with pytest.raises(ValueError, match="Q et le volume"):
        cm.signature(volume=-0.1)


def test_signature_rejects_negative_strain() -> None:
    with pytest.raises(ValueError, match="microdéformation"):
        cm.signature(strain=-1.0)


def test_signature_fields_present() -> None:
    sig = cm.signature()
    assert set(sig) == {"omega_ghz", "q", "g2_0", "cooperativity", "coupling_ghz"}


def test_signature_omega_at_zero_strain() -> None:
    sig = cm.signature(strain=0.0)
    assert sig["omega_ghz"] == cm.OMEGA0_GHZ


def test_signature_q_reduces_with_strain() -> None:
    low = cm.signature(strain=0.0)
    high = cm.signature(strain=1000.0)
    assert high["q"] < low["q"]
    assert high["omega_ghz"] < low["omega_ghz"]


def test_signature_g2_0_bounded() -> None:
    for n in (1, 10, 40, 100):
        sig = cm.signature(emitters=n)
        assert 0.0 <= sig["g2_0"] <= 1.0


def test_signature_cooperativity_scales_with_emitters() -> None:
    a = cm.signature(emitters=10)
    b = cm.signature(emitters=20)
    # cooperativity = 4 * N * g^2 / (kappa * gamma) — linéaire en N
    assert b["cooperativity"] == pytest.approx(2.0 * a["cooperativity"], rel=1e-9)


def test_signature_coupling_scales_with_volume() -> None:
    a = cm.signature(volume=1.0)
    b = cm.signature(volume=4.0)
    # coupling = g0 / sqrt(V)
    assert b["coupling_ghz"] == pytest.approx(a["coupling_ghz"] / 2.0, rel=1e-9)


# ----- compare -----

def test_compare_identical_signatures_matched() -> None:
    sig = cm.signature()
    verdict = cm.compare(sig, sig)
    assert verdict["signature_reproduite"] is True
    assert all(d == 0.0 for d in verdict["deltas"].values())


def test_compare_detects_strain() -> None:
    enrolled = cm.signature(strain=0.0)
    candidate = cm.signature(strain=1000.0)
    verdict = cm.compare(enrolled, candidate)
    assert verdict["signature_reproduite"] is False
    assert verdict["deltas"]["q"] > cm.TOLERANCES["q"]
    assert verdict["deltas"]["omega_ghz"] > cm.TOLERANCES["omega_ghz"]


def test_compare_small_strain_tolerated() -> None:
    enrolled = cm.signature(strain=0.0)
    candidate = cm.signature(strain=50.0)
    assert cm.compare(enrolled, candidate)["signature_reproduite"] is True


def test_compare_raises_on_missing_field() -> None:
    with pytest.raises(KeyError):
        cm.compare({"omega_ghz": 1.0}, {"omega_ghz": 1.0, "q": 1.0}, {"q": 0.1})


def test_compare_handles_zero_reference() -> None:
    # Le code traite le cas référence nulle via un delta absolu
    enrolled = {"q": 0.0}
    candidate = {"q": 0.05}
    verdict = cm.compare(enrolled, candidate, tolerances={"q": 0.1})
    assert verdict["signature_reproduite"] is True
    assert verdict["deltas"]["q"] == pytest.approx(0.05)
