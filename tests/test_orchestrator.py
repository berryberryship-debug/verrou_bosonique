"""Tests unitaires de security_orchestrator.py."""

from __future__ import annotations

import json

import pytest

import cavity_marker as cm
import puf_insert as puf
import secure_element as se
import security_orchestrator as orch


# ----- bits_to_bytes -----

def test_bits_to_bytes_rejects_bad_length() -> None:
    with pytest.raises(ValueError, match="multiple de 8"):
        orch.bits_to_bytes((0, 1, 0))


def test_bits_to_bytes_rejects_invalid_bit() -> None:
    with pytest.raises(ValueError, match="Bit invalide"):
        orch.bits_to_bytes((0, 1, 2, 0, 0, 0, 0, 0))


def test_bits_to_bytes_packs_lsb_first() -> None:
    # Le bit le moins significatif est index 0
    assert orch.bits_to_bytes((1, 0, 0, 0, 0, 0, 0, 0)) == b"\x01"
    assert orch.bits_to_bytes((0, 1, 0, 0, 0, 0, 0, 0)) == b"\x02"
    assert orch.bits_to_bytes((1, 1, 1, 1, 1, 1, 1, 1)) == b"\xff"
    assert orch.bits_to_bytes((0, 0, 0, 0, 0, 0, 0, 0)) == b"\x00"


# ----- enroll_assembly -----

def test_enroll_assembly_expected_geometry() -> None:
    enrolled = orch.enroll_assembly(particles=200, seed=42)
    assert enrolled.device.cells == 144
    assert len(enrolled.enrolled_bits) == 144
    assert len(enrolled.enrolled_puf_bytes) == 18
    assert set(enrolled.enrolled_cavity) >= {"omega_ghz", "q", "g2_0"}


def test_enroll_assembly_deterministic() -> None:
    a = orch.enroll_assembly(particles=200, seed=42)
    b = orch.enroll_assembly(particles=200, seed=42)
    assert a.enrolled_bits == b.enrolled_bits
    assert a.enrolled_puf_bytes == b.enrolled_puf_bytes
    assert dict(a.enrolled_cavity) == dict(b.enrolled_cavity)


# ----- evaluate_assembly_step -----

@pytest.fixture
def assembly() -> orch.EnrolledAssembly:
    return orch.enroll_assembly(particles=200, seed=42)


@pytest.fixture
def fresh_element(assembly: orch.EnrolledAssembly) -> se.SecureElement:
    return se.SecureElement(
        enrolled_response=assembly.enrolled_puf_bytes,
        private_key=b"test-key",
        correction=assembly.puf_correction_bits,
    )


def test_step_nominal_all_intact(assembly, fresh_element) -> None:
    result = orch.evaluate_assembly_step(
        assembly, fresh_element, challenge_nonce=se.make_nonce(1)
    )
    assert result["couches"]["insert puf"] == "intact"
    assert result["couches"]["marqueur en cavite"] == "intact"
    assert result["couches"]["barriere mecanique"] == "intact"
    assert result["cascade"]["etat"] == "intact"
    assert result["secure_element"]["status"] == "ok"


def test_step_replay_rejected(assembly, fresh_element) -> None:
    nonce = se.make_nonce(1)
    orch.evaluate_assembly_step(assembly, fresh_element, challenge_nonce=nonce)
    result = orch.evaluate_assembly_step(assembly, fresh_element, challenge_nonce=nonce)
    assert result["secure_element"]["status"] == "replay_rejected"


def test_step_critical_desserrage_breaks_puf(assembly, fresh_element) -> None:
    result = orch.evaluate_assembly_step(
        assembly, fresh_element, challenge_nonce=se.make_nonce(2), delta_um=8.0
    )
    # Le desserrage à 8 µm dépasse largement la correction (12 bits)
    assert result["couches"]["insert puf"] == "rompu"
    assert result["cascade"]["etat"] == "rompu"
    assert fresh_element.zeroized is True


def test_step_cavity_strain_breaks_cavity(assembly) -> None:
    element = se.SecureElement(
        enrolled_response=assembly.enrolled_puf_bytes,
        private_key=b"test-key",
        correction=assembly.puf_correction_bits,
    )
    result = orch.evaluate_assembly_step(
        assembly, element, challenge_nonce=se.make_nonce(10), cavity_strain=1000.0
    )
    assert result["couches"]["marqueur en cavite"] == "rompu"
    assert result["cascade"]["etat"] == "rompu"
    assert element.zeroized is True


def test_step_barrier_broken_triggers_zeroization(assembly) -> None:
    element = se.SecureElement(
        enrolled_response=assembly.enrolled_puf_bytes,
        private_key=b"test-key",
        correction=assembly.puf_correction_bits,
    )
    result = orch.evaluate_assembly_step(
        assembly, element, challenge_nonce=se.make_nonce(11), barrier_intact=False
    )
    assert result["couches"]["barriere mecanique"] == "rompu"
    assert result["cascade"]["etat"] == "rompu"
    assert element.zeroized is True


def test_step_after_zeroization_short_circuits(assembly, fresh_element) -> None:
    orch.evaluate_assembly_step(
        assembly, fresh_element, challenge_nonce=se.make_nonce(1), delta_um=16.0
    )
    assert fresh_element.zeroized
    result = orch.evaluate_assembly_step(
        assembly, fresh_element, challenge_nonce=se.make_nonce(2)
    )
    assert result["secure_element"]["status"] == "zeroized"
    assert result["couches"]["element securise"] == "rompu"


# ----- test d'intégration : main() -----

def test_main_writes_report(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    rc = orch.main(argv=None)
    assert rc == 0
    report_path = tmp_path / "rapport_security_orchestrator.json"
    assert report_path.exists()
    payload = json.loads(report_path.read_text(encoding="utf-8"))
    assert payload["modele"] == "simulation_logique_defense_en_profondeur"
    assert isinstance(payload["scenarios"], list)
    assert len(payload["scenarios"]) >= 6
