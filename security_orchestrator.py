"""Orchestrateur unifié de simulation pour la chaîne de défense en profondeur.

Relie :
  1) puf_insert.py    : réponse capacitive et quantification binaire (144 bits = 18 octets)
  2) cavity_marker.py : signature spectrale (omega_ghz, Q, g^(2)(0))
  3) secure_element.py: défi-réponse HMAC, détection de rejeu, cascade et zeroization logique

Note : simulation logicielle déterministe destinée à tester les seuils et
la propagation d'état entre couches (non une implémentation matérielle certifiée).

Usage :
    python3 security_orchestrator.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from typing import Mapping, Sequence

import cavity_marker as cm
import puf_insert as puf
import secure_element as se


def bits_to_bytes(bit_sequence: Sequence[int]) -> bytes:
    """Empaquette une suite de bits (multiple de 8) en octets immuables."""
    if len(bit_sequence) % 8 != 0:
        raise ValueError("La longueur de la suite de bits doit être un multiple de 8.")
    out = bytearray(len(bit_sequence) // 8)
    for i, bit in enumerate(bit_sequence):
        if bit not in (0, 1):
            raise ValueError(f"Bit invalide à l'index {i} : {bit}")
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


@dataclass(frozen=True)
class EnrolledAssembly:
    """État d'enrôlement immuable d'un assemblage simulé."""
    device: puf.Device
    enrolled_bits: tuple[int, ...]
    enrolled_puf_bytes: bytes
    enrolled_cavity: Mapping[str, float]
    puf_correction_bits: int


def enroll_assembly(
    particles: int = 6000,
    seed: int = 7,
    break_spread: float = puf.DEFAULT_BREAK_SPREAD_UM,
    puf_correction_bits: int = puf.DEFAULT_CORRECTION,
    emitters: int = cm.EMITTERS,
    q_factor: float = cm.Q_FACTOR,
    mode_volume: float = cm.MODE_VOLUME,
) -> EnrolledAssembly:
    """Enrôle l'insert PUF et le marqueur en cavité à contrainte nulle."""
    device = puf.build_device(particles=particles, seed=seed, break_spread=break_spread)
    enrolled_bits = puf.bits(device, puf.response(device, 0.0))
    enrolled_puf_bytes = bits_to_bytes(enrolled_bits)
    enrolled_cavity = cm.signature(emitters=emitters, q=q_factor, volume=mode_volume, strain=0.0)

    return EnrolledAssembly(
        device=device,
        enrolled_bits=enrolled_bits,
        enrolled_puf_bytes=enrolled_puf_bytes,
        enrolled_cavity=enrolled_cavity,
        puf_correction_bits=puf_correction_bits,
    )


def evaluate_assembly_step(
    enrolled: EnrolledAssembly,
    element: se.SecureElement,
    challenge_nonce: bytes,
    delta_um: float = 0.0,
    cavity_strain: float = 0.0,
    emitters: int = cm.EMITTERS,
    q_factor: float = cm.Q_FACTOR,
    mode_volume: float = cm.MODE_VOLUME,
    barrier_intact: bool = True,
    active_reaction_intact: bool = True,
) -> dict[str, object]:
    """Évalue toutes les couches pour un état mécanique/optique donné."""
    status_barrier = "intact" if barrier_intact else "rompu"

    measured_bits = puf.bits(enrolled.device, puf.response(enrolled.device, delta_um))
    measured_puf_bytes = bits_to_bytes(measured_bits)
    hamming_dist = puf.hamming(enrolled.enrolled_bits, measured_bits)
    puf_ok = hamming_dist <= enrolled.puf_correction_bits
    status_puf = "intact" if puf_ok else "rompu"

    candidate_cavity = cm.signature(
        emitters=emitters,
        q=q_factor,
        volume=mode_volume,
        strain=cavity_strain,
    )
    cavity_verdict = cm.compare(enrolled.enrolled_cavity, candidate_cavity)
    cavity_ok = bool(cavity_verdict["signature_reproduite"])
    status_cavity = "intact" if cavity_ok else "rompu"

    pre_se_statuses = {
        "barriere mecanique": status_barrier,
        "insert puf": status_puf,
        "marqueur en cavite": status_cavity,
        "element securise": "rompu" if element.zeroized else "intact",
        "reaction active": "intact" if active_reaction_intact else "rompu",
    }
    cascade_result = se.cascade(pre_se_statuses)

    if cascade_result["zeroization_immediate"] and not element.zeroized:
        corrupted_probe = bytes(b ^ 0xFF for b in enrolled.enrolled_puf_bytes)
        se_outcome = element.challenge(challenge_nonce, corrupted_probe)
    else:
        se_outcome = element.challenge(challenge_nonce, measured_puf_bytes)

    final_statuses = {
        **pre_se_statuses,
        "element securise": "rompu" if element.zeroized else "intact",
    }
    final_cascade = se.cascade(final_statuses)

    return {
        "delta_um": delta_um,
        "cavity_strain": cavity_strain,
        "puf_hamming_bits": hamming_dist,
        "puf_seuil_bits": enrolled.puf_correction_bits,
        "cavity_deltas_relatifs": {
            k: round(float(v), 6) for k, v in cavity_verdict["deltas"].items()  # type: ignore[union-attr]
        },
        "couches": final_statuses,
        "cascade": final_cascade,
        "secure_element": se_outcome,
    }


def main(argv: Sequence[str] | None = None) -> int:
    _ = argv
    enrolled = enroll_assembly()
    private_key = hashlib.sha256(b"cle-maitresse-assemblage-01").digest()

    se_nominal = se.SecureElement(
        enrolled_response=enrolled.enrolled_puf_bytes,
        private_key=private_key,
        correction=enrolled.puf_correction_bits,
    )

    print("=" * 76)
    print("ORCHESTRATEUR UNIFIÉ — SIMULATION DE DÉFENSE EN PROFONDEUR")
    print("=" * 76)
    print(
        f"PUF: {enrolled.device.cells} bits ({len(enrolled.enrolled_puf_bytes)} octets) "
        f"| Seuil correction: {enrolled.puf_correction_bits} bits"
    )
    print(
        f"Cavité: omega={enrolled.enrolled_cavity['omega_ghz']:.1f} GHz, "
        f"Q={enrolled.enrolled_cavity['q']:.0f}, g2(0)={enrolled.enrolled_cavity['g2_0']:.4f}\n"
    )

    rapport_scenarios: list[dict[str, object]] = []

    scenarios_seq = (
        ("1. Nominal (serrage initial)", se.make_nonce(1), {"delta_um": 0.0, "cavity_strain": 0.0}),
        ("2. Rejeu du même nonce", se.make_nonce(1), {"delta_um": 0.0, "cavity_strain": 0.0}),
        ("3. Léger desserrage (0.5 µm)", se.make_nonce(2), {"delta_um": 0.5, "cavity_strain": 0.0}),
        ("4. Desserrage critique (8.0 µm)", se.make_nonce(3), {"delta_um": 8.0, "cavity_strain": 0.0}),
        ("5. Appel post-zeroization", se.make_nonce(4), {"delta_um": 0.0, "cavity_strain": 0.0}),
    )

    for titre, nonce, params in scenarios_seq:
        res = evaluate_assembly_step(enrolled, se_nominal, nonce, **params)
        rapport_scenarios.append({"scenario": titre, **res})
        print(
            f"{titre:<34} -> etat={res['cascade']['etat']:<6} "  # type: ignore[index]
            f"| SE={res['secure_element']['status']:<15} "      # type: ignore[index]
            f"| zeroized={se_nominal.zeroized}"
        )

    se_cavite = se.SecureElement(
        enrolled_response=enrolled.enrolled_puf_bytes,
        private_key=private_key,
        correction=enrolled.puf_correction_bits,
    )
    res_cavite = evaluate_assembly_step(
        enrolled,
        se_cavite,
        se.make_nonce(10),
        delta_um=0.0,
        cavity_strain=1000.0,
    )
    rapport_scenarios.append({"scenario": "6. Cavité sous contrainte (1000 µε)", **res_cavite})
    print(
        f"{'6. Cavité sous contrainte (1000)':<34} -> etat={res_cavite['cascade']['etat']:<6} "  # type: ignore[index]
        f"| SE={res_cavite['secure_element']['status']:<15} "                                 # type: ignore[index]
        f"| zeroized={se_cavite.zeroized}"
    )

    with open("rapport_security_orchestrator.json", "w", encoding="utf-8") as f:
        json.dump(
            {
                "modele": "simulation_logique_defense_en_profondeur",
                "note": "Simulation déterministe des seuils et de la cascade ; non une certification matérielle.",
                "scenarios": rapport_scenarios,
            },
            f,
            indent=2,
            ensure_ascii=False,
        )

    print("\nRapport exporté : rapport_security_orchestrator.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
