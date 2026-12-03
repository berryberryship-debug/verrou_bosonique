"""Marqueur bosonique en microcavité : signature spectrale et fonction g^(2)(0).

Un mode confiné de facteur de qualité Q porte N émetteurs (centres NV/SiV).
Le couplage collectif fixe la fraction d'émission coopérative ; une contrainte
résiduelle décale la résonance et dégrade le facteur de qualité.

Usage :
    python3 cavity_marker.py --emitters 40 --q 20000 --volume 0.6
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from typing import Mapping, Sequence

EMITTERS: int = 40
Q_FACTOR: float = 20000.0
MODE_VOLUME: float = 0.6
COUPLING_G0_GHZ: float = 1.2
EMITTER_LINEWIDTH_GHZ: float = 0.016
OMEGA0_GHZ: float = 470000.0
STRAIN_COEFF: float = 5e-7
STRAIN_LIMIT: float = 800.0

TOLERANCES: dict[str, float] = {
    "omega_ghz": 1e-4,
    "q": 0.02,
    "g2_0": 0.01,
    "coupling_ghz": 0.01,
}
STRAIN_SWEEP: tuple[float, ...] = (0.0, 50.0, 200.0, 500.0, 1000.0, 2000.0)


def signature(
    emitters: int = EMITTERS,
    q: float = Q_FACTOR,
    volume: float = MODE_VOLUME,
    strain: float = 0.0,
) -> dict[str, float]:
    """Calcule le triplet (résonance, Q effectif, g^(2)(0)) de la cavité."""
    if emitters < 1:
        raise ValueError("La cavité doit porter au moins un émetteur.")
    if q <= 0.0 or volume <= 0.0:
        raise ValueError("Q et le volume de mode doivent être strictement positifs.")
    if strain < 0.0:
        raise ValueError("La microdéformation doit être positive ou nulle.")

    coupling = COUPLING_G0_GHZ / math.sqrt(volume)
    kappa = OMEGA0_GHZ / q
    cooperativity = 4.0 * float(emitters) * (coupling**2) / (kappa * EMITTER_LINEWIDTH_GHZ)

    cooperative_fraction = cooperativity / (1.0 + cooperativity)
    g2_0 = 1.0 - (cooperative_fraction / float(emitters))

    omega = OMEGA0_GHZ * (1.0 - STRAIN_COEFF * strain)
    q_effective = q / (1.0 + (strain / STRAIN_LIMIT) ** 2)

    return {
        "omega_ghz": omega,
        "q": q_effective,
        "g2_0": g2_0,
        "cooperativity": cooperativity,
        "coupling_ghz": coupling,
    }


def compare(
    enrolled: Mapping[str, float],
    candidate: Mapping[str, float],
    tolerances: Mapping[str, float] = TOLERANCES,
) -> dict[str, object]:
    """Évalue l'écart relatif sur chaque composante spectrale de la signature."""
    deltas: dict[str, float] = {}
    matched = True

    for field, tolerance in tolerances.items():
        if field not in enrolled or field not in candidate:
            raise KeyError(f"Champ manquant pour la comparaison : {field}")
        reference = enrolled[field]
        if reference == 0.0:
            delta = abs(candidate[field])
        else:
            delta = abs(candidate[field] - reference) / abs(reference)

        deltas[field] = delta
        if delta > tolerance:
            matched = False

    return {"deltas": deltas, "signature_reproduite": matched}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Signature d'une cavité à marqueur bosonique et détection de clone."
    )
    parser.add_argument("--emitters", type=int, default=EMITTERS, help="Nombre d'émetteurs couplés.")
    parser.add_argument("--q", type=float, default=Q_FACTOR, help="Facteur de qualité intrinsèque.")
    parser.add_argument(
        "--volume",
        type=float,
        default=MODE_VOLUME,
        help="Volume de mode effectif (en lambda^3).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    enrolled = signature(args.emitters, args.q, args.volume, 0.0)

    print(
        f"émetteurs={args.emitters} Q={args.q:g} V={args.volume:g} lambda^3 "
        f"couplage={enrolled['coupling_ghz']:.3f} GHz "
        f"coopérativité={enrolled['cooperativity']:.0f}"
    )
    print(f"signature_enrôlée={json.dumps({k: round(v, 6) for k, v in enrolled.items()})}\n")
    print(f"{'microdef':>10} {'omega_GHz':>14} {'Q_eff':>9} {'g2_0':>8} {'verdict':>20}")

    for strain in STRAIN_SWEEP:
        candidate = signature(args.emitters, args.q, args.volume, strain)
        verdict = compare(enrolled, candidate)
        state = "signature tenue" if verdict["signature_reproduite"] else "signature altérée"
        print(
            f"{strain:>10.0f} {candidate['omega_ghz']:>14.3f} "
            f"{candidate['q']:>9.0f} {candidate['g2_0']:>8.4f} {state:>20}"
        )

    clones = (
        ("copie à volume +3%", 1.03, 1.0),
        ("copie à Q divisé par 4", 1.0, 0.25),
        ("copie conforme (témoin)", 1.0, 1.0),
    )

    print()
    for label, volume_scale, q_scale in clones:
        replica = signature(
            args.emitters,
            args.q * q_scale,
            args.volume * volume_scale,
            0.0,
        )
        verdict = compare(enrolled, replica)
        state = "acceptée" if verdict["signature_reproduite"] else "refusée"
        print(
            f"{label:<26} omega={replica['omega_ghz']:.3f} "
            f"g2_0={replica['g2_0']:.4f} -> {state}"
        )

    print(
        "\n"
        + json.dumps(
            {
                "signature_enrolee": enrolled,
                "tolerances_relatives": TOLERANCES,
                "note": "g^(2)(0) est calculé par interpolation coopérative canonique.",
            },
            indent=2,
            ensure_ascii=False,
        )
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
