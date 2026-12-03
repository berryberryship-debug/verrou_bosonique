"""Insert PUF à dispersion stochastique : réponse capacitive et dérive de clé.

Modèle déterministe : un insert annulaire contient des particules dispersées
au frittage. Les électrodes découpent l'anneau en cellules ; la capacité d'une
cellule dépend de sa densité locale, de l'écrasement axial et de l'ouverture
des contacts entre particules. Un desserrage relâche la contrainte : les
contacts s'ouvrent de façon irréversible et la réponse se décale.

Usage :
    python3 puf_insert.py --particles 6000 --seed 7 --correction 12
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import sys
from dataclasses import dataclass
from typing import Sequence

RADIAL_BANDS: int = 6
SECTORS: int = 24
INNER_RADIUS: float = 0.9
OUTER_RADIUS: float = 1.6

COMPRESSION_GAIN_PER_UM: float = 0.001
CONTACT_LOSS: float = 0.6
QUANT_STEP: float = 0.05
DEFAULT_CORRECTION: int = 12
DEFAULT_BREAK_SPREAD_UM: float = 60.0
SWEEP_UM: tuple[float, ...] = (0.0, 0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0)


@dataclass(frozen=True)
class Device:
    particles: int
    seed: int
    cells: int
    density: tuple[float, ...]
    break_um: tuple[float, ...]
    dither: tuple[float, ...]


def build_device(
    particles: int = 6000,
    seed: int = 7,
    break_spread: float = DEFAULT_BREAK_SPREAD_UM,
) -> Device:
    """Disperse les particules et fige la géométrie de l'insert sous forme immuable."""
    if particles <= 0:
        raise ValueError("Le nombre de particules doit être strictement positif.")
    if break_spread <= 0.0:
        raise ValueError("La dispersion des aspérités doit être strictement positive.")

    rng = random.Random(seed)
    cells = RADIAL_BANDS * SECTORS
    counts = [0] * cells

    r_in_sq = INNER_RADIUS**2
    r_out_sq = OUTER_RADIUS**2
    r_delta = OUTER_RADIUS - INNER_RADIUS
    two_pi = 2.0 * math.pi

    for _ in range(particles):
        radius = math.sqrt(rng.uniform(r_in_sq, r_out_sq))
        angle = rng.uniform(0.0, two_pi)
        band = min(
            RADIAL_BANDS - 1,
            int((radius - INNER_RADIUS) / r_delta * RADIAL_BANDS),
        )
        sector = min(SECTORS - 1, int(angle / two_pi * SECTORS))
        counts[band * SECTORS + sector] += 1

    mean = sum(counts) / float(cells)
    density = tuple(float(count) / mean for count in counts)
    break_um = tuple(break_spread * rng.random() for _ in range(cells))
    dither = tuple(rng.random() for _ in range(cells))

    return Device(
        particles=particles,
        seed=seed,
        cells=cells,
        density=density,
        break_um=break_um,
        dither=dither,
    )


def response(device: Device, delta_um: float) -> tuple[float, ...]:
    """Calcule le vecteur capacitif pour une détente axiale donnée en micromètres."""
    if delta_um < 0.0:
        raise ValueError("La détente axiale doit être positive ou nulle.")
    if delta_um * COMPRESSION_GAIN_PER_UM >= 1.0:
        raise ValueError("Détente hors domaine : rupture de contact mécanique de l'insert.")

    compression = 1.0 - COMPRESSION_GAIN_PER_UM * delta_um
    loss_factor = 1.0 - CONTACT_LOSS

    return tuple(
        device.density[i] * (loss_factor if delta_um > device.break_um[i] else 1.0) * compression
        for i in range(device.cells)
    )


def bits(device: Device, values: Sequence[float]) -> tuple[int, ...]:
    """Quantification à seuil régulier avec motif de dither local."""
    if len(values) != device.cells:
        raise ValueError("La dimension du vecteur de valeurs ne correspond pas au nombre de cellules.")
    return tuple(
        int(math.floor((val + dith) / QUANT_STEP)) % 2
        for val, dith in zip(values, device.dither)
    )


def hamming(first: Sequence[int], second: Sequence[int]) -> int:
    """Distance de Hamming entre deux suites de bits."""
    if len(first) != len(second):
        raise ValueError("Les séquences doivent avoir la même longueur.")
    return sum(1 for a, b in zip(first, second) if a != b)


def key_from_bits(bit_sequence: Sequence[int]) -> str:
    """Dérive un condensat SHA-256 représentatif du vecteur binaire."""
    packed = "".join(str(bit) for bit in bit_sequence)
    return hashlib.sha256(packed.encode("ascii")).hexdigest()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Insert PUF : réponse capacitive, dérive de clé, seuil de desserrage."
    )
    parser.add_argument("--particles", type=int, default=6000, help="Nombre de particules dispersées.")
    parser.add_argument("--seed", type=int, default=7, help="Graine du générateur pseudo-aléatoire.")
    parser.add_argument(
        "--break-spread",
        type=float,
        default=DEFAULT_BREAK_SPREAD_UM,
        help="Dispersion des seuils d'ouverture des contacts (µm).",
    )
    parser.add_argument(
        "--correction",
        type=int,
        default=DEFAULT_CORRECTION,
        help="Capacité de correction d'erreurs (bits).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    device = build_device(args.particles, args.seed, args.break_spread)

    enrolled = bits(device, response(device, 0.0))
    enrolled_key = key_from_bits(enrolled)

    print(
        f"cellules={device.cells} particules={device.particles} "
        f"capacite_correction={args.correction} bits"
    )
    print(f"cle_enrolee={enrolled_key[:16]}...\n")
    print(f"{'detente_um':>10} {'derive':>9} {'ber':>7} {'distance':>9} {'etat':>14}")

    rows: list[dict[str, object]] = []

    for delta in SWEEP_UM:
        candidate = bits(device, response(device, delta))
        distance = hamming(enrolled, candidate)
        recovered = distance <= args.correction
        drift = delta * COMPRESSION_GAIN_PER_UM

        rows.append(
            {
                "delta_um": delta,
                "derive_capacitive": round(drift, 6),
                "ber": round(distance / device.cells, 4),
                "distance": distance,
                "cle_derivee": recovered,
            }
        )

        state = "clé dérivée" if recovered else "clé perdue"
        print(f"{delta:>10.2f} {drift:>9.4f} {distance / device.cells:>7.3f} {distance:>9d} {state:>14}")

    lost = [row for row in rows if not row["cle_derivee"]]
    threshold = lost[0]["delta_um"] if lost else None

    print(
        "\n"
        + json.dumps(
            {
                "cellules": device.cells,
                "capacite_correction_bits": args.correction,
                "seuil_de_perte_um": threshold,
                "cle_enrolee": enrolled_key[:16] + "...",
                "serie": rows,
            },
            indent=2,
            ensure_ascii=False,
        )
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
