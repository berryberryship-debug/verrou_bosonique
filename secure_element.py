"""Chaîne défi-réponse d'un élément sécurisé (SE) et mise à zéro (zeroization).

Ce module émule le comportement d'un Secure Element avec dérivation de KEK
(Key Encryption Key) via HMAC-SHA256, masquage de la clé privée maîtresse
et déclenchement irréversible de l'effacement en cas de bris de contrainte.

Usage :
    python3 secure_element.py --correction 24
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from typing import Mapping, Sequence

DEFAULT_CORRECTION: int = 24
SALT: bytes = b"insert-puf-v1"
LAYERS: tuple[str, ...] = (
    "barriere mecanique",
    "insert puf",
    "marqueur en cavite",
    "element securise",
    "reaction active",
)


def derive_kek(response_bytes: bytes, salt: bytes = SALT) -> bytes:
    """Dérive la KEK (Key Encryption Key) à partir de la réponse brute PUF."""
    return hmac.new(salt, response_bytes, hashlib.sha256).digest()


def keystream(kek: bytes, length: int) -> bytes:
    """Génère un flux d'octets pseudo-aléatoires pour le masquage de la clé."""
    blocks: list[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hmac.new(kek, b"wrap" + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def xor_bytes(first: bytes, second: bytes) -> bytes:
    """Opération XOR octet par octet."""
    if len(first) != len(second):
        raise ValueError("Les opérandes doivent avoir une taille identique.")
    return bytes(a ^ b for a, b in zip(first, second))


def bit_distance(first: bytes, second: bytes) -> int:
    """Distance de Hamming entre deux tableaux d'octets."""
    if len(first) != len(second):
        raise ValueError("Les tampons doivent avoir la même taille.")
    return sum((a ^ b).bit_count() for a, b in zip(first, second))


def flip_fraction(data: bytes, fraction: float) -> bytes:
    """Simule une perte de contrainte en inversant une fraction des bits."""
    if not 0.0 <= fraction <= 1.0:
        raise ValueError("La fraction d'erreur doit être comprise entre 0.0 et 1.0.")
    total_bits = len(data) * 8
    count = int(total_bits * fraction)
    buffer = bytearray(data)
    for i in range(count):
        buffer[i // 8] ^= 1 << (i % 8)
    return bytes(buffer)


def make_nonce(index: int) -> bytes:
    """Génère un défi déterministe pour les scénarios de test."""
    return hashlib.sha256(f"nonce-{index}".encode("ascii")).digest()


class SecureElement:
    """Modèle d'élément sécurisé avec mémoire volatile protégée et zeroization."""

    def __init__(
        self,
        enrolled_response: bytes,
        private_key: bytes,
        correction: int = DEFAULT_CORRECTION,
    ) -> None:
        if correction <= 0:
            raise ValueError("La capacité de correction doit être strictement positive.")
        self._enrolled: bytes = bytes(enrolled_response)
        self._kek: bytes = derive_kek(self._enrolled)
        self._wrapped: bytes = xor_bytes(private_key, keystream(self._kek, len(private_key)))
        self._key_len: int = len(private_key)
        self._correction: int = correction
        self._counter: int = 0
        self._seen: set[bytes] = set()
        self._zeroized: bool = False

    @property
    def zeroized(self) -> bool:
        return self._zeroized

    def _wipe(self) -> None:
        """Efface définitivement les secrets en mémoire volatile."""
        self._kek = bytes(len(self._kek))
        self._wrapped = bytes(self._key_len)
        self._seen.clear()
        self._counter = 0
        self._zeroized = True

    def challenge(self, challenge_nonce: bytes, measured_response: bytes) -> dict[str, object]:
        """Traite un défi aléatoire et ne renvoie un MAC que si la PUF est intègre."""
        if self._zeroized:
            return {"status": "zeroized", "mac": None}

        if challenge_nonce in self._seen:
            return {"status": "replay_rejected", "mac": None}

        distance = bit_distance(self._enrolled, bytes(measured_response))
        if distance > self._correction:
            self._wipe()
            return {
                "status": "puf_mismatch",
                "bits_ecart": distance,
                "seuil": self._correction,
                "zeroized": True,
                "mac": None,
            }

        unwrapped_key = xor_bytes(self._wrapped, keystream(self._kek, self._key_len))
        self._counter += 1
        mac = hmac.new(
            unwrapped_key,
            challenge_nonce + self._counter.to_bytes(4, "big"),
            hashlib.sha256,
        )

        self._seen.add(challenge_nonce)

        return {
            "status": "ok",
            "bits_ecart": distance,
            "compteur": self._counter,
            "mac": mac.hexdigest()[:16],
        }


def cascade(statuses: Mapping[str, str]) -> dict[str, object]:
    """Dégradation en cascade : une rupture unitaire entraîne la rupture globale."""
    broken = [name for name in LAYERS if statuses.get(name) == "rompu"]
    return {
        "etat": "rompu" if broken else "intact",
        "couches_rompues": broken,
        "zeroization_immediate": bool(broken),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Défi-réponse d'un élément sécurisé, rejeu et zeroization."
    )
    parser.add_argument(
        "--correction",
        type=int,
        default=DEFAULT_CORRECTION,
        help="Bits corrigeables avant rupture de chaîne.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    enrolled = hashlib.sha256(b"insert-fabrique-0001").digest()
    private_key = hashlib.sha256(b"cle-privee-application").digest()
    element = SecureElement(enrolled, private_key, args.correction)

    scenarios = (
        ("démarrage nominal", make_nonce(1), enrolled),
        ("nonce rejoué", make_nonce(1), enrolled),
        ("insert desserré à 25%", make_nonce(2), flip_fraction(enrolled, 0.25)),
        ("appel après effacement", make_nonce(3), enrolled),
    )

    print(f"bits_enrolés={len(enrolled) * 8} correction={args.correction} bits\n")

    results: list[dict[str, object]] = []

    for label, challenge_nonce, measured in scenarios:
        outcome = element.challenge(challenge_nonce, measured)
        results.append({"scenario": label, **outcome})
        print(f"{label:<26} -> {json.dumps(outcome, ensure_ascii=False)}")

    print("\ncascade, assemblage intact :")
    print(json.dumps(cascade({name: "intact" for name in LAYERS}), indent=2, ensure_ascii=False))

    print("\ncascade, cavité altérée :")
    print(
        json.dumps(
            cascade({**{name: "intact" for name in LAYERS}, "marqueur en cavite": "rompu"}),
            indent=2,
            ensure_ascii=False,
        )
    )

    print(
        "\n"
        + json.dumps(
            {"zeroized": element.zeroized, "scenarios": results},
            indent=2,
            ensure_ascii=False,
        )
    )

    return 0


if __name__ == "__main__":
    sys.exit(main())
