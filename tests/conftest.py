"""Fixtures partagées et configuration de sys.path pour pytest."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Permet l'import des modules du dépôt (puf_insert, cavity_marker, ...) depuis tests/
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import cavity_marker as cm  # noqa: E402
import puf_insert as puf  # noqa: E402
import secure_element as se  # noqa: E402


@pytest.fixture
def small_device() -> puf.Device:
    """Insert PUF rapide à construire pour les tests unitaires."""
    return puf.build_device(particles=200, seed=42, break_spread=puf.DEFAULT_BREAK_SPREAD_UM)


@pytest.fixture
def enrolled_puf_bytes(small_device: puf.Device) -> bytes:
    """Réponse PUF enrôlée à contrainte nulle, empaquetée en octets (18 octets attendus)."""
    bits = puf.bits(small_device, puf.response(small_device, 0.0))
    # 144 bits = multiple de 8, empaquetage direct
    out = bytearray(len(bits) // 8)
    for i, bit in enumerate(bits):
        if bit:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


@pytest.fixture
def private_key() -> bytes:
    """Clé privée factice pour les tests."""
    import hashlib

    return hashlib.sha256(b"test-private-key").digest()


@pytest.fixture
def enrolled_cavity() -> dict[str, float]:
    """Signature de cavité de référence (contrainte nulle)."""
    return cm.signature(
        emitters=cm.EMITTERS,
        q=cm.Q_FACTOR,
        volume=cm.MODE_VOLUME,
        strain=0.0,
    )
