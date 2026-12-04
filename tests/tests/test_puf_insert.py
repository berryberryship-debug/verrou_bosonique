"""Tests unitaires de puf_insert.py."""

from __future__ import annotations

import hashlib

import pytest

import puf_insert as puf


# ----- build_device -----

def test_build_device_rejects_zero_particles() -> None:
    with pytest.raises(ValueError, match="particules"):
        puf.build_device(particles=0)


def test_build_device_rejects_negative_particles() -> None:
    with pytest.raises(ValueError, match="particules"):
        puf.build_device(particles=-10)


def test_build_device_rejects_nonpositive_spread() -> None:
    with pytest.raises(ValueError, match="dispersion"):
        puf.build_device(particles=100, break_spread=0.0)


def test_build_device_expected_geometry() -> None:
    device = puf.build_device(particles=100, seed=1)
    assert device.cells == puf.RADIAL_BANDS * puf.SECTORS == 144
    assert len(device.density) == device.cells
    assert len(device.break_um) == device.cells
    assert len(device.dither) == device.cells


def test_build_device_deterministic_with_seed() -> None:
    a = puf.build_device(particles=500, seed=123)
    b = puf.build_device(particles=500, seed=123)
    assert a.density == b.density
    assert a.break_um == b.break_um
    assert a.dither == b.dither


def test_build_device_seed_changes_output() -> None:
    a = puf.build_device(particles=500, seed=1)
    b = puf.build_device(particles=500, seed=2)
    assert a.density != b.density


# ----- response -----

def test_response_rejects_negative_delta() -> None:
    device = puf.build_device(particles=100, seed=1)
    with pytest.raises(ValueError, match="détente"):
        puf.response(device, -1.0)


def test_response_rejects_out_of_domain() -> None:
    device = puf.build_device(particles=100, seed=1)
    with pytest.raises(ValueError, match="hors domaine"):
        puf.response(device, 1.0 / puf.COMPRESSION_GAIN_PER_UM + 1.0)


def test_response_at_zero_is_reference() -> None:
    device = puf.build_device(particles=100, seed=1)
    resp = puf.response(device, 0.0)
    # À delta=0 : compression=1, aucun contact rompu, donc response == density
    assert resp == device.density


def test_response_non_increasing_in_delta() -> None:
    device = puf.build_device(particles=500, seed=42)
    deltas = (0.0, 0.25, 1.0, 4.0, 16.0)
    previous = puf.response(device, deltas[0])
    for d in deltas[1:]:
        current = puf.response(device, d)
        for prev_val, cur_val in zip(previous, current):
            assert cur_val <= prev_val + 1e-12
        previous = current


def test_response_length_matches_cells() -> None:
    device = puf.build_device(particles=100, seed=1)
    assert len(puf.response(device, 0.0)) == device.cells


# ----- bits -----

def test_bits_rejects_mismatched_length() -> None:
    device = puf.build_device(particles=100, seed=1)
    with pytest.raises(ValueError, match="dimension"):
        puf.bits(device, (0.0,))


def test_bits_are_binary() -> None:
    device = puf.build_device(particles=100, seed=1)
    bits = puf.bits(device, puf.response(device, 0.0))
    assert len(bits) == device.cells
    assert set(bits) <= {0, 1}


def test_bits_deterministic() -> None:
    device = puf.build_device(particles=100, seed=1)
    resp = puf.response(device, 0.0)
    assert puf.bits(device, resp) == puf.bits(device, resp)


# ----- hamming -----

def test_hamming_rejects_mismatched_length() -> None:
    with pytest.raises(ValueError, match="même longueur"):
        puf.hamming((0, 1, 0), (0, 1))


def test_hamming_zero_for_identical() -> None:
    assert puf.hamming((0, 1, 1, 0), (0, 1, 1, 0)) == 0


def test_hamming_max_for_flipped() -> None:
    assert puf.hamming((0, 0, 0, 0), (1, 1, 1, 1)) == 4


def test_hamming_partial() -> None:
    assert puf.hamming((0, 1, 0, 1), (0, 0, 1, 1)) == 2


# ----- key_from_bits -----

def test_key_from_bits_is_sha256() -> None:
    bits = (0, 1, 0, 1, 1, 0, 1, 0)
    expected = hashlib.sha256(b"01011010").hexdigest()
    assert puf.key_from_bits(bits) == expected


def test_key_from_bits_different_for_different_bits() -> None:
    assert puf.key_from_bits((0, 0)) != puf.key_from_bits((1, 1))
