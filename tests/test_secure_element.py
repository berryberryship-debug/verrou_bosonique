"""Tests unitaires de secure_element.py."""

from __future__ import annotations

import pytest

import secure_element as se


# ----- derive_kek -----

def test_derive_kek_deterministic() -> None:
    resp = b"some-puf-response"
    assert se.derive_kek(resp) == se.derive_kek(resp)


def test_derive_kek_changes_with_salt() -> None:
    resp = b"some-puf-response"
    assert se.derive_kek(resp, b"a") != se.derive_kek(resp, b"b")


def test_derive_kek_changes_with_response() -> None:
    assert se.derive_kek(b"x") != se.derive_kek(b"y")


# ----- keystream -----

def test_keystream_length() -> None:
    kek = se.derive_kek(b"r")
    for n in (0, 1, 31, 32, 33, 100):
        assert len(se.keystream(kek, n)) == n


def test_keystream_deterministic() -> None:
    kek = se.derive_kek(b"r")
    assert se.keystream(kek, 64) == se.keystream(kek, 64)


# ----- xor_bytes -----

def test_xor_bytes_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="taille identique"):
        se.xor_bytes(b"a", b"bb")


def test_xor_bytes_involution() -> None:
    a = b"hello"
    b = b"world"
    assert se.xor_bytes(a, se.xor_bytes(a, b)) == b


def test_xor_bytes_self_is_zero() -> None:
    a = b"\x01\x02\x03"
    assert se.xor_bytes(a, a) == b"\x00\x00\x00"


# ----- bit_distance -----

def test_bit_distance_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="même taille"):
        se.bit_distance(b"a", b"bb")


def test_bit_distance_identical_is_zero() -> None:
    assert se.bit_distance(b"\x00\xff", b"\x00\xff") == 0


def test_bit_distance_all_flipped() -> None:
    assert se.bit_distance(b"\x00\x00", b"\xff\xff") == 16


def test_bit_distance_partial() -> None:
    assert se.bit_distance(b"\x00", b"\x0f") == 4


# ----- flip_fraction -----

def test_flip_fraction_rejects_out_of_range() -> None:
    with pytest.raises(ValueError, match="fraction"):
        se.flip_fraction(b"\x00", -0.1)
    with pytest.raises(ValueError, match="fraction"):
        se.flip_fraction(b"\x00", 1.1)


def test_flip_fraction_zero_is_identity() -> None:
    data = b"\xab\xcd"
    assert se.flip_fraction(data, 0.0) == data


def test_flip_fraction_one_flips_all() -> None:
    data = b"\x00\xff"
    flipped = se.flip_fraction(data, 1.0)
    assert flipped == b"\xff\x00"


# ----- make_nonce -----

def test_make_nonce_deterministic() -> None:
    assert se.make_nonce(1) == se.make_nonce(1)


def test_make_nonce_different_per_index() -> None:
    assert se.make_nonce(1) != se.make_nonce(2)


def test_make_nonce_length() -> None:
    assert len(se.make_nonce(0)) == 32  # SHA-256 digest


# ----- SecureElement -----

def test_secure_element_rejects_nonpositive_correction(enrolled_puf_bytes, private_key) -> None:
    with pytest.raises(ValueError, match="correction"):
        se.SecureElement(enrolled_puf_bytes, private_key, correction=0)


def test_challenge_ok_returns_mac(enrolled_puf_bytes, private_key) -> None:
    element = se.SecureElement(enrolled_puf_bytes, private_key, correction=24)
    outcome = element.challenge(se.make_nonce(1), enrolled_puf_bytes)
    assert outcome["status"] == "ok"
    assert outcome["mac"] is not None
    assert outcome["compteur"] == 1
    assert outcome["bits_ecart"] == 0


def test_challenge_replay_rejected(enrolled_puf_bytes, private_key) -> None:
    element = se.SecureElement(enrolled_puf_bytes, private_key, correction=24)
    nonce = se.make_nonce(1)
    assert element.challenge(nonce, enrolled_puf_bytes)["status"] == "ok"
    replay = element.challenge(nonce, enrolled_puf_bytes)
    assert replay["status"] == "replay_rejected"
    assert replay["mac"] is None


def test_challenge_mismatch_zeroizes(enrolled_puf_bytes, private_key) -> None:
    element = se.SecureElement(enrolled_puf_bytes, private_key, correction=8)
    corrupted = se.flip_fraction(enrolled_puf_bytes, 0.9)
    outcome = element.challenge(se.make_nonce(1), corrupted)
    assert outcome["status"] == "puf_mismatch"
    assert outcome["zeroized"] is True
    assert element.zeroized is True


def test_challenge_after_zeroization(enrolled_puf_bytes, private_key) -> None:
    element = se.SecureElement(enrolled_puf_bytes, private_key, correction=8)
    element.challenge(se.make_nonce(1), se.flip_fraction(enrolled_puf_bytes, 1.0))
    assert element.zeroized
    outcome = element.challenge(se.make_nonce(2), enrolled_puf_bytes)
    assert outcome["status"] == "zeroized"
    assert outcome["mac"] is None


def test_challenge_counter_increments(enrolled_puf_bytes, private_key) -> None:
    element = se.SecureElement(enrolled_puf_bytes, private_key, correction=24)
    first = element.challenge(se.make_nonce(1), enrolled_puf_bytes)
    second = element.challenge(se.make_nonce(2), enrolled_puf_bytes)
    assert first["compteur"] == 1
    assert second["compteur"] == 2


# ----- cascade -----

def test_cascade_all_intact() -> None:
    statuses = {name: "intact" for name in se.LAYERS}
    result = se.cascade(statuses)
    assert result["etat"] == "intact"
    assert result["couches_rompues"] == []
    assert result["zeroization_immediate"] is False


def test_cascade_single_break() -> None:
    statuses = {name: "intact" for name in se.LAYERS}
    statuses["marqueur en cavite"] = "rompu"
    result = se.cascade(statuses)
    assert result["etat"] == "rompu"
    assert result["couches_rompues"] == ["marqueur en cavite"]
    assert result["zeroization_immediate"] is True


def test_cascade_multiple_breaks() -> None:
    statuses = {name: "rompu" for name in se.LAYERS}
    result = se.cascade(statuses)
    assert result["etat"] == "rompu"
    assert len(result["couches_rompues"]) == len(se.LAYERS)
