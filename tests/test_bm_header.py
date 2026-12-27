"""Header serialization, nBits <-> target, proof of work."""

import pytest

from blockminer.header import (DEMO_TARGET, MAX_TARGET_MAINNET, BlockHeader, bits_to_target,
                               mine, target_to_bits, target_to_difficulty)

GENESIS_HEADER = ("0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e"
                  "67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c")
GENESIS_HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

# Bitcoin Core src/test/arith_uint256_tests.cpp (bignum SetCompact): (nBits, value, GetCompact)
CORE_COMPACT = [
    (0x00000000, 0, 0),
    (0x00123456, 0, 0),
    (0x01003456, 0, 0),
    (0x02000056, 0, 0),
    (0x03000000, 0, 0),
    (0x04000000, 0, 0),
    (0x00923456, 0, 0),
    (0x01803456, 0, 0),
    (0x02800056, 0, 0),
    (0x03800000, 0, 0),
    (0x04800000, 0, 0),
    (0x01123456, 0x12, 0x01120000),
    (0x02123456, 0x1234, 0x02123400),
    (0x03123456, 0x123456, 0x03123456),
    (0x04123456, 0x12345600, 0x04123456),
    (0x05009234, 0x92340000, 0x05009234),
    (0x20123456, 0x123456 << (8 * 29), 0x20123456),
]


@pytest.mark.parametrize("bits,value,compact", CORE_COMPACT)
def test_core_compact_vectors(bits, value, compact):
    assert bits_to_target(bits) == value
    assert target_to_bits(value) == compact


@pytest.mark.parametrize("bits", [0x01FEDCBA, 0x04923456])
def test_negative_compact_rejected(bits):
    with pytest.raises(ValueError):
        bits_to_target(bits)


def test_overflow_compact_rejected():
    with pytest.raises(ValueError):
        bits_to_target(0xFF123456)


def test_real_mainnet_bits():
    assert bits_to_target(0x1D00FFFF) == MAX_TARGET_MAINNET
    assert target_to_bits(MAX_TARGET_MAINNET) == 0x1D00FFFF
    # the first difficulty change, block 32256
    assert bits_to_target(0x1D00D86A) == 0xD86A << (8 * 26)
    assert round(target_to_difficulty(bits_to_target(0x1D00D86A)), 4) == 1.1829
    # canonical encodings survive a round trip (real headers are checked in test_chain)
    for bits in (0x17023A04, 0x1701F303, 0x1B0404CB, 0x1A05DB8B):
        assert target_to_bits(bits_to_target(bits)) == bits


def test_demo_target_bits():
    assert f"{DEMO_TARGET:064x}" == "0000ffff" + "0" * 56
    assert target_to_bits(DEMO_TARGET) == 0x1F00FFFF
    assert bits_to_target(0x1F00FFFF) == DEMO_TARGET


def test_genesis_header_roundtrip_and_pow():
    h = BlockHeader.from_hex(GENESIS_HEADER)
    assert h.serialize().hex() == GENESIS_HEADER
    assert h.hash_hex() == GENESIS_HASH
    assert h.version == 1 and h.time == 1231006505 and h.bits == 0x1D00FFFF and h.nonce == 2083236893
    assert h.check_pow()
    h.nonce += 1
    assert not h.check_pow()


def test_header_length_checked():
    with pytest.raises(ValueError):
        BlockHeader.parse(b"\x00" * 79)


def test_mine_finds_nonce_below_target():
    h = BlockHeader(0x20000000, b"\x11" * 32, b"\x22" * 32, 1_700_000_000, 0x1F00FFFF, 0)
    nonce = mine(h, DEMO_TARGET)
    assert nonce is not None and h.nonce == nonce
    assert int.from_bytes(h.hash(), "little") <= DEMO_TARGET
    assert h.hash_hex().startswith("0000")
    # every earlier nonce failed (mine returns the first hit)
    for n in range(max(0, nonce - 50), nonce):
        h.nonce = n
        assert int.from_bytes(h.hash(), "little") > DEMO_TARGET


def test_mine_gives_up_after_budget():
    h = BlockHeader(1, b"\x00" * 32, b"\x00" * 32, 0, 0x03000001, 0)
    assert mine(h, 1, 0, 1000) is None
