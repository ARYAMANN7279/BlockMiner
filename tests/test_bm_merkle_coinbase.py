"""Merkle root, subsidy, BIP34 height push, witness commitment, script helpers."""

import pytest
from keyforge.hashes import hash256

from blockminer.coinbase import (block_subsidy, build_coinbase, commitment_script, find_commitment,
                                 witness_commitment, witness_merkle_root)
from blockminer.merkle import has_duplicate_mutation, merkle_root
from blockminer.script import (bip34_height, decode_script_num, push_data, push_int, push_only_data,
                               script_num)
from blockminer.tx import COIN, Tx


def h(i: int) -> bytes:
    return hash256(bytes([i]))


def test_merkle_single_is_itself():
    assert merkle_root([h(1)]) == h(1)


def test_merkle_two():
    assert merkle_root([h(1), h(2)]) == hash256(h(1) + h(2))


def test_merkle_odd_duplicates_last():
    a, b, c = h(1), h(2), h(3)
    assert merkle_root([a, b, c]) == hash256(hash256(a + b) + hash256(c + c))
    # so [a, b, c] and [a, b, c, c] share a root: the CVE-2012-2459 mutation
    assert merkle_root([a, b, c, c]) == merkle_root([a, b, c])
    assert has_duplicate_mutation([a, b, c, c])
    assert not has_duplicate_mutation([a, b, c])


def test_merkle_five_levels():
    xs = [h(i) for i in range(5)]
    l1 = [hash256(xs[0] + xs[1]), hash256(xs[2] + xs[3]), hash256(xs[4] + xs[4])]
    l2 = [hash256(l1[0] + l1[1]), hash256(l1[2] + l1[2])]
    assert merkle_root(xs) == hash256(l2[0] + l2[1])


def test_merkle_empty_rejected():
    with pytest.raises(ValueError):
        merkle_root([])


@pytest.mark.parametrize("height,sats", [
    (0, 50 * COIN), (209_999, 50 * COIN), (210_000, 25 * COIN), (420_000, 1_250_000_000),
    (630_000, 625_000_000), (840_000, 312_500_000), (880_000, 312_500_000), (1_050_000, 156_250_000),
    (6_930_000, 0), (64 * 210_000, 0), (13_440_000 - 1, 0),
])
def test_subsidy_schedule(height, sats):
    assert block_subsidy(height) == sats


def test_total_supply_below_21m():
    total = sum(block_subsidy(i * 210_000) * 210_000 for i in range(70))
    assert total == 2_099_999_997_690_000


@pytest.mark.parametrize("height,encoded", [
    (0, "00"), (1, "51"), (16, "60"), (17, "0111"), (127, "017f"), (128, "028000"),
    (255, "02ff00"), (256, "020001"), (32767, "02ff7f"), (32768, "03008000"),
    (227_931, "035b7a03"), (880_000, "03806d0d"), (8_388_608, "0400008000"),
])
def test_bip34_height_push(height, encoded):
    """Same bytes Core's `CScript() << height` produces."""
    assert push_int(height).hex() == encoded
    assert bip34_height(push_int(height) + b"\x00") == height


def test_script_num_roundtrip():
    for n in (0, 1, -1, 127, 128, -128, 255, 256, -255, 2**31 - 1, -(2**31)):
        assert decode_script_num(script_num(n)) == n
    assert script_num(-1).hex() == "81"
    assert script_num(128).hex() == "8000"


def test_push_data_sizes():
    assert push_data(b"\x01" * 75)[0] == 75
    assert push_data(b"\x01" * 76)[:2].hex() == "4c4c"
    assert push_data(b"\x01" * 256)[:3].hex() == "4d0001"
    assert push_only_data(push_data(b"ab") + push_data(b"c" * 80)) == [b"ab", b"c" * 80]
    with pytest.raises(ValueError):
        push_only_data(bytes([0x76]))     # OP_DUP is not a push
    with pytest.raises(ValueError):
        push_only_data(bytes([0x05, 0x01]))  # truncated push


def test_witness_commitment_layout():
    wtxids = [b"\x00" * 32, h(1), h(2)]
    root = witness_merkle_root(wtxids)
    assert root == merkle_root([b"\x00" * 32, h(1), h(2)])
    c = witness_commitment(wtxids)
    assert c == hash256(root + b"\x00" * 32)
    spk = commitment_script(c)
    assert spk.hex().startswith("6a24aa21a9ed") and len(spk) == 38


def test_coinbase_build():
    payout = bytes.fromhex("0014" + "11" * 20)
    cb = build_coinbase(880_000, 12345, payout, [h(1), h(2)], extra_nonce=7)
    assert cb.is_coinbase()
    assert bip34_height(cb.inputs[0].script_sig) == 880_000
    assert 2 <= len(cb.inputs[0].script_sig) <= 100
    assert cb.outputs[0].value == 312_500_000 + 12345
    assert cb.inputs[0].witness == [b"\x00" * 32]
    assert find_commitment(cb) == witness_commitment([b"\x00" * 32, h(1), h(2)])
    # round trip through serialization keeps the witness
    again = Tx.parse(cb.serialize())
    assert again.wtxid() == cb.wtxid() and again.txid() == cb.txid()
    assert cb.txid() != cb.wtxid()


def test_coinbase_low_height_still_two_bytes():
    cb = build_coinbase(1, 0, b"\x51", [], with_commitment=False)
    assert len(cb.inputs[0].script_sig) >= 2
    assert not cb.inputs[0].witness and find_commitment(cb) is None
