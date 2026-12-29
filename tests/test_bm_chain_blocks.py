"""Real mainnet data: header chain rules and full blocks.

vectors/mainnet_headers.json: 2,041 real headers (genesis, 30239..32260 around
the first difficulty change, and 977759..979779 pieces around a 2026 retarget).
vectors/block_*.hex: blocks 170, 100000, 100014 (pre-segwit) and 699998 (segwit).
"""

import copy
import json
import os

import pytest

from blockminer.block import Block, check_block
from blockminer.chain import (GENESIS_HASH, load_headers_file, median_time_past, retarget_bits,
                              validate_headers)
from blockminer.coinbase import find_commitment, witness_commitment
from blockminer.script import bip34_height

VEC = os.path.join(os.path.dirname(__file__), "..", "vectors")


@pytest.fixture(scope="module")
def headers():
    return load_headers_file(os.path.join(VEC, "mainnet_headers.json"))


def test_real_chain_is_valid(headers):
    rep = validate_headers(headers)
    assert rep.ok, rep.errors[:5]
    assert rep.headers == 2041
    c = rep.checks
    assert c["pow"] == 2041 and c["genesis"] == 1 and c["retarget"] == 2
    assert c["link"] >= 2030 and c["same_bits"] >= 2030 and c["mtp"] >= 2010


def test_genesis(headers):
    assert headers[0].hash_hex() == GENESIS_HASH
    assert headers[0].prev_hash == b"\x00" * 32


def test_first_retarget_32256_with_core_off_by_one(headers):
    """Core measures from block 30240 (2015 intervals), not 30239 (2016)."""
    h = 32256
    real = headers[h].bits
    assert real == 0x1D00D86A
    core = retarget_bits(headers[h - 1].bits, headers[h - 2016].time, headers[h - 1].time)
    assert core == real
    fixed = retarget_bits(headers[h - 1].bits, headers[h - 2017].time, headers[h - 1].time)
    assert fixed != real          # the "correct" 2016-interval formula would disagree with the chain


def test_recent_retarget_979776(headers):
    h = 979776
    want = retarget_bits(headers[h - 1].bits, headers[h - 2016].time, headers[h - 1].time)
    assert want == headers[h].bits == 0x17021709
    assert headers[h - 2017].hash() == headers[h - 2016].prev_hash   # extra header links


def test_retarget_clamps_to_4x():
    two_weeks = 14 * 24 * 3600
    fast = retarget_bits(0x1B0404CB, 0, 60)                # 60 s instead of two weeks
    quarter = retarget_bits(0x1B0404CB, 0, two_weeks // 4)
    assert fast == quarter
    slow = retarget_bits(0x1B0404CB, 0, 100 * two_weeks)
    assert slow == retarget_bits(0x1B0404CB, 0, 4 * two_weeks)
    # never above the proof of work limit
    assert retarget_bits(0x1D00FFFF, 0, 4 * two_weeks) == 0x1D00FFFF


def test_median_time_past():
    assert median_time_past([5, 1, 3]) == 3
    assert median_time_past(list(range(11))) == 5


def _broken(headers, height, **changes):
    hs = {h: copy.copy(v) for h, v in headers.items()}
    for k, v in changes.items():
        setattr(hs[height], k, v)
    return validate_headers(hs)


def test_detects_bad_pow(headers):
    rep = _broken(headers, 31000, nonce=headers[31000].nonce + 1)
    assert any("31000: hash above target" in e for e in rep.errors)


def test_detects_broken_link(headers):
    rep = _broken(headers, 31000, prev_hash=b"\x11" * 32)
    assert any("31000: prev hash" in e for e in rep.errors)


def test_detects_bits_change_outside_retarget(headers):
    rep = _broken(headers, 31000, bits=0x1D00FFFE)
    assert any("nBits changed" in e for e in rep.errors)


def test_detects_wrong_retarget(headers):
    rep = _broken(headers, 32256, bits=0x1D00FFFF)
    assert any("32256: retarget bits" in e for e in rep.errors)


def test_detects_time_below_mtp(headers):
    rep = _broken(headers, 31000, time=headers[30995].time - 10_000)
    assert any("31000: time not above median" in e for e in rep.errors)


def test_detects_future_time(headers):
    last = headers[979779]
    rep = validate_headers({979779: last}, now=last.time - 7201)
    assert any("future" in e for e in rep.errors)
    assert validate_headers({979779: last}, now=last.time - 7200).ok


def test_detects_old_version(headers):
    rep = _broken(headers, 979770, version=3)
    assert any("979770: version 3 below 4" in e for e in rep.errors)


def test_text_header_file(tmp_path, headers):
    p = tmp_path / "h.txt"
    p.write_text("# height hex\n" + "\n".join(f"{h} {headers[h].serialize().hex()}" for h in range(30240, 30260)))
    hs = load_headers_file(str(p))
    rep = validate_headers(hs)
    assert rep.ok and rep.checks["link"] == 19


# ---------- full blocks ----------

with open(os.path.join(VEC, "mainnet_blocks.json")) as f:
    BLOCK_META = json.load(f)["blocks"]


def _block(meta):
    with open(os.path.join(VEC, meta["file"])) as f:
        return Block.parse(bytes.fromhex(f.read().strip()))


@pytest.mark.parametrize("meta", BLOCK_META, ids=[str(m["height"]) for m in BLOCK_META])
def test_real_block_merkle_weight_and_hash(meta):
    b = _block(meta)
    assert b.header.hash_hex() == meta["hash"]
    assert b.merkle_root()[::-1].hex() == meta["merkle_root"]
    assert len(b.txs) == meta["tx_count"]
    assert len(b.serialize()) == meta["size"]
    assert b.weight() == meta["weight"]
    assert b.header.check_pow()
    rep = check_block(b, meta["height"])
    assert rep["merkle_ok"] and rep["coinbase_first"] and rep["witness_commitment_ok"]


def test_block_100014_has_odd_tx_count():
    """7 txs: the duplicate-last rule is used on two levels and the root still matches."""
    meta = next(m for m in BLOCK_META if m["height"] == 100014)
    assert meta["tx_count"] % 2 == 1
    assert check_block(_block(meta))["merkle_ok"]


def test_segwit_block_699998_witness_commitment():
    meta = next(m for m in BLOCK_META if m["height"] == 699998)
    b = _block(meta)
    cb = b.txs[0]
    commit = find_commitment(cb)
    assert commit is not None
    assert cb.inputs[0].witness == [b"\x00" * 32]
    assert witness_commitment([t.wtxid() for t in b.txs], cb.inputs[0].witness[0]) == commit
    assert bip34_height(cb.inputs[0].script_sig) == 699998
    assert sum(1 for t in b.txs if t.has_witness()) > 100
    # a changed witness byte changes the commitment but not the txid merkle root
    victim = next(t for t in b.txs[1:] if t.has_witness())
    txin = next(i for i in victim.inputs if i.witness and i.witness[-1])
    w = bytearray(txin.witness[-1])
    w[-1] ^= 1
    txin.witness[-1] = bytes(w)
    victim.clear_cache()
    assert b.merkle_root()[::-1].hex() == meta["merkle_root"]
    assert witness_commitment([t.wtxid() for t in b.txs], b"\x00" * 32) != commit


def test_every_real_tx_roundtrips():
    for meta in BLOCK_META:
        for tx in _block(meta).txs:
            again = type(tx).parse(tx.serialize())
            assert again.serialize() == tx.serialize() and again.wtxid() == tx.wtxid()
