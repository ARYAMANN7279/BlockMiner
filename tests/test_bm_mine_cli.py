"""End to end: mine the sample mempool, save the block as JSON, check it against consensus
rules, run the CLI."""

import dataclasses
import json
import os
import subprocess
import sys

import pytest

from blockminer.block import (Block, assemble_and_mine, candidates_from, load_block, save_block,
                              verify_block)
from blockminer.header import DEMO_TARGET, BlockHeader
from blockminer.mempool import load_mempool
from blockminer.samplegen import TIP_HEIGHT, TIP_MTP, generate, payout_script
from blockminer.selection import check_template_order
from blockminer.validate import Context, validate_mempool

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SAMPLE = os.path.join(ROOT, "sample_mempool")
HEIGHT = TIP_HEIGHT + 1


@pytest.fixture(scope="module")
def mined(tmp_path_factory):
    mp = load_mempool(SAMPLE)
    res = validate_mempool(mp, Context(HEIGHT, TIP_MTP))
    m = assemble_and_mine(mp, res, HEIGHT, payout_script(), DEMO_TARGET, timestamp=TIP_MTP + 3600)
    out = tmp_path_factory.mktemp("mine") / "block.json"
    save_block(str(out), m.block, HEIGHT, m.template.fees)
    return mp, res, m, str(out)


def test_saved_block_passes_consensus_checks(mined):
    mp, res, m, out = mined
    rep = verify_block(load_block(out), mp, res, HEIGHT, DEMO_TARGET)
    assert rep["ok"], rep["errors"]
    assert rep["weight"] <= 4_000_000 and rep["weight"] > 3_990_000
    assert rep["fees"] == m.template.fees


def test_saved_block_format(mined):
    _, _, m, out = mined
    rec = json.load(open(out))
    assert len(rec["header_hex"]) == 160                       # 80-byte header
    hdr = BlockHeader.from_hex(rec["header_hex"])
    assert hdr.hash_hex() == rec["hash"] and rec["hash"].startswith("0000")
    assert int.from_bytes(hdr.hash(), "little") <= DEMO_TARGET
    block = Block.parse(bytes.fromhex(rec["block_hex"]))
    assert block.header == hdr and block.serialize() == m.block.serialize()
    cb = block.txs[0]
    assert cb.is_coinbase() and cb.has_witness()
    assert rec["txids"][0] == cb.txid_hex() and rec["txids"] == [t.txid_hex() for t in block.txs]
    assert rec["tx_count"] == 1 + m.template.count and rec["height"] == HEIGHT
    assert rec["fees"] == m.template.fees and rec["weight"] == block.weight()
    assert rec["bits"] == "1f00ffff"


def test_load_block_reads_raw_hex(mined, tmp_path):
    _, _, m, _ = mined
    p = tmp_path / "block.hex"
    p.write_text(m.block.serialize().hex() + "\n")
    assert load_block(str(p)).serialize() == m.block.serialize()


def test_load_block_rejects_mismatched_header(mined, tmp_path):
    _, _, m, out = mined
    rec = json.load(open(out))
    rec["header_hex"] = rec["header_hex"][:-8] + "00000000"
    p = tmp_path / "bad.json"
    p.write_text(json.dumps(rec))
    with pytest.raises(ValueError):
        load_block(str(p))


def test_template_beats_baseline_and_is_ordered(mined):
    mp, res, m, _ = mined
    assert m.template.fees > m.baseline.fees
    assert check_template_order(m.template.txids, candidates_from(res))
    assert all(res[t].valid for t in m.template.txids)


def test_coinbase_value_is_subsidy_plus_fees(mined):
    _, _, m, _ = mined
    assert m.block.txs[0].output_value() == 312_500_000 + m.template.fees


def test_verifier_catches_tampering(mined):
    mp, res, m, _ = mined
    good = m.block

    def errs(txs=None, header=None):
        b = Block(header or good.header, list(txs if txs is not None else good.txs))
        return verify_block(b, mp, res, HEIGHT, DEMO_TARGET)["errors"]

    txs = good.txs
    invalid = next(t for t, r in res.items() if not r.valid)
    assert any("invalid" in e for e in errs(txs + [mp.entries[invalid].tx]))
    assert any("merkle" in e for e in errs([txs[0], txs[2], txs[1]] + txs[3:]))
    assert any("duplicate" in e for e in errs(txs + [txs[1]]))
    assert any("coinbase" in e for e in errs(txs[1:]))
    ids = [t.txid_hex() for t in txs]
    child = next(t for t in m.template.txids if res[t].parents)
    parent = next(iter(res[child].parents))
    swapped = list(txs)
    i, j = ids.index(parent), ids.index(child)
    swapped[i], swapped[j] = swapped[j], swapped[i]
    assert any("before its parent" in e for e in errs(swapped))
    nonce = good.header.nonce + 1
    while True:
        bad = dataclasses.replace(good.header, nonce=nonce)
        if int.from_bytes(bad.hash(), "little") > DEMO_TARGET:
            break
        nonce += 1
    assert any("above target" in e for e in errs(header=bad))


def test_height_mismatch_detected(mined):
    mp, res, m, _ = mined
    rep = verify_block(m.block, mp, res, HEIGHT + 1, DEMO_TARGET)
    assert any("BIP34" in e for e in rep["errors"])


def test_sample_generation_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    generate(str(a), normal=8, big=1, cpfp=2, raw=1)
    generate(str(b), normal=8, big=1, cpfp=2, raw=1)
    names = sorted(os.listdir(a))
    assert names == sorted(os.listdir(b))
    for n in names:
        assert (a / n).read_bytes() == (b / n).read_bytes()


def test_committed_sample_matches_generator(tmp_path):
    """The sample folder in the repo is exactly what the generator writes."""
    out = tmp_path / "s"
    generate(str(out))
    assert sorted(os.listdir(out)) == sorted(os.listdir(SAMPLE))
    for n in ("utxos.json", "expected_invalid.txt", "raw_txs.hex"):
        assert (out / n).read_bytes() == open(os.path.join(SAMPLE, n), "rb").read()


def _cli(*args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "cli.py"), *args],
                          capture_output=True, text=True, timeout=300)


def test_cli_mine_and_verify(tmp_path):
    out = tmp_path / "block.json"
    r = _cli("mine", SAMPLE, "--height", str(HEIGHT), "--out", str(out))
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d["verify"]["ok"] and d["gain_sats"] > 0
    r2 = _cli("verify", str(out), SAMPLE, "--height", str(HEIGHT))
    assert r2.returncode == 0 and json.loads(r2.stdout)["ok"]


def test_cli_validate_headers_and_stats():
    r = _cli("validate-headers", os.path.join(ROOT, "vectors", "mainnet_headers.json"))
    assert r.returncode == 0 and json.loads(r.stdout)["ok"]
    s = _cli("stats", SAMPLE)
    assert s.returncode == 0 and json.loads(s.stdout)["results"]["valid"] == 321


def test_cli_errors_are_json():
    r = _cli("check-block", "/nonexistent/block.hex")
    assert r.returncode == 1 and json.loads(r.stderr)["error"] == "FileNotFoundError"
