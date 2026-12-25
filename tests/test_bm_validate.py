"""Validation rules, one at a time, plus the whole sample mempool."""

import json
import os

import pytest

from blockminer.mempool import Mempool, Utxo, load_mempool
from blockminer.samplegen import TIP_HEIGHT, TIP_MTP, Generator, sign_input, sample_key
from blockminer.tx import MAX_MONEY, Tx, TxIn, TxOut
from blockminer.validate import (Context, ScriptError, check_relative_locks, check_structure, is_final,
                                 sigop_cost, summarize, validate_mempool, verify_input)

HERE = os.path.dirname(__file__)
SAMPLE = os.path.join(HERE, "..", "sample_mempool")
CTX = Context(TIP_HEIGHT + 1, TIP_MTP)


def mempool_of(g: Generator) -> Mempool:
    """Turn a Generator's in-memory files into a Mempool with its UTXO set."""
    from blockminer.mempool import parse_json_tx
    mp = Mempool()
    mp.utxos = {(u["txid"], u["vout"]): Utxo(u["value"], bytes.fromhex(u["scriptpubkey"]), u["height"],
                                              u["coinbase"]) for u in g.utxos}
    for name, d in g.files.items():
        tx, prev = parse_json_tx(d)
        mp.add(tx, prev, name)
    return mp


# ---------- whole sample ----------

@pytest.fixture(scope="module")
def sample():
    mp = load_mempool(SAMPLE)
    return mp, validate_mempool(mp, CTX)


def test_sample_every_planted_invalid_is_caught(sample):
    mp, res = sample
    with open(os.path.join(SAMPLE, "expected_invalid.txt")) as f:
        expected = json.load(f)
    for txid, r in res.items():
        assert (r.reason if not r.valid else "valid") == expected.get(txid, "valid"), txid


def test_sample_summary(sample):
    mp, res = sample
    s = summarize(res)
    assert s["valid"] == 321
    assert sum(s.values()) == len(mp) == 343
    assert len(mp.load_errors) == 1 and "json-hex-mismatch" in mp.load_errors[0][1]
    for reason in ("bad-signature", "double-spend", "overspend", "missing-input", "non-final",
                   "oversize", "invalid-parent", "non-bip68-final", "negative-output"):
        assert s.get(reason, 0) >= 1


def test_sample_all_four_script_types_verified(sample):
    mp, res = sample
    kinds = set()
    for t, r in res.items():
        if r.valid:
            e = mp.entries[t]
            spent = []
            for i in e.tx.inputs:
                p = i.outpoint()
                if p[0] in mp.entries:
                    spent.append(mp.entries[p[0]].tx.outputs[p[1]])
                else:
                    u = mp.utxos[p]
                    spent.append(TxOut(u.value, u.script_pubkey))
            kinds.update(verify_input(e.tx, n, spent) for n in range(len(e.tx.inputs)))
    assert kinds == {"p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"}


def test_without_utxo_set_missing_parent_is_trusted(sample):
    """2024-style mode: no utxos.json, embedded prevouts are believed."""
    mp, _ = sample
    mp2 = Mempool(entries=mp.entries, utxos=None)
    res = validate_mempool(mp2, CTX)
    with open(os.path.join(SAMPLE, "expected_invalid.txt")) as f:
        expected = json.load(f)
    ghosts = [t for t, why in expected.items() if why == "missing-input"]
    assert ghosts and all(res[t].valid for t in ghosts)
    # raw hex lines carry no prevouts, so without a UTXO set they can not be checked
    for t, e in mp.entries.items():
        if e.source.startswith("raw_txs.hex"):
            assert res[t].reason == "missing-input"
    assert summarize(res).get("premature-coinbase-spend", 0) == 0


# ---------- single rules ----------

def _one(kind="p2wpkh", value=100_000, **kw):
    g = Generator(seed=5)
    ins = [g.confirmed(value, kind)]
    tx = g.build(ins, [g.pay(30_000)], 10, **kw)
    return g, tx, [ins[0][1]]


@pytest.mark.parametrize("kind", ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"])
def test_sign_and_verify_each_type(kind):
    _, tx, spent = _one(kind)
    assert verify_input(tx, 0, spent) == kind


@pytest.mark.parametrize("kind", ["p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr"])
def test_changing_an_output_breaks_the_signature(kind):
    _, tx, spent = _one(kind)
    tx.outputs[0].value += 1
    tx.clear_cache()
    with pytest.raises(ScriptError):
        verify_input(tx, 0, spent)


@pytest.mark.parametrize("kind", ["p2wpkh", "p2sh-p2wpkh", "p2tr"])
def test_segwit_signature_commits_to_amount(kind):
    _, tx, spent = _one(kind)
    wrong = [TxOut(spent[0].value + 1, spent[0].script_pubkey)]
    with pytest.raises(ScriptError):
        verify_input(tx, 0, wrong)


def test_legacy_signature_does_not_commit_to_amount():
    """The flaw BIP143 fixed: legacy sighash ignores the spent amount."""
    _, tx, spent = _one("p2pkh")
    assert verify_input(tx, 0, [TxOut(spent[0].value + 1, spent[0].script_pubkey)]) == "p2pkh"


def test_wrong_key_rejected():
    _, tx, spent = _one("p2wpkh")
    other = sample_key(999, "p2wpkh")
    with pytest.raises(ScriptError, match="pubkey-hash-mismatch"):
        verify_input(tx, 0, [TxOut(spent[0].value, other.script())])


def test_high_s_rejected():
    from keyforge.ecdsa import der_decode, der_encode
    from keyforge.secp256k1 import N
    _, tx, spent = _one("p2wpkh")
    sig = tx.inputs[0].witness[0]
    r, s = der_decode(sig[:-1])
    tx.inputs[0].witness[0] = der_encode(r, N - s) + sig[-1:]
    with pytest.raises(ScriptError, match="high-s"):
        verify_input(tx, 0, spent)


def test_taproot_hash_type_zero_byte_rejected():
    _, tx, spent = _one("p2tr")
    tx.inputs[0].witness[0] = tx.inputs[0].witness[0] + b"\x00"   # 65 bytes ending in 0x00
    with pytest.raises(ScriptError, match="bad-schnorr-signature-size"):
        verify_input(tx, 0, spent)


def test_taproot_script_path_is_unsupported():
    _, tx, spent = _one("p2tr")
    tx.inputs[0].witness = [b"\x01", b"\x51", b"\xc0" + b"\x00" * 32]
    assert verify_input(tx, 0, spent) == "unsupported"


def test_anyonecanpay_signature_survives_added_input():
    from blockminer.sighash import SIGHASH_ALL, SIGHASH_ANYONECANPAY
    g = Generator(seed=9)
    a = g.confirmed(200_000, "p2wpkh")
    tx = g.build([a], [g.pay(50_000)], 5, hash_types=[SIGHASH_ALL | SIGHASH_ANYONECANPAY])
    b = g.confirmed(100_000, "p2wpkh")
    tx.inputs.append(TxIn(b[0].prev_txid, 0, sequence=0xFFFFFFFD))
    sign_input(tx, 1, g.keys[b[1].script_pubkey], [a[1], b[1]])
    assert verify_input(tx, 0, [a[1], b[1]]) == "p2wpkh"
    assert verify_input(tx, 1, [a[1], b[1]]) == "p2wpkh"


def test_structure_rules():
    _, tx, _ = _one()
    assert check_structure(tx) is None
    t2 = Tx(2, [], tx.outputs, 0)
    assert check_structure(t2) == "no-inputs"
    t3 = Tx(2, tx.inputs, [], 0)
    assert check_structure(t3) == "no-outputs"
    t4 = Tx(2, tx.inputs, [TxOut(MAX_MONEY + 1, b"\x51")], 0)
    assert check_structure(t4) == "output-too-large"
    t5 = Tx(2, tx.inputs, [TxOut(MAX_MONEY, b"\x51"), TxOut(1, b"\x51")], 0)
    assert check_structure(t5) == "outputs-sum-too-large"
    t6 = Tx(2, tx.inputs + tx.inputs, tx.outputs, 0)
    assert check_structure(t6) == "duplicate-input"
    t7 = Tx(2, [TxIn(b"\x00" * 32, 0xFFFFFFFF, b"\x01\x01")], tx.outputs, 0)
    assert check_structure(t7) == "coinbase-in-mempool"


def test_finality_edges():
    _, tx, _ = _one()   # sequence 0xfffffffd, so locktime counts
    h, mtp = 1000, 1_700_000_000
    tx.locktime = 999
    assert is_final(tx, h, mtp)
    tx.locktime = 1000           # must be strictly below the height
    assert not is_final(tx, h, mtp)
    tx.locktime = mtp - 1        # time lock vs median time past (BIP113)
    assert is_final(tx, h, mtp)
    tx.locktime = mtp
    assert not is_final(tx, h, mtp)
    tx.inputs[0].sequence = 0xFFFFFFFF   # all-final sequences disable the lock
    assert is_final(tx, h, mtp)


def test_bip68_height_and_time():
    _, tx, _ = _one()
    ctx = Context(1000, 1_700_000_000)
    tx.inputs[0].sequence = 10           # 10 blocks
    # coin in block 991 + 10 blocks: first allowed height is 1001
    assert check_relative_locks(tx, [991], [None], ctx) == "non-bip68-final"
    assert check_relative_locks(tx, [990], [None], ctx) is None
    tx.inputs[0].sequence = (1 << 22) | 2   # 2 * 512 seconds
    assert check_relative_locks(tx, [None], [ctx.mtp - 1023], ctx) == "non-bip68-final"
    assert check_relative_locks(tx, [None], [ctx.mtp - 1024], ctx) is None
    tx.inputs[0].sequence = (1 << 31) | 50  # disable flag
    assert check_relative_locks(tx, [999], [None], ctx) is None
    tx.version = 1                       # BIP68 only for version >= 2
    tx.inputs[0].sequence = 10
    assert check_relative_locks(tx, [999], [None], ctx) is None


def test_double_spend_keeps_higher_feerate_and_drops_descendants():
    g = Generator(seed=11)
    u = g.confirmed(500_000, "p2wpkh")
    rich = g.build([u], [g.pay(100_000, "p2wpkh")], 50)
    poor = g.build([u], [g.pay(100_000, "p2wpkh")], 2)
    g.save(rich, [u[1]])
    g.save(poor, [u[1]])
    kid = g.build([(TxIn(poor.txid(), 0), poor.outputs[0])], [g.pay(20_000)], 100)
    g.save(kid, [poor.outputs[0]])
    res = validate_mempool(mempool_of(g), CTX)
    assert res[rich.txid_hex()].valid
    assert res[poor.txid_hex()].reason == "double-spend"
    assert res[kid.txid_hex()].reason == "invalid-parent"


def test_prevout_mismatch_detected():
    g = Generator(seed=12)
    u = g.confirmed(500_000, "p2wpkh")
    tx = g.build([u], [g.pay(100_000)], 5)
    g.save(tx, [TxOut(u[1].value + 5, u[1].script_pubkey)])   # file lies about the amount
    res = validate_mempool(mempool_of(g), CTX)
    assert res[tx.txid_hex()].reason == "prevout-mismatch"


def test_parent_output_index_out_of_range():
    g = Generator(seed=13)
    u = g.confirmed(500_000, "p2wpkh")
    parent = g.build([u], [g.pay(100_000, "p2wpkh")], 5)
    g.save(parent, [u[1]])
    fake = TxOut(1000, parent.outputs[0].script_pubkey)
    kid = g.build([(TxIn(parent.txid(), 7), fake)], [g.pay(100)], 1, change=False)
    g.files[kid.txid_hex()] = {"hex": kid.serialize().hex()}
    res = validate_mempool(mempool_of(g), CTX)
    assert res[kid.txid_hex()].reason == "missing-input"


def test_fee_is_inputs_minus_outputs():
    g = Generator(seed=14)
    u = g.confirmed(500_000, "p2tr")
    tx = g.build([u], [g.pay(100_000)], 7)
    g.save(tx, [u[1]])
    r = validate_mempool(mempool_of(g), CTX)[tx.txid_hex()]
    assert r.valid and r.fee == 500_000 - tx.output_value()
    assert 7 <= r.fee / tx.vsize() < 7.2


def test_sigop_cost_counts_outputs():
    _, tx, spent = _one("p2pkh")
    # scriptSig has no CHECKSIG; P2PKH change output 1, P2WPKH/other pay output by kind
    expected = 4 * sum(1 for o in tx.outputs if o.script_pubkey[:1] == b"\x76")
    assert sigop_cost(tx, spent) == expected
    _, tx2, spent2 = _one("p2wpkh")
    assert sigop_cost(tx2, spent2) == 1 + 4 * sum(1 for o in tx2.outputs if o.script_pubkey[:1] == b"\x76")


def test_unsupported_type_needs_flag():
    g = Generator(seed=15)
    u = g.confirmed(300_000, "p2wpkh")
    tx = g.build([u], [g.pay(100_000)], 5)
    # pretend the prevout is a bare multisig script (not verified by this module)
    odd = TxOut(u[1].value, bytes.fromhex("5121" + "02" + "11" * 32 + "51ae"))
    tx.inputs[0].witness = []
    tx.clear_cache()
    g.files = {tx.txid_hex(): {"hex": tx.serialize().hex(),
                               "prevouts": [{"value": odd.value, "scriptpubkey": odd.script_pubkey.hex()}]}}
    mp = mempool_of(g)
    mp.utxos = None
    assert validate_mempool(mp, CTX)[tx.txid_hex()].reason == "unsupported-script"
    r = validate_mempool(mp, Context(CTX.height, CTX.mtp, allow_unverified=True))[tx.txid_hex()]
    assert r.valid and r.unverified_inputs == 1
