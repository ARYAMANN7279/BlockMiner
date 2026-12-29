"""Transaction parsing/serialization and the mempool folder loader."""

import json
import os

import pytest

from blockminer.encoding import Reader, ser_compact_size
from blockminer.mempool import load_mempool, parse_json_tx, tx_to_json
from blockminer.samplegen import Generator
from blockminer.tx import Tx

# BIP143 signed native P2WPKH example: 2 inputs, one with witness
SEGWIT_TX = ("01000000000102fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000049483045022100"
             "8b9d1dc26ba6a9cb62127b02742fa9d754cd3bebf337f7a55d114c8e5cdd30be022040529b194ba3f9281a99f2b1c0a19c04"
             "89bc22ede944ccf4ecbab4cc618ef3ed01eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b9"
             "0ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac909351"
             "0d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac000247304402203609e17b84f6a7d30c80bfa6"
             "10b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02d"
             "e67eebee0121025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee635711000000")
VEC = os.path.join(os.path.dirname(__file__), "..", "vectors")


def _block170_spend() -> str:
    """Second tx of real block 170 (the first coin transfer), from vectors/block_170.hex."""
    from blockminer.block import Block
    with open(os.path.join(VEC, "block_170.hex")) as f:
        return Block.parse(bytes.fromhex(f.read().strip())).txs[1].serialize().hex()


LEGACY_TX = _block170_spend()


def test_segwit_roundtrip_ids_and_weight():
    tx = Tx.from_hex(SEGWIT_TX)
    assert tx.serialize().hex() == SEGWIT_TX
    assert tx.has_witness()
    assert len(tx.inputs) == 2 and tx.inputs[0].witness == [] and len(tx.inputs[1].witness) == 2
    base, total = tx.base_size(), tx.total_size()
    assert total == len(SEGWIT_TX) // 2
    assert tx.weight() == base * 3 + total
    assert tx.vsize() == (tx.weight() + 3) // 4
    assert tx.txid() != tx.wtxid()
    # the txid is the hash of the stripped serialization
    assert tx.txid_hex() == Tx.parse(tx.serialize_legacy()).txid_hex()


def test_legacy_block170_tx():
    tx = Tx.from_hex(LEGACY_TX)
    assert tx.txid_hex() == "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
    assert tx.txid() == tx.wtxid() and tx.weight() == 4 * len(LEGACY_TX) // 2
    assert tx.outputs[0].value == 10 * 100_000_000


@pytest.mark.parametrize("bad", [
    LEGACY_TX[:-2],                    # truncated
    LEGACY_TX + "00",                  # trailing byte
    "0100000000010000000000",          # segwit marker with zero inputs, no witness
])
def test_parse_rejects_bad_hex(bad):
    with pytest.raises(ValueError):
        Tx.from_hex(bad)


def test_superfluous_witness_flag_rejected():
    tx = Tx.from_hex(LEGACY_TX)
    raw = tx.serialize_legacy()
    # marker+flag set but every witness empty
    fake = raw[:4] + b"\x00\x01" + raw[4:-4] + b"\x00" + raw[-4:]
    with pytest.raises(ValueError, match="superfluous"):
        Tx.parse(fake)


def test_compact_size_canonical():
    for n in (0, 252, 253, 0xFFFF, 0x10000, 0xFFFFFFFF, 0x100000000):
        assert Reader(ser_compact_size(n)).compact_size() == n
    with pytest.raises(ValueError):
        Reader(bytes.fromhex("fd1000")).compact_size()   # 16 must use one byte


def _small_gen():
    g = Generator(seed=1)
    g.normal(4)
    return g


def test_json_roundtrip_and_hex_consistency():
    g = _small_gen()
    for txid, d in g.files.items():
        tx, prevouts = parse_json_tx(d)
        assert tx.txid_hex() == txid
        assert all(p is not None for p in prevouts)
        d2 = dict(d)
        del d2["hex"]                       # fields alone give the same tx
        assert parse_json_tx(d2)[0].serialize() == tx.serialize()
        d3 = json.loads(json.dumps(d))
        d3["vout"][0]["value"] += 1
        with pytest.raises(ValueError, match="json-hex-mismatch"):
            parse_json_tx(d3)


def test_short_form_and_txid_check():
    g = _small_gen()
    d = next(iter(g.files.values()))
    short = {"hex": d["hex"], "prevouts": [v["prevout"] for v in d["vin"]]}
    tx, prev = parse_json_tx(short)
    assert tx.txid_hex() == d["txid"] and prev[0].value == d["vin"][0]["prevout"]["value"]
    with pytest.raises(ValueError, match="txid-mismatch"):
        parse_json_tx({**short, "txid": "00" * 32})


def test_load_folder_with_hex_file_and_errors(tmp_path):
    g = _small_gen()
    g.raw_hex(2)
    g.write(str(tmp_path))
    (tmp_path / "broken.json").write_text("{not json")
    (tmp_path / "dup.json").write_text(json.dumps(next(iter(g.files.values()))))
    mp = load_mempool(str(tmp_path))
    assert len(mp) == 4 + 2
    reasons = sorted(r.split(":")[0].split(" ")[0] for _, r in mp.load_errors)
    assert reasons == ["bad-json", "duplicate-txid"]
    assert mp.utxos is not None and mp.tip_height == 879_999
    hex_entries = [e for e in mp.entries.values() if e.source.startswith("raw_txs.hex")]
    assert len(hex_entries) == 2 and all(p is None for e in hex_entries for p in e.declared_prevouts)


def test_tx_to_json_fields():
    g = _small_gen()
    d = next(iter(g.files.values()))
    assert set(d) == {"txid", "version", "locktime", "vin", "vout", "hex"}
    v = d["vin"][0]
    assert {"txid", "vout", "prevout", "scriptsig", "witness", "sequence"} <= set(v)
    assert v["prevout"]["scriptpubkey_type"] in ("p2pkh", "v0_p2wpkh", "p2sh", "v1_p2tr")
    tx, prev = parse_json_tx(d)
    assert tx_to_json(tx, prev) == d
