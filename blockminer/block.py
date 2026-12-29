"""Block assembly, parsing, saving a mined block, and checking it against consensus rules.

A mined block is saved as one JSON file (see save_block): a short summary, the
80-byte header in hex and the full serialized block in hex. verify_block parses
the block back and checks it from scratch.
"""

from __future__ import annotations

import json
import time as _time
from dataclasses import dataclass
from typing import Dict, List, Optional

from .coinbase import block_subsidy, build_coinbase, find_commitment, witness_commitment
from .encoding import Reader, ser_compact_size
from .header import BlockHeader, mine, target_to_bits
from .mempool import Mempool
from .merkle import merkle_root
from .script import bip34_height, legacy_sigops
from .selection import Candidate, Template, ancestor_score_select, naive_select
from .tx import WITNESS_SCALE, Tx
from .validate import MAX_BLOCK_SIGOPS_COST, MAX_BLOCK_WEIGHT, TxResult

HEADER_VERSION = 0x20000000   # BIP9 version bits, no signals


@dataclass
class Block:
    header: BlockHeader
    txs: List[Tx]

    def serialize(self) -> bytes:
        return (self.header.serialize() + ser_compact_size(len(self.txs))
                + b"".join(t.serialize() for t in self.txs))

    @classmethod
    def parse(cls, data: bytes) -> "Block":
        r = Reader(data)
        header = BlockHeader.parse(r.read(80))
        n = r.compact_size()
        txs = [Tx.read(r) for _ in range(n)]
        if r.remaining():
            raise ValueError("trailing bytes after block")
        return cls(header, txs)

    def weight(self) -> int:
        return block_weight(self.txs)

    def merkle_root(self) -> bytes:
        return merkle_root([t.txid() for t in self.txs])


def block_weight(txs: List[Tx]) -> int:
    """Weight of header + tx count + all txs (witness bytes count 1, others 4)."""
    return WITNESS_SCALE * (80 + len(ser_compact_size(len(txs)))) + sum(t.weight() for t in txs)


def check_block(block: Block, height: Optional[int] = None) -> Dict[str, object]:
    """Structural checks used on real mainnet blocks: merkle root, witness commitment, BIP34."""
    out: Dict[str, object] = {}
    out["merkle_ok"] = block.merkle_root() == block.header.merkle_root
    cb = block.txs[0]
    out["coinbase_first"] = cb.is_coinbase() and not any(t.is_coinbase() for t in block.txs[1:])
    commit = find_commitment(cb)
    has_wit = any(t.has_witness() for t in block.txs[1:])
    if commit is not None:
        wit = cb.inputs[0].witness
        ok_shape = len(wit) == 1 and len(wit[0]) == 32
        expected = witness_commitment([t.wtxid() for t in block.txs], wit[0] if ok_shape else b"")
        out["witness_commitment_ok"] = ok_shape and expected == commit
    else:
        out["witness_commitment_ok"] = not has_wit
    out["weight"] = block.weight()
    out["weight_ok"] = out["weight"] <= MAX_BLOCK_WEIGHT
    if height is not None and height >= 227_931:   # BIP34 activation height on mainnet
        out["bip34_ok"] = bip34_height(cb.inputs[0].script_sig) == height
    return out


def candidates_from(results: Dict[str, TxResult]) -> Dict[str, Candidate]:
    return {t: Candidate(t, r.fee, r.weight, r.sigops, set(r.parents))
            for t, r in results.items() if r.valid}


@dataclass
class MinedBlock:
    block: Block
    template: Template
    baseline: Template
    coinbase_weight: int
    hashes_tried: int
    extra_nonce: int


def coinbase_sigops(cb: Tx) -> int:
    return WITNESS_SCALE * (sum(legacy_sigops(i.script_sig) for i in cb.inputs)
                            + sum(legacy_sigops(o.script_pubkey) for o in cb.outputs))


def assemble_and_mine(mp: Mempool, results: Dict[str, TxResult], height: int,
                      payout_script: bytes, target: int, prev_hash: bytes = b"\x00" * 32,
                      timestamp: Optional[int] = None, version: int = HEADER_VERSION,
                      max_nonces: int = 1 << 32) -> MinedBlock:
    """Pick transactions, build the coinbase, and grind the nonce until hash <= target."""
    cands = candidates_from(results)
    probe = build_coinbase(height, 0, payout_script, [])
    reserve_w = WITNESS_SCALE * (80 + 5) + probe.weight()   # header + max tx count varint
    reserve_s = coinbase_sigops(probe)
    tpl = ancestor_score_select(cands.values(), MAX_BLOCK_WEIGHT - reserve_w,
                                MAX_BLOCK_SIGOPS_COST - reserve_s)
    base = naive_select(cands.values(), MAX_BLOCK_WEIGHT - reserve_w,
                        MAX_BLOCK_SIGOPS_COST - reserve_s)
    body = [mp.entries[t].tx for t in tpl.txids]
    wtxids = [t.wtxid() for t in body]
    ts = int(_time.time()) if timestamp is None else timestamp
    tried = 0
    extra = 0
    while True:
        cb = build_coinbase(height, tpl.fees, payout_script, wtxids, extra_nonce=extra)
        txs = [cb] + body
        header = BlockHeader(version, prev_hash, merkle_root([t.txid() for t in txs]),
                             ts, target_to_bits(target), 0)
        budget = min(max_nonces, 1 << 32)
        nonce = mine(header, target, 0, budget)
        if nonce is not None:
            tried += nonce + 1
            return MinedBlock(Block(header, txs), tpl, base, cb.weight(), tried, extra)
        tried += budget
        extra += 1   # nonce space used up: change the coinbase, new merkle root


def block_record(block: Block, height: int, fees: Optional[int] = None) -> Dict[str, object]:
    """The JSON form of a mined block: summary, header hex and the full block hex."""
    rec: Dict[str, object] = {
        "height": height,
        "hash": block.header.hash_hex(),
        "prev_hash": block.header.prev_hash[::-1].hex(),
        "merkle_root": block.header.merkle_root[::-1].hex(),
        "time": block.header.time,
        "bits": f"{block.header.bits:08x}",
        "nonce": block.header.nonce,
        "tx_count": len(block.txs),
        "weight": block.weight(),
        "coinbase_value": block.txs[0].output_value(),
        "txids": [t.txid_hex() for t in block.txs],
        "header_hex": block.header.serialize().hex(),
        "block_hex": block.serialize().hex(),
    }
    if fees is not None:
        rec["fees"] = fees
    return rec


def save_block(path: str, block: Block, height: int, fees: Optional[int] = None) -> Dict[str, object]:
    rec = block_record(block, height, fees)
    with open(path, "w") as f:
        json.dump(rec, f, indent=1)
        f.write("\n")
    return rec


def load_block(path: str) -> Block:
    """Read a block saved by save_block, or a file with the raw block in hex."""
    with open(path) as f:
        text = f.read().strip()
    if text.startswith("{"):
        rec = json.loads(text)
        block = Block.parse(bytes.fromhex(rec["block_hex"]))
        if "header_hex" in rec and rec["header_hex"] != block.header.serialize().hex():
            raise ValueError("header_hex does not match the header inside block_hex")
        return block
    return Block.parse(bytes.fromhex(text))


def verify_block(block: Block, mp: Mempool, results: Dict[str, TxResult], height: int,
                 target: int) -> Dict[str, object]:
    """Check a mined block against the consensus rules, using the validated mempool for the
    fees and prevouts of its transactions.

    Checks: proof of work and nBits, one coinbase and it comes first, no duplicate
    transactions, every transaction is a valid mempool transaction (same bytes) and comes
    after its parents, merkle root, BIP34 height, coinbase value, witness commitment,
    weight and sigops. report["ok"] is True only if every check passed.
    """
    rep: Dict[str, object] = {"errors": []}
    errors: List[str] = rep["errors"]   # type: ignore[assignment]
    header = block.header
    if not block.txs:
        raise ValueError("block has no transactions")
    cb = block.txs[0]
    if int.from_bytes(header.hash(), "little") > target:
        errors.append("header hash above target")
    if header.bits != target_to_bits(target):
        errors.append("nBits does not encode the target")
    if not cb.is_coinbase():
        errors.append("first transaction is not a coinbase")
    if any(t.is_coinbase() for t in block.txs[1:]):
        errors.append("more than one coinbase")
    txids = [t.txid_hex() for t in block.txs]
    if len(set(txids)) != len(txids):
        errors.append("duplicate transaction")
    seen = set()
    fees = 0
    sigops = coinbase_sigops(cb)
    for tx in block.txs[1:]:
        t = tx.txid_hex()
        r = results.get(t)
        if r is None or not r.valid:
            errors.append(f"invalid or unknown tx {t}")
            continue
        if tx.wtxid() != mp.entries[t].tx.wtxid():
            errors.append(f"tx {t} differs from the mempool copy")
        if not r.parents <= seen:
            errors.append(f"tx {t} comes before its parent")
        seen.add(t)
        fees += r.fee
        sigops += r.sigops
    if block.merkle_root() != header.merkle_root:
        errors.append("merkle root mismatch")
    if cb.is_coinbase() and bip34_height(cb.inputs[0].script_sig) != height:
        errors.append("BIP34 height mismatch")
    if cb.output_value() > block_subsidy(height) + fees:
        errors.append("coinbase pays more than subsidy + fees")
    commit = find_commitment(cb)
    if commit is None:
        if any(t.has_witness() for t in block.txs[1:]):
            errors.append("missing witness commitment")
    else:
        wit = cb.inputs[0].witness
        if len(wit) != 1 or len(wit[0]) != 32:
            errors.append("bad coinbase witness")
        elif witness_commitment([t.wtxid() for t in block.txs], wit[0]) != commit:
            errors.append("witness commitment mismatch")
    weight = block.weight()
    if weight > MAX_BLOCK_WEIGHT:
        errors.append("block too heavy")
    if sigops > MAX_BLOCK_SIGOPS_COST:
        errors.append("too many sigops")
    rep.update({"ok": not errors, "fees": fees, "weight": weight, "tx_count": len(block.txs) - 1,
                "sigops": sigops, "block_hash": header.hash_hex()})
    return rep
