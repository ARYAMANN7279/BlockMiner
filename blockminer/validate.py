"""Mempool validation: structure, amounts, conflicts, finality and signatures.

Each transaction ends up valid or invalid with one reason string. Checks run
in parent-before-child order, so a child of an invalid parent is rejected
with "invalid-parent". Signature checks are real for P2PKH, P2SH-P2WPKH,
P2WPKH and P2TR key path. Other script types are "unsupported-script" unless
allow_unverified is set (then they are accepted without a script check).
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from keyforge import ecdsa, schnorr
from keyforge.address import classify
from keyforge.hashes import hash160
from keyforge.secp256k1 import Point

from .mempool import Entry, Mempool, Outpoint
from .script import legacy_sigops, push_only_data
from .sighash import (SIGHASH_ANYONECANPAY, bip143_sighash, bip341_sighash,
                      legacy_sighash, p2wpkh_script_code)
from .tx import MAX_MONEY, SEQUENCE_FINAL, WITNESS_SCALE, Tx, TxOut

MAX_BLOCK_WEIGHT = 4_000_000
MAX_STANDARD_TX_WEIGHT = 400_000
MAX_BLOCK_SIGOPS_COST = 80_000
MAX_STANDARD_TX_SIGOPS_COST = 16_000
LOCKTIME_THRESHOLD = 500_000_000
SEQ_DISABLE = 1 << 31
SEQ_TYPE_TIME = 1 << 22
SEQ_MASK = 0x0000FFFF
COINBASE_MATURITY = 100


@dataclass
class Context:
    """The block being built: its height, median-time-past of the previous block."""
    height: int
    mtp: int
    allow_unverified: bool = False
    check_signatures: bool = True


@dataclass
class TxResult:
    txid: str
    valid: bool = True
    reason: str = ""
    fee: int = 0
    weight: int = 0
    sigops: int = 0
    parents: Set[str] = field(default_factory=set)
    unverified_inputs: int = 0

    def fail(self, reason: str) -> "TxResult":
        if self.valid:
            self.valid = False
            self.reason = reason
        return self


class ScriptError(Exception):
    pass


# ---------- context-free checks (like Core's CheckTransaction) ----------

def check_structure(tx: Tx) -> Optional[str]:
    """Return a reason string if the tx breaks a context-free rule."""
    if not tx.inputs:
        return "no-inputs"
    if not tx.outputs:
        return "no-outputs"
    if tx.base_size() * WITNESS_SCALE > MAX_BLOCK_WEIGHT:
        return "oversize"
    total = 0
    for o in tx.outputs:
        if o.value < 0:
            return "negative-output"
        if o.value > MAX_MONEY:
            return "output-too-large"
        total += o.value
        if total > MAX_MONEY:
            return "outputs-sum-too-large"
    seen = set()
    for i in tx.inputs:
        if i.outpoint() in seen:
            return "duplicate-input"
        seen.add(i.outpoint())
    if tx.is_coinbase() or any(i.is_null() for i in tx.inputs):
        return "coinbase-in-mempool"
    if tx.weight() > MAX_STANDARD_TX_WEIGHT:
        return "oversize"  # policy: larger than 400,000 WU is not relayed or mined
    return None


# ---------- finality ----------

def is_final(tx: Tx, height: int, mtp: int) -> bool:
    """IsFinalTx with BIP113: time locks compare against median time past."""
    if tx.locktime == 0:
        return True
    limit = height if tx.locktime < LOCKTIME_THRESHOLD else mtp
    if tx.locktime < limit:
        return True
    return all(i.sequence == SEQUENCE_FINAL for i in tx.inputs)


def check_relative_locks(tx: Tx, coin_heights: List[Optional[int]],
                         coin_mtps: List[Optional[int]], ctx: Context) -> Optional[str]:
    """BIP68 for version >= 2. Unknown coin height or time (no UTXO data) is skipped."""
    if tx.version < 2:
        return None
    for i, txin in enumerate(tx.inputs):
        if txin.sequence & SEQ_DISABLE:
            continue
        value = txin.sequence & SEQ_MASK
        if txin.sequence & SEQ_TYPE_TIME:
            coin_mtp = coin_mtps[i]
            if coin_mtp is None:
                continue
            if coin_mtp + (value << 9) - 1 >= ctx.mtp:
                return "non-bip68-final"
        else:
            h = coin_heights[i]
            if h is None:
                continue
            if h + value - 1 >= ctx.height:
                return "non-bip68-final"
    return None


# ---------- signatures ----------

def _ecdsa_check(sig_with_type: bytes, pubkey: bytes, digest_fn) -> None:
    if len(sig_with_type) < 9:
        raise ScriptError("bad-signature-encoding")
    hash_type = sig_with_type[-1]
    if hash_type & ~SIGHASH_ANYONECANPAY not in (1, 2, 3):
        raise ScriptError("bad-sighash-type")
    try:
        r, s = ecdsa.der_decode(sig_with_type[:-1])
        pt = Point.parse(pubkey)
    except ValueError as e:
        raise ScriptError("bad-signature-encoding") from e
    if not ecdsa.is_low_s(s):
        raise ScriptError("high-s")
    if not ecdsa.verify(pt, digest_fn(hash_type), r, s):
        raise ScriptError("bad-signature")


def verify_input(tx: Tx, n: int, spent: List[TxOut], check_sigs: bool = True) -> str:
    """Check input n. Returns the script type name; raises ScriptError if invalid.

    Returns "unsupported" for types this module does not verify.
    """
    txin = tx.inputs[n]
    prev = spent[n]
    kind, payload = classify(prev.script_pubkey)
    if kind == "p2pkh":
        if txin.witness:
            raise ScriptError("unexpected-witness")
        try:
            items = push_only_data(txin.script_sig)
        except ValueError as e:
            raise ScriptError("bad-scriptsig") from e
        if len(items) != 2:
            raise ScriptError("bad-scriptsig")
        sig, pub = items
        if hash160(pub) != payload:
            raise ScriptError("pubkey-hash-mismatch")
        if check_sigs:
            _ecdsa_check(sig, pub, lambda ht: legacy_sighash(tx, n, prev.script_pubkey, ht))
        return "p2pkh"
    if kind == "p2sh":
        try:
            items = push_only_data(txin.script_sig)
        except ValueError as e:
            raise ScriptError("bad-scriptsig") from e
        if not items:
            raise ScriptError("bad-scriptsig")
        redeem = items[-1]
        if hash160(redeem) != payload:
            raise ScriptError("redeem-script-mismatch")
        if len(items) == 1 and len(redeem) == 22 and redeem[:2] == b"\x00\x14":
            _p2wpkh(tx, n, redeem[2:], prev.value, check_sigs)
            return "p2sh-p2wpkh"
        return "unsupported"
    if kind == "witness":
        ver, prog = payload
        if txin.script_sig:
            raise ScriptError("scriptsig-not-empty")
        if ver == 0 and len(prog) == 20:
            _p2wpkh(tx, n, prog, prev.value, check_sigs)
            return "p2wpkh"
        if ver == 1 and len(prog) == 32:
            wit = list(txin.witness)
            annex = None
            if len(wit) >= 2 and wit[-1][:1] == b"\x50":
                annex = wit.pop()
            if len(wit) != 1:
                return "unsupported"  # script path
            sig = wit[0]
            if len(sig) == 64:
                ht = 0
            elif len(sig) == 65 and sig[-1] != 0:
                ht = sig[-1]
            else:
                raise ScriptError("bad-schnorr-signature-size")
            if check_sigs:
                try:
                    digest = bip341_sighash(tx, n, spent, ht, annex)
                except ValueError as e:
                    raise ScriptError("bad-sighash-type") from e
                if not schnorr.verify(prog, digest, sig[:64]):
                    raise ScriptError("bad-signature")
            return "p2tr"
        return "unsupported"
    return "unsupported"


def _p2wpkh(tx: Tx, n: int, h160: bytes, amount: int, check_sigs: bool) -> None:
    wit = tx.inputs[n].witness
    if len(wit) != 2:
        raise ScriptError("bad-witness")
    sig, pub = wit
    if len(pub) != 33:
        raise ScriptError("witness-pubkey-type")  # segwit v0 needs compressed keys (policy)
    if hash160(pub) != h160:
        raise ScriptError("pubkey-hash-mismatch")
    if check_sigs:
        code = p2wpkh_script_code(h160)
        _ecdsa_check(sig, pub, lambda ht: bip143_sighash(tx, n, code, amount, ht))


def sigop_cost(tx: Tx, spent: List[TxOut]) -> int:
    """Sigop cost like Core's GetTransactionSigOpCost for the types we know."""
    legacy = sum(legacy_sigops(i.script_sig) for i in tx.inputs)
    legacy += sum(legacy_sigops(o.script_pubkey) for o in tx.outputs)
    cost = legacy * WITNESS_SCALE
    for txin, prev in zip(tx.inputs, spent):
        kind, payload = classify(prev.script_pubkey)
        if kind == "p2sh":
            try:
                items = push_only_data(txin.script_sig)
            except ValueError:
                continue
            if items:
                redeem = items[-1]
                if len(redeem) == 22 and redeem[:2] == b"\x00\x14":
                    cost += 1
                else:
                    cost += legacy_sigops(redeem) * WITNESS_SCALE
        elif kind == "witness" and payload[0] == 0 and len(payload[1]) == 20:
            cost += 1
    return cost


# ---------- whole mempool ----------

def topo_order(mp: Mempool) -> List[str]:
    """Parents before children; ties by load order. Cycles end up at the end."""
    children: Dict[str, List[str]] = {t: [] for t in mp.entries}
    indeg = {t: 0 for t in mp.entries}
    for t, e in mp.entries.items():
        for p in {i.outpoint()[0] for i in e.tx.inputs}:
            if p in mp.entries and p != t:
                children[p].append(t)
                indeg[t] += 1
    ready = sorted((mp.entries[t].order, t) for t, d in indeg.items() if d == 0)
    out: List[str] = []
    heapq.heapify(ready)
    while ready:
        _, t = heapq.heappop(ready)
        out.append(t)
        for c in children[t]:
            indeg[c] -= 1
            if indeg[c] == 0:
                heapq.heappush(ready, (mp.entries[c].order, c))
    done = set(out)
    return out + [t for t in mp.entries if t not in done]


def _resolve_inputs(e: Entry, mp: Mempool, results: Dict[str, TxResult], ctx: Context,
                    res: TxResult):
    """Find the output each input spends. Returns (spent, heights, mtps) or None on failure."""
    spent, heights, mtps = [], [], []
    for k, txin in enumerate(e.tx.inputs):
        ptxid, vout = txin.outpoint()
        declared = e.declared_prevouts[k]
        if ptxid in mp.entries:
            if ptxid not in results or not results[ptxid].valid:
                res.fail("invalid-parent")
                return None
            parent = mp.entries[ptxid].tx
            if vout >= len(parent.outputs):
                res.fail("missing-input")
                return None
            out = parent.outputs[vout]
            res.parents.add(ptxid)
            heights.append(ctx.height)   # an unconfirmed coin counts as in the new block
            mtps.append(ctx.mtp)
        elif mp.utxos is not None:
            u = mp.utxos.get((ptxid, vout))
            if u is None:
                res.fail("missing-input")
                return None
            if u.coinbase and u.height is not None and ctx.height - u.height < COINBASE_MATURITY:
                res.fail("premature-coinbase-spend")
                return None
            out = TxOut(u.value, u.script_pubkey)
            heights.append(u.height)
            mtps.append(u.mtp)
        elif declared is not None:
            out = declared
            heights.append(None)
            mtps.append(None)
        else:
            res.fail("missing-input")
            return None
        if declared is not None and (declared.value != out.value
                                     or declared.script_pubkey != out.script_pubkey):
            res.fail("prevout-mismatch")
            return None
        spent.append(out)
    return spent, heights, mtps


def validate_entry(e: Entry, mp: Mempool, results: Dict[str, TxResult], ctx: Context) -> TxResult:
    tx = e.tx
    res = TxResult(e.txid, weight=tx.weight())
    reason = check_structure(tx)
    if reason:
        return res.fail(reason)
    resolved = _resolve_inputs(e, mp, results, ctx, res)
    if resolved is None:
        return res
    spent, heights, mtps = resolved
    total_in = 0
    for out in spent:
        if not 0 <= out.value <= MAX_MONEY:
            return res.fail("input-out-of-range")
        total_in += out.value
    if total_in > MAX_MONEY:
        return res.fail("inputs-sum-too-large")
    if total_in < tx.output_value():
        return res.fail("overspend")
    res.fee = total_in - tx.output_value()
    if not is_final(tx, ctx.height, ctx.mtp):
        return res.fail("non-final")
    reason = check_relative_locks(tx, heights, mtps, ctx)
    if reason:
        return res.fail(reason)
    res.sigops = sigop_cost(tx, spent)
    if res.sigops > MAX_STANDARD_TX_SIGOPS_COST:
        return res.fail("too-many-sigops")
    for n in range(len(tx.inputs)):
        try:
            kind = verify_input(tx, n, spent, ctx.check_signatures)
        except ScriptError as err:
            return res.fail(str(err))
        if kind == "unsupported":
            if not ctx.allow_unverified:
                return res.fail("unsupported-script")
            res.unverified_inputs += 1
    return res


def _descendants(start: Set[str], mp: Mempool) -> Set[str]:
    kids: Dict[str, Set[str]] = {}
    for t, e in mp.entries.items():
        for i in e.tx.inputs:
            kids.setdefault(i.outpoint()[0], set()).add(t)
    out, stack = set(), list(start)
    while stack:
        for c in kids.get(stack.pop(), ()):
            if c not in out and c not in start:
                out.add(c)
                stack.append(c)
    return out


def resolve_conflicts(mp: Mempool, results: Dict[str, TxResult]) -> None:
    """Two valid txs spending one outpoint: keep the higher fee rate one (greedy)."""
    spenders: Dict[Outpoint, List[str]] = {}
    for t, r in results.items():
        if r.valid:
            for i in mp.entries[t].tx.inputs:
                spenders.setdefault(i.outpoint(), []).append(t)
    involved = {t for ts in spenders.values() if len(ts) > 1 for t in ts}
    if not involved:
        return
    claimed: Set[Outpoint] = set()
    losers: Set[str] = set()
    ranked = sorted(involved, key=lambda t: (-results[t].fee / results[t].weight,
                                             mp.entries[t].order))
    for t in ranked:
        ops = {i.outpoint() for i in mp.entries[t].tx.inputs}
        if ops & claimed:
            losers.add(t)
            results[t].fail("double-spend")
        else:
            claimed |= ops
    for d in _descendants(losers, mp):
        results[d].fail("invalid-parent")


def validate_mempool(mp: Mempool, ctx: Context) -> Dict[str, TxResult]:
    """Validate everything. Returns txid -> TxResult."""
    results: Dict[str, TxResult] = {}
    for t in topo_order(mp):
        results[t] = validate_entry(mp.entries[t], mp, results, ctx)
    resolve_conflicts(mp, results)
    return results


def summarize(results: Dict[str, TxResult]) -> Dict[str, int]:
    """Count of transactions per reason ("valid" for the good ones)."""
    out: Dict[str, int] = {}
    for r in results.values():
        key = "valid" if r.valid else r.reason
        out[key] = out.get(key, 0) + 1
    return dict(sorted(out.items()))
