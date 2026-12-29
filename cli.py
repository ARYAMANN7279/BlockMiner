#!/usr/bin/env python3
"""blockminer command line.

  python3 cli.py mine <mempool_dir> --height N --out block.json
  python3 cli.py validate-headers <headers.json>
  python3 cli.py stats [mempool_dir]
  python3 cli.py verify <block.json|block.hex> <mempool_dir> --height N
  python3 cli.py check-block <block.hex> [--height N]
  python3 cli.py gen-sample <dir> [--seed S]

All keys used anywhere here are public test keys (regtest). Never real funds.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "keyforge"))  # vendored copy

from keyforge.address import classify  # noqa: E402

from blockminer import samplegen  # noqa: E402
from blockminer.block import Block, assemble_and_mine, check_block, load_block, save_block, verify_block  # noqa: E402
from blockminer.chain import load_headers_file, validate_headers  # noqa: E402
from blockminer.header import DEMO_TARGET  # noqa: E402
from blockminer.mempool import Mempool, load_mempool  # noqa: E402
from blockminer.validate import Context, TxResult, summarize, validate_mempool  # noqa: E402

SAMPLE = os.path.join(HERE, "sample_mempool")


def _context(mp: Mempool, folder: str, height: Optional[int], mtp: Optional[int],
             allow_unverified: bool) -> Context:
    """Height defaults to tip+1 from utxos.json; MTP to its tip_mtp."""
    tip_mtp = None
    upath = os.path.join(folder, "utxos.json")
    if os.path.exists(upath):
        with open(upath) as f:
            tip_mtp = json.load(f).get("tip_mtp")
    if height is None:
        if mp.tip_height is None:
            raise SystemExit("error: --height is required (no utxos.json with tip_height)")
        height = mp.tip_height + 1
    if mtp is None:
        mtp = tip_mtp if tip_mtp is not None else int(time.time()) - 3600
    return Context(height, mtp, allow_unverified)


def _load(folder: str, height, mtp, allow_unverified):
    mp = load_mempool(folder)
    ctx = _context(mp, folder, height, mtp, allow_unverified)
    return mp, ctx, validate_mempool(mp, ctx)


def cmd_mine(a) -> Dict:
    mp, ctx, results = _load(a.mempool, a.height, a.mtp, a.allow_unverified)
    target = int(a.target, 16)
    payout = bytes.fromhex(a.payout_script) if a.payout_script else samplegen.payout_script()
    ts = a.time if a.time is not None else ctx.mtp + 3600
    t0 = time.time()
    mined = assemble_and_mine(mp, results, ctx.height, payout, target,
                              bytes.fromhex(a.prev)[::-1], ts)
    elapsed = time.time() - t0
    tpl, base = mined.template, mined.baseline
    save_block(a.out, mined.block, ctx.height, tpl.fees)
    check = verify_block(load_block(a.out), mp, results, ctx.height, target)
    gain = tpl.fees - base.fees
    return {
        "block_file": a.out,
        "height": ctx.height,
        "mempool": {"loaded": len(mp), "load_errors": len(mp.load_errors), "results": summarize(results)},
        "template": {"fees": tpl.fees, "tx_count": tpl.count, "tx_weight": tpl.weight,
                     "block_weight": mined.block.weight(), "sigops_cost": tpl.sigops},
        "baseline_naive": {"fees": base.fees, "tx_count": base.count, "tx_weight": base.weight},
        "gain_sats": gain,
        "gain_pct": round(100 * gain / base.fees, 2) if base.fees else None,
        "coinbase_value": mined.block.txs[0].output_value(),
        "block_hash": mined.block.header.hash_hex(),
        "hashes_tried": mined.hashes_tried,
        "seconds": round(elapsed, 2),
        "verify": check,
    }


def cmd_validate_headers(a) -> Dict:
    headers = load_headers_file(a.file)
    rep = validate_headers(headers, now=a.now)
    d = rep.to_dict()
    d["heights"] = [min(headers), max(headers)] if headers else []
    return d


def _feerate_buckets(results: Dict[str, TxResult]) -> Dict[str, int]:
    edges = [1, 2, 5, 10, 20, 50, 100, 200]
    out = {}
    for r in results.values():
        if not r.valid:
            continue
        rate = r.fee * 4 / r.weight
        label = next((f"<{e}" for e in edges if rate < e), ">=200")
        out[label] = out.get(label, 0) + 1
    order = [f"<{e}" for e in edges] + [">=200"]
    return {k: out[k] for k in order if k in out}


def cmd_stats(a) -> Dict:
    folder = a.mempool or SAMPLE
    mp, ctx, results = _load(folder, a.height, None, False)
    valid = [r for r in results.values() if r.valid]
    types: Dict[str, int] = {}
    for e in mp.entries.values():
        for o in e.tx.outputs:
            kind, payload = classify(o.script_pubkey)
            name = f"witness_v{payload[0]}" if kind == "witness" else kind
            types[name] = types.get(name, 0) + 1
    with_parents = sum(1 for r in valid if r.parents)
    return {
        "mempool": folder,
        "height": ctx.height,
        "transactions": len(mp),
        "load_errors": mp.load_errors,
        "results": summarize(results),
        "valid_fees": sum(r.fee for r in valid),
        "valid_weight": sum(r.weight for r in valid),
        "valid_weight_vs_block": round(sum(r.weight for r in valid) / 4_000_000, 2),
        "txs_with_unconfirmed_parents": with_parents,
        "feerate_sat_vb": _feerate_buckets(results),
        "output_types": dict(sorted(types.items())),
        "segwit_txs": sum(1 for e in mp.entries.values() if e.tx.has_witness()),
    }


def cmd_verify(a) -> Dict:
    mp, ctx, results = _load(a.mempool, a.height, a.mtp, a.allow_unverified)
    return verify_block(load_block(a.block), mp, results, ctx.height, int(a.target, 16))


def cmd_check_block(a) -> Dict:
    with open(a.file) as f:
        block = Block.parse(bytes.fromhex(f.read().strip()))
    d = check_block(block, a.height)
    d.update({"hash": block.header.hash_hex(), "tx_count": len(block.txs),
              "pow_ok": block.header.check_pow()})
    return d


def cmd_gen_sample(a) -> Dict:
    return samplegen.generate(a.dir, seed=a.seed)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="blockminer", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    m = sub.add_parser("mine", help="build and mine a block from a mempool folder")
    m.add_argument("mempool")
    m.add_argument("--height", type=int)
    m.add_argument("--out", default="block.json", help="where to save the mined block (JSON)")
    m.add_argument("--time", type=int, help="header timestamp (default MTP + 3600)")
    m.add_argument("--mtp", type=int, help="median time past of the previous block")
    m.add_argument("--prev", default="00" * 32, help="previous block hash (display hex)")
    m.add_argument("--target", default=f"{DEMO_TARGET:064x}")
    m.add_argument("--payout-script", help="coinbase output script hex (default: test key)")
    m.add_argument("--allow-unverified", action="store_true",
                   help="accept script types whose signatures are not checked")
    m.set_defaults(fn=cmd_mine)

    v = sub.add_parser("validate-headers", help="check a header chain file")
    v.add_argument("file")
    v.add_argument("--now", type=int, help="current time for the 2-hour future rule")
    v.set_defaults(fn=cmd_validate_headers)

    s = sub.add_parser("stats", help="mempool statistics")
    s.add_argument("mempool", nargs="?")
    s.add_argument("--height", type=int)
    s.set_defaults(fn=cmd_stats)

    c = sub.add_parser("verify", help="check a mined block against consensus rules and a mempool")
    c.add_argument("block", help="block JSON written by mine, or a raw block in hex")
    c.add_argument("mempool")
    c.add_argument("--height", type=int)
    c.add_argument("--mtp", type=int)
    c.add_argument("--target", default=f"{DEMO_TARGET:064x}")
    c.add_argument("--allow-unverified", action="store_true")
    c.set_defaults(fn=cmd_verify)

    b = sub.add_parser("check-block", help="check merkle root and witness commitment of a raw block")
    b.add_argument("file")
    b.add_argument("--height", type=int)
    b.set_defaults(fn=cmd_check_block)

    g = sub.add_parser("gen-sample", help="write the deterministic sample mempool")
    g.add_argument("dir")
    g.add_argument("--seed", type=int, default=7279)
    g.set_defaults(fn=cmd_gen_sample)

    a = p.parse_args(argv)
    try:
        out = a.fn(a)
    except (OSError, ValueError) as e:
        print(json.dumps({"error": type(e).__name__, "message": str(e)}), file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    if isinstance(out, dict) and out.get("ok") is False:
        return 2
    if isinstance(out, dict) and isinstance(out.get("verify"), dict) and not out["verify"]["ok"]:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
