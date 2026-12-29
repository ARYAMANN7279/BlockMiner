#!/usr/bin/env python3
"""Fetch the real mainnet test data into vectors/ (read-only public APIs).

Sources:
  headers   https://mempool.space/api/block-height/<h> and /api/block/<hash>/header
  windows   https://mempool.space/api/v1/blocks/<h> (15 blocks per call); each
            header is rebuilt from the JSON fields and its hash must equal the
            block id, so a bad rebuild can not slip through
  blocks    https://mempool.space/api/block/<hash>/raw
  BIPs      https://raw.githubusercontent.com/bitcoin/bips/master/...

Run from anywhere: python3 scripts/fetch_vectors.py
The files are committed, so tests never touch the network.
"""

import hashlib
import json
import os
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(HERE, "..", "vectors")
API = "https://mempool.space/api"
UA = "blockminer-test-fetch/1.0"


def get(url: str) -> bytes:
    """GET with curl (Python's urllib hung on this machine; curl did not)."""
    for attempt in range(5):
        res = subprocess.run(["curl", "-sfL", "-m", "60", "-A", UA, url], capture_output=True)
        if res.returncode == 0 and res.stdout:
            time.sleep(0.25)
            return res.stdout
        print("retry", url, res.returncode, file=sys.stderr, flush=True)
        time.sleep(2 + 3 * attempt)
    raise RuntimeError("failed " + url)


def hash256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def header_by_height(h: int) -> str:
    bhash = get(f"{API}/block-height/{h}").decode().strip()
    hx = get(f"{API}/block/{bhash}/header").decode().strip()
    assert hash256(bytes.fromhex(hx))[::-1].hex() == bhash
    return hx


def rebuild(b: dict) -> str:
    prev = bytes.fromhex(b.get("previousblockhash") or "00" * 32)[::-1]
    raw = (struct.pack("<i", b["version"]) + prev
           + bytes.fromhex(b["merkle_root"])[::-1]
           + struct.pack("<III", b["timestamp"], b["bits"], b["nonce"]))
    if hash256(raw)[::-1].hex() != b["id"]:
        raise ValueError(f"rebuilt header does not hash to block {b['height']}")
    return raw.hex()


def window(lo: int, hi: int) -> dict:
    """All headers with lo <= height <= hi, using the 15-per-call endpoint."""
    out = {}
    h = hi
    while h >= lo:
        for b in json.loads(get(f"{API}/v1/blocks/{h}")):
            if lo <= b["height"] <= hi:
                out[b["height"]] = rebuild(b)
        h -= 15
    return out


def save_headers():
    headers = {}
    headers[0] = header_by_height(0)
    headers.update(window(30240, 32260))       # first real retarget at 32256
    k = 979776                                 # 2016 * 486, a recent retarget
    headers[k - 2016] = header_by_height(k - 2016)
    # one block before each window start, to show the off-by-one in tests
    headers[30239] = header_by_height(30239)
    headers[k - 2017] = header_by_height(k - 2017)
    headers.update(window(k - 12, k + 3))
    doc = {
        "source": "mempool.space public API, fetched 23 Dec 2026 (read-only). "
                  "Heights 0, 30239, 977759, 977760 via /api/block-height + /api/block/<hash>/header; "
                  "windows via /api/v1/blocks/<h>, header rebuilt and checked against the block id.",
        "network": "mainnet",
        "headers": [{"height": h, "hex": headers[h]} for h in sorted(headers)],
    }
    with open(os.path.join(VEC, "mainnet_headers.json"), "w") as f:
        json.dump(doc, f, indent=0)
    print("headers", len(headers), flush=True)


def save_blocks(heights):
    meta = []
    for h in heights:
        bhash = get(f"{API}/block-height/{h}").decode().strip()
        info = json.loads(get(f"{API}/block/{bhash}"))
        raw = get(f"{API}/block/{bhash}/raw")
        with open(os.path.join(VEC, f"block_{h}.hex"), "w") as f:
            f.write(raw.hex())
        meta.append({"height": h, "hash": bhash, "merkle_root": info["merkle_root"],
                     "tx_count": info["tx_count"], "size": info["size"],
                     "weight": info["weight"], "file": f"block_{h}.hex"})
        print("block", h, info["tx_count"], info["size"], info["weight"], flush=True)
    doc = {"source": "mempool.space /api/block/<hash>/raw and /api/block/<hash>, fetched 23 Dec 2026",
           "blocks": meta}
    with open(os.path.join(VEC, "mainnet_blocks.json"), "w") as f:
        json.dump(doc, f, indent=1)


def save_bips():
    base = "https://raw.githubusercontent.com/bitcoin/"
    files = {
        "bip-0143.mediawiki": base + "bips/master/bip-0143.mediawiki",
        "bip341-wallet-test-vectors.json": base + "bips/master/bip-0341/wallet-test-vectors.json",
        "sighash.json": base + "bitcoin/master/src/test/data/sighash.json",
    }
    for name, url in files.items():
        with open(os.path.join(VEC, name), "wb") as f:
            f.write(get(url))
        print("saved", name)


if __name__ == "__main__":
    what = sys.argv[1:] or ["bips", "headers", "blocks"]
    os.makedirs(VEC, exist_ok=True)
    if "bips" in what:
        save_bips()
    if "headers" in what:
        save_headers()
    if "blocks" in what:
        heights = [int(x) for x in os.environ.get("BLOCKS", "170,100000").split(",")]
        save_blocks(heights)
