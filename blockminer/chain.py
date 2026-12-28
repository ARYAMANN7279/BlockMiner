"""Header chain validation for mainnet rules.

Headers come as {height: BlockHeader}. Gaps are allowed: each check runs only
when the headers it needs are present, and the report counts how many times
each check actually ran, so "validated" always means something concrete.

Rules:
  pow          hash <= target, target valid and <= powLimit
  genesis      height 0 hashes to the known genesis block
  link         prev_hash == hash of the header at height - 1
  retarget     every 2016 blocks, new target from the last window's timespan
               (Core measures 2015 intervals, the famous off-by-one), clamped 4x
  same-bits    other heights keep the previous nBits (mainnet has no min-difficulty rule)
  mtp          time > median of the previous 11 timestamps
  future       time <= now + 2 hours (only if now is given)
  version      BIP34/66/65 minimum versions after their activation heights
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .header import MAX_TARGET_MAINNET, BlockHeader, bits_to_target, target_to_bits

GENESIS_HASH = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
RETARGET_INTERVAL = 2016
TARGET_TIMESPAN = 14 * 24 * 60 * 60     # two weeks
MTP_SPAN = 11
MAX_FUTURE = 2 * 60 * 60
VERSION_RULES = ((388_381, 4), (363_725, 3), (227_931, 2))   # BIP65, BIP66, BIP34


def retarget_bits(last_bits: int, first_time: int, last_time: int,
                  pow_limit: int = MAX_TARGET_MAINNET) -> int:
    """Core's CalculateNextWorkRequired. first_time is the window's first block."""
    span = last_time - first_time
    span = max(TARGET_TIMESPAN // 4, min(span, TARGET_TIMESPAN * 4))
    new = bits_to_target(last_bits) * span // TARGET_TIMESPAN
    return target_to_bits(min(new, pow_limit))


def median_time_past(times: List[int]) -> int:
    s = sorted(times)
    return s[len(s) // 2]


def chain_work(bits: int) -> int:
    """Expected hashes for one block at this target: 2^256 / (target + 1)."""
    return (1 << 256) // (bits_to_target(bits) + 1)


@dataclass
class ChainReport:
    headers: int = 0
    checks: Dict[str, int] = field(default_factory=lambda: {
        "pow": 0, "genesis": 0, "link": 0, "retarget": 0, "same_bits": 0,
        "mtp": 0, "future": 0, "version": 0})
    errors: List[str] = field(default_factory=list)
    retargets: List[dict] = field(default_factory=list)
    work: int = 0

    @property
    def ok(self) -> bool:
        return not self.errors

    def to_dict(self) -> dict:
        return {"ok": self.ok, "headers": self.headers, "checks": self.checks,
                "errors": self.errors, "retargets": self.retargets,
                "total_work_hex": hex(self.work)}


def validate_headers(headers: Dict[int, BlockHeader], now: Optional[int] = None,
                     pow_limit: int = MAX_TARGET_MAINNET) -> ChainReport:
    rep = ChainReport(headers=len(headers))
    hashes = {h: hd.hash() for h, hd in headers.items()}
    for h in sorted(headers):
        hd = headers[h]
        err = rep.errors.append
        # proof of work
        rep.checks["pow"] += 1
        try:
            target = bits_to_target(hd.bits)
        except ValueError as e:
            err(f"{h}: bad nBits ({e})")
            continue
        if target == 0 or target > pow_limit:
            err(f"{h}: target out of range")
        elif int.from_bytes(hashes[h], "little") > target:
            err(f"{h}: hash above target")
        rep.work += chain_work(hd.bits)
        if h == 0:
            rep.checks["genesis"] += 1
            if hashes[h][::-1].hex() != GENESIS_HASH or hd.prev_hash != b"\x00" * 32:
                err("0: not the mainnet genesis header")
        if h - 1 in headers:
            rep.checks["link"] += 1
            if hd.prev_hash != hashes[h - 1]:
                err(f"{h}: prev hash does not link to {h - 1}")
        # difficulty
        if h > 0 and h % RETARGET_INTERVAL == 0:
            first = h - RETARGET_INTERVAL
            if h - 1 in headers and first in headers:
                rep.checks["retarget"] += 1
                want = retarget_bits(headers[h - 1].bits, headers[first].time, headers[h - 1].time,
                                     pow_limit)
                rep.retargets.append({"height": h, "old_bits": hex(headers[h - 1].bits),
                                      "new_bits": hex(hd.bits), "expected": hex(want),
                                      "timespan": headers[h - 1].time - headers[first].time})
                if hd.bits != want:
                    err(f"{h}: retarget bits {hd.bits:#x}, expected {want:#x}")
        elif h - 1 in headers:
            rep.checks["same_bits"] += 1
            if hd.bits != headers[h - 1].bits:
                err(f"{h}: nBits changed outside a retarget height")
        # median time past
        prev = [h - k for k in range(1, MTP_SPAN + 1) if h - k >= 0]
        if prev and all(p in headers for p in prev):
            rep.checks["mtp"] += 1
            if hd.time <= median_time_past([headers[p].time for p in prev]):
                err(f"{h}: time not above median time past")
        if now is not None:
            rep.checks["future"] += 1
            if hd.time > now + MAX_FUTURE:
                err(f"{h}: time more than 2 hours in the future")
        for start, min_ver in VERSION_RULES:
            if h >= start:
                rep.checks["version"] += 1
                if hd.version < min_ver:
                    err(f"{h}: version {hd.version} below {min_ver}")
                break
    return rep


def load_headers_file(path: str) -> Dict[int, BlockHeader]:
    """Read {"headers": [{"height", "hex"}]} JSON, or a text file of 'height hex' lines."""
    with open(path) as f:
        text = f.read()
    out: Dict[int, BlockHeader] = {}
    if text.lstrip().startswith("{"):
        for item in json.loads(text)["headers"]:
            out[int(item["height"])] = BlockHeader.from_hex(item["hex"])
    else:
        for line in text.splitlines():
            if line.strip() and not line.startswith("#"):
                h, hx = line.split()
                out[int(h)] = BlockHeader.from_hex(hx)
    return out
