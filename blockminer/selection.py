"""Block template selection.

ancestor_score_select follows Bitcoin Core's addPackageTxs: always take the
transaction whose *ancestor package* (itself plus all unconfirmed ancestors
not yet in the block) has the best fee per weight, add the whole package
parents first, then update the package numbers of its descendants. This is
what makes child-pays-for-parent (CPFP) work.

naive_select is the baseline: sort by each transaction's own fee rate and
take it only if its parents are already in.
"""

from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Set

from .validate import MAX_BLOCK_SIGOPS_COST, MAX_BLOCK_WEIGHT


@dataclass
class Candidate:
    txid: str
    fee: int
    weight: int
    sigops: int = 0
    parents: Set[str] = field(default_factory=set)


@dataclass
class Template:
    txids: List[str]
    fees: int
    weight: int          # transactions only, coinbase and header not included
    sigops: int

    @property
    def count(self) -> int:
        return len(self.txids)


def _ancestors(cands: Dict[str, Candidate]) -> Dict[str, Set[str]]:
    """Transitive in-mempool ancestors of each candidate (not including itself)."""
    memo: Dict[str, Set[str]] = {}

    def walk(t: str) -> Set[str]:
        if t in memo:
            return memo[t]
        stack, out = [p for p in cands[t].parents if p in cands], set()
        while stack:
            p = stack.pop()
            if p not in out:
                out.add(p)
                stack.extend(q for q in cands[p].parents if q in cands)
        memo[t] = out
        return out

    for t in cands:
        walk(t)
    return memo


def ancestor_score_select(cands: Iterable[Candidate], max_weight: int = MAX_BLOCK_WEIGHT,
                          max_sigops: int = MAX_BLOCK_SIGOPS_COST) -> Template:
    """Greedy by ancestor fee rate. max_weight/max_sigops are what is left for txs."""
    c = {x.txid: x for x in cands}
    anc = _ancestors(c)
    desc: Dict[str, Set[str]] = {t: set() for t in c}
    for t, a in anc.items():
        for p in a:
            desc[p].add(t)
    # ancestor package totals of txs not yet included
    pkg_fee = {t: c[t].fee + sum(c[p].fee for p in anc[t]) for t in c}
    pkg_w = {t: c[t].weight + sum(c[p].weight for p in anc[t]) for t in c}
    pkg_s = {t: c[t].sigops + sum(c[p].sigops for p in anc[t]) for t in c}
    version = {t: 0 for t in c}
    heap = [(-pkg_fee[t] / pkg_w[t], t, 0) for t in c]
    heapq.heapify(heap)
    included: Set[str] = set()
    failed: Set[str] = set()
    order: List[str] = []
    weight = sigops = fees = 0
    while heap:
        _, t, ver = heapq.heappop(heap)
        if t in included or t in failed or ver != version[t]:
            continue
        if weight + pkg_w[t] > max_weight or sigops + pkg_s[t] > max_sigops:
            failed.add(t)
            continue
        package = [p for p in anc[t] if p not in included] + [t]
        package.sort(key=lambda x: len(anc[x]))   # fewer ancestors first = parents first
        touched: Set[str] = set()
        for x in package:
            included.add(x)
            order.append(x)
            weight += c[x].weight
            sigops += c[x].sigops
            fees += c[x].fee
            for d in desc[x]:
                if d not in included:
                    pkg_fee[d] -= c[x].fee
                    pkg_w[d] -= c[x].weight
                    pkg_s[d] -= c[x].sigops
                    touched.add(d)
        for d in touched - included:
            version[d] += 1
            if d not in failed:
                heapq.heappush(heap, (-pkg_fee[d] / pkg_w[d], d, version[d]))
    return Template(order, fees, weight, sigops)


def naive_select(cands: Iterable[Candidate], max_weight: int = MAX_BLOCK_WEIGHT,
                 max_sigops: int = MAX_BLOCK_SIGOPS_COST) -> Template:
    """Baseline: one pass by own fee rate, skip a tx whose parents are not in yet."""
    included: Set[str] = set()
    order: List[str] = []
    weight = sigops = fees = 0
    for x in sorted(cands, key=lambda x: (-x.fee / x.weight, x.txid)):
        if not x.parents <= included:
            continue
        if weight + x.weight > max_weight or sigops + x.sigops > max_sigops:
            continue
        included.add(x.txid)
        order.append(x.txid)
        weight += x.weight
        sigops += x.sigops
        fees += x.fee
    return Template(order, fees, weight, sigops)


def check_template_order(txids: List[str], cands: Dict[str, Candidate]) -> bool:
    """Every in-mempool parent appears before its child."""
    seen: Set[str] = set()
    for t in txids:
        if not {p for p in cands[t].parents if p in cands} <= seen:
            return False
        seen.add(t)
    return True
