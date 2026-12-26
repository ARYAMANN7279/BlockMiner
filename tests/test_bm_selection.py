"""Block template selection: ancestor fee rate (CPFP aware) vs a naive baseline."""

import itertools
import random

from blockminer.selection import Candidate, ancestor_score_select, check_template_order, naive_select


def C(txid, fee, weight, parents=(), sigops=0):
    return Candidate(txid, fee, weight, sigops, set(parents))


def test_cpfp_child_pulls_in_parent():
    cands = [C("parent", 100, 1000), C("child", 5000, 500, ["parent"]), C("other", 1000, 1000)]
    anc = ancestor_score_select(cands, max_weight=1500)
    assert anc.txids == ["parent", "child"] and anc.fees == 5100
    naive = naive_select(cands, max_weight=1500)
    assert naive.txids == ["other"] and naive.fees == 1000


def test_ancestor_scores_update_after_inclusion():
    """Once the parent is in, the second child is judged on its own fee rate."""
    cands = [C("p", 0, 1000), C("c1", 9000, 1000, ["p"]), C("c2", 3000, 1000, ["p"]),
             C("x", 2500, 1000)]
    t = ancestor_score_select(cands, max_weight=3000)
    assert t.txids == ["p", "c1", "c2"]   # c2 (3.0/WU alone) beats x (2.5/WU) after p is in
    assert t.fees == 12000


def test_grandchild_package_and_order():
    cands = [C("a", 10, 400), C("b", 10, 400, ["a"]), C("c", 10_000, 400, ["b"]), C("z", 500, 400)]
    t = ancestor_score_select(cands, max_weight=2000)
    assert t.txids[:3] == ["a", "b", "c"]
    assert check_template_order(t.txids, {c.txid: c for c in cands})


def test_package_too_big_is_skipped_but_others_fill():
    cands = [C("big", 1, 5000), C("kid", 100_000, 100, ["big"]), C("s1", 500, 400), C("s2", 400, 400)]
    t = ancestor_score_select(cands, max_weight=1000)
    assert set(t.txids) == {"s1", "s2"} and t.weight == 800


def test_sigop_limit_respected():
    cands = [C("heavy", 10_000, 100, sigops=900), C("light", 5_000, 100, sigops=10)]
    t = ancestor_score_select(cands, max_weight=10_000, max_sigops=500)
    assert t.txids == ["light"] and t.sigops == 10


def test_no_dependencies_matches_naive():
    rng = random.Random(3)
    cands = [C(f"t{i}", rng.randint(100, 10_000), rng.randint(200, 3000)) for i in range(200)]
    a = ancestor_score_select(cands, max_weight=100_000)
    n = naive_select(cands, max_weight=100_000)
    assert a.fees == n.fees and set(a.txids) == set(n.txids)


def _random_dag(rng, n):
    cands = []
    for i in range(n):
        parents = [f"t{j}" for j in range(i) if rng.random() < 0.25]
        cands.append(C(f"t{i}", rng.randint(0, 5000), rng.randint(100, 1000), parents[:2]))
    return cands


def _optimum(cands, limit):
    by = {c.txid: c for c in cands}
    best = 0
    for r in range(len(cands) + 1):
        for combo in itertools.combinations(cands, r):
            ids = {c.txid for c in combo}
            if sum(c.weight for c in combo) > limit:
                continue
            if all(by[c.txid].parents <= ids for c in combo):
                best = max(best, sum(c.fee for c in combo))
    return best


def test_against_brute_force_on_small_mempools():
    """Greedy is never above the optimum, always parent-closed, usually close to it."""
    rng = random.Random(7)
    ratios = []
    for _ in range(40):
        cands = _random_dag(rng, 9)
        limit = rng.randint(1000, 3000)
        t = ancestor_score_select(cands, max_weight=limit)
        by = {c.txid: c for c in cands}
        assert t.weight <= limit
        assert check_template_order(t.txids, by)
        best = _optimum(cands, limit)
        assert t.fees <= best
        ratios.append(t.fees / best if best else 1.0)
    assert sum(ratios) / len(ratios) > 0.9


def test_ancestor_beats_naive_on_cpfp_heavy_mix():
    rng = random.Random(11)
    cands = []
    for i in range(100):
        cands.append(C(f"p{i}", 100, 1000))                     # stuck parents at 0.1 sat/WU
        cands.append(C(f"c{i}", rng.randint(20_000, 40_000), 600, [f"p{i}"]))
        cands.append(C(f"s{i}", rng.randint(2_000, 6_000), 1000))
    a = ancestor_score_select(cands, max_weight=150_000)
    n = naive_select(cands, max_weight=150_000)
    assert a.fees > n.fees
    assert check_template_order(a.txids, {c.txid: c for c in cands})


def test_order_check_catches_child_first():
    by = {"p": C("p", 1, 1), "c": C("c", 1, 1, ["p"])}
    assert check_template_order(["p", "c"], by)
    assert not check_template_order(["c", "p"], by)
    assert not check_template_order(["c"], by)
