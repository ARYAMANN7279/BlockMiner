"""Merkle root over 32-byte hashes in internal byte order.

When a level has an odd number of nodes the last one is paired with itself
(Bitcoin's duplicate-last rule, the source of CVE-2012-2459).
"""

from typing import List

from keyforge.hashes import hash256


def merkle_root(hashes: List[bytes]) -> bytes:
    """Return the merkle root. Raises on an empty list (a block always has a coinbase)."""
    if not hashes:
        raise ValueError("merkle root of an empty list")
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def has_duplicate_mutation(hashes: List[bytes]) -> bool:
    """True if some level has two equal adjacent nodes in a pair (CVE-2012-2459)."""
    level = list(hashes)
    while len(level) > 1:
        for i in range(0, len(level) - 1, 2):
            if level[i] == level[i + 1]:
                return True
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return False
