"""Block header (80 bytes), compact nBits <-> target, and the proof of work loop."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

from keyforge.hashes import hash256

MAX_TARGET_MAINNET = 0x00000000FFFF << 208   # powLimit, nBits 0x1d00ffff
# Easy target for demos and tests (nBits 0x1f00ffff): about 65,536 hashes per block on
# average, so a block mines in well under a second, in the spirit of regtest's low difficulty.
DEMO_TARGET = int("0000ffff" + "00" * 28, 16)


def bits_to_target(bits: int) -> int:
    """Decode compact nBits (Core's arith_uint256::SetCompact).

    Raises ValueError for negative or overflowing encodings, which consensus
    treats as invalid.
    """
    exponent = bits >> 24
    word = bits & 0x007FFFFF
    if exponent <= 3:
        word >>= 8 * (3 - exponent)
        target = word
    else:
        target = word << (8 * (exponent - 3))
    if word and bits & 0x00800000:
        raise ValueError("negative compact target")
    if word and (exponent > 34 or (word > 0xFF and exponent > 33)
                 or (word > 0xFFFF and exponent > 32)):
        raise ValueError("compact target overflows 256 bits")
    return target


def target_to_bits(target: int) -> int:
    """Encode a target as compact nBits (Core's GetCompact, truncating)."""
    if target < 0:
        raise ValueError("negative target")
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        compact = target << (8 * (3 - size))
    else:
        compact = target >> (8 * (size - 3))
    if compact & 0x00800000:   # would read as negative: shift one byte
        compact >>= 8
        size += 1
    return (size << 24) | compact


def target_to_difficulty(target: int) -> float:
    return MAX_TARGET_MAINNET / target if target else float("inf")


@dataclass
class BlockHeader:
    version: int
    prev_hash: bytes       # internal order
    merkle_root: bytes     # internal order
    time: int
    bits: int
    nonce: int

    def serialize(self) -> bytes:
        return (struct.pack("<i", self.version) + self.prev_hash + self.merkle_root
                + struct.pack("<III", self.time, self.bits, self.nonce))

    @classmethod
    def parse(cls, data: bytes) -> "BlockHeader":
        if len(data) != 80:
            raise ValueError("header must be 80 bytes")
        version = struct.unpack("<i", data[:4])[0]
        t, bits, nonce = struct.unpack("<III", data[68:80])
        return cls(version, data[4:36], data[36:68], t, bits, nonce)

    @classmethod
    def from_hex(cls, hx: str) -> "BlockHeader":
        return cls.parse(bytes.fromhex(hx))

    def hash(self) -> bytes:
        return hash256(self.serialize())

    def hash_hex(self) -> str:
        return self.hash()[::-1].hex()

    def target(self) -> int:
        return bits_to_target(self.bits)

    def check_pow(self, target: Optional[int] = None) -> bool:
        """Hash, read as a little-endian number, must be <= target (Core uses >)."""
        t = self.target() if target is None else target
        return int.from_bytes(self.hash(), "little") <= t


def mine(header: BlockHeader, target: int, start_nonce: int = 0,
         max_tries: int = 1 << 32) -> Optional[int]:
    """Search nonces from start_nonce. Returns the winning nonce or None.

    Only the last 4 bytes change, so the first 76 are serialized once.
    """
    prefix = header.serialize()[:76]
    pack = struct.Struct("<I").pack
    nonce = start_nonce
    end = min(start_nonce + max_tries, 1 << 32)
    while nonce < end:
        if int.from_bytes(hash256(prefix + pack(nonce)), "little") <= target:
            header.nonce = nonce
            return nonce
        nonce += 1
    return None
