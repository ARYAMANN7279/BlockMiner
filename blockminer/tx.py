"""Transaction model: parse and serialize legacy and segwit (BIP144) transactions.

Hashes are kept in internal byte order (as serialized). Display order, the one
explorers and RPC show, is the reverse; the *_hex() helpers return it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List

from keyforge.hashes import hash256

from .encoding import Reader, ser_bytes, ser_compact_size

COIN = 100_000_000
MAX_MONEY = 21_000_000 * COIN
SEQUENCE_FINAL = 0xFFFFFFFF
WITNESS_SCALE = 4


@dataclass
class TxIn:
    prev_txid: bytes          # 32 bytes, internal order
    vout: int
    script_sig: bytes = b""
    sequence: int = SEQUENCE_FINAL
    witness: List[bytes] = field(default_factory=list)

    def outpoint(self) -> tuple:
        """(txid display hex, vout), the key used for UTXO lookups."""
        return (self.prev_txid[::-1].hex(), self.vout)

    def is_null(self) -> bool:
        return self.prev_txid == b"\x00" * 32 and self.vout == 0xFFFFFFFF


@dataclass
class TxOut:
    value: int                # satoshis
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + ser_bytes(self.script_pubkey)


@dataclass
class Tx:
    version: int
    inputs: List[TxIn]
    outputs: List[TxOut]
    locktime: int = 0
    _cache: dict = field(default_factory=dict, repr=False, compare=False)

    # ---------- serialization ----------

    def has_witness(self) -> bool:
        return any(i.witness for i in self.inputs)

    def serialize_legacy(self) -> bytes:
        """Serialization without witness data (the txid preimage)."""
        out = [struct.pack("<i", self.version), ser_compact_size(len(self.inputs))]
        for i in self.inputs:
            out.append(i.prev_txid + struct.pack("<I", i.vout) + ser_bytes(i.script_sig)
                       + struct.pack("<I", i.sequence))
        out.append(ser_compact_size(len(self.outputs)))
        out.extend(o.serialize() for o in self.outputs)
        out.append(struct.pack("<I", self.locktime))
        return b"".join(out)

    def serialize(self) -> bytes:
        """Full serialization: BIP144 format if any input has a witness."""
        if not self.has_witness():
            return self.serialize_legacy()
        legacy = self.serialize_legacy()
        wit = b"".join(ser_compact_size(len(i.witness)) + b"".join(ser_bytes(w) for w in i.witness)
                       for i in self.inputs)
        # version | marker flag | inputs+outputs | witness | locktime
        return legacy[:4] + b"\x00\x01" + legacy[4:-4] + wit + legacy[-4:]

    @classmethod
    def parse(cls, data: bytes) -> "Tx":
        """Parse one transaction; the whole buffer must be consumed."""
        r = Reader(data)
        tx = cls.read(r)
        if r.remaining():
            raise ValueError("trailing bytes after transaction")
        return tx

    @classmethod
    def from_hex(cls, hx: str) -> "Tx":
        return cls.parse(bytes.fromhex(hx))

    @classmethod
    def read(cls, r: Reader) -> "Tx":
        """Read one transaction from a reader (used for blocks too)."""
        version = r.i32()
        n_in = r.compact_size()
        flags = 0
        if n_in == 0:
            flags = r.u8()
            if flags == 0:
                raise ValueError("transaction with zero inputs")
            n_in = r.compact_size()
        if n_in > r.remaining() // 41 + 1:
            raise ValueError("input count larger than data")
        inputs = []
        for _ in range(n_in):
            prev = r.read(32)
            vout = r.u32()
            ss = r.var_bytes()
            seq = r.u32()
            inputs.append(TxIn(prev, vout, ss, seq))
        n_out = r.compact_size()
        if n_out > r.remaining() // 9 + 1:
            raise ValueError("output count larger than data")
        outputs = []
        for _ in range(n_out):
            value = r.i64()
            outputs.append(TxOut(value, r.var_bytes()))
        if flags & 1:
            flags ^= 1
            for i in inputs:
                n = r.compact_size()
                if n > r.remaining():
                    raise ValueError("witness item count larger than data")
                i.witness = [r.var_bytes() for _ in range(n)]
            if not any(i.witness for i in inputs):
                raise ValueError("superfluous witness record")
        if flags:
            raise ValueError("unknown transaction optional data")
        locktime = r.u32()
        return cls(version, inputs, outputs, locktime)

    # ---------- ids and sizes ----------

    def txid(self) -> bytes:
        """hash256 of the legacy serialization, internal order."""
        if "txid" not in self._cache:
            self._cache["txid"] = hash256(self.serialize_legacy())
        return self._cache["txid"]

    def wtxid(self) -> bytes:
        """hash256 of the full serialization (equals txid without witness)."""
        if "wtxid" not in self._cache:
            self._cache["wtxid"] = hash256(self.serialize())
        return self._cache["wtxid"]

    def txid_hex(self) -> str:
        return self.txid()[::-1].hex()

    def wtxid_hex(self) -> str:
        return self.wtxid()[::-1].hex()

    def base_size(self) -> int:
        return len(self.serialize_legacy())

    def total_size(self) -> int:
        return len(self.serialize())

    def weight(self) -> int:
        """BIP141 weight: base size * 3 + total size."""
        if "weight" not in self._cache:
            self._cache["weight"] = self.base_size() * (WITNESS_SCALE - 1) + self.total_size()
        return self._cache["weight"]

    def vsize(self) -> int:
        """Virtual size in vbytes, rounded up."""
        return (self.weight() + WITNESS_SCALE - 1) // WITNESS_SCALE

    def is_coinbase(self) -> bool:
        return len(self.inputs) == 1 and self.inputs[0].is_null()

    def clear_cache(self) -> None:
        """Call after mutating a transaction in place."""
        self._cache.clear()

    def output_value(self) -> int:
        return sum(o.value for o in self.outputs)
