"""Deterministic sample mempool built with throwaway test keys (regtest only).

Keys are sha256("blockminer regtest test key <i>"): public, worthless, never
use them for real funds. The same seed always gives the same files.

Contents: normal payments of four script types, large many-output txs that
make the mempool heavier than one block, CPFP families (cheap parent, rich
child, some grandchildren), a .hex file of raw txs, and invalid txs on
purpose, each listed in expected_invalid.json with the reason we expect.
"""

from __future__ import annotations

import json
import os
import random
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from keyforge import ecdsa, schnorr
from keyforge.address import p2pkh_script, p2sh_script, p2tr_script, p2wpkh_script
from keyforge.hashes import hash160, sha256, tagged_hash
from keyforge.secp256k1 import N, g_mul

from .mempool import tx_to_json
from .script import push_data
from .sighash import (SIGHASH_ALL, SIGHASH_ANYONECANPAY, bip143_sighash, bip341_sighash,
                      legacy_sighash, p2wpkh_script_code)
from .tx import Tx, TxIn, TxOut

KINDS = ("p2pkh", "p2wpkh", "p2sh-p2wpkh", "p2tr")
TIP_HEIGHT = 879_999          # the sample block is built at height 880,000
TIP_MTP = 1_735_000_000


@dataclass
class Key:
    sec: int
    kind: str

    @property
    def pub(self) -> bytes:
        return g_mul(self.sec).sec(True)

    def tweaked(self) -> Tuple[int, bytes]:
        """BIP86-style key path tweak: Q = P + H_TapTweak(P)*G. Returns (secret, xonly Q)."""
        pt = g_mul(self.sec)
        d = self.sec if pt.has_even_y else N - self.sec
        t = int.from_bytes(tagged_hash("TapTweak", pt.xonly()), "big")
        dq = (d + t) % N
        return dq, g_mul(dq).xonly()

    def script(self) -> bytes:
        if self.kind == "p2pkh":
            return p2pkh_script(hash160(self.pub))
        if self.kind == "p2wpkh":
            return p2wpkh_script(self.pub)
        if self.kind == "p2sh-p2wpkh":
            return p2sh_script(hash160(b"\x00\x14" + hash160(self.pub)))
        return p2tr_script(self.tweaked()[1])


def sample_key(i: int, kind: str) -> Key:
    d = int.from_bytes(sha256(f"blockminer regtest test key {i}".encode()), "big") % N
    return Key(d or 1, kind)


def sign_input(tx: Tx, n: int, key: Key, spent: List[TxOut], hash_type: int = SIGHASH_ALL) -> None:
    """Fill scriptSig/witness of input n for key's script type."""
    txin = tx.inputs[n]
    amount = spent[n].value
    if key.kind == "p2pkh":
        z = legacy_sighash(tx, n, spent[n].script_pubkey, hash_type)
        sig = ecdsa.der_encode(*ecdsa.sign(key.sec, z)) + bytes([hash_type])
        txin.script_sig = push_data(sig) + push_data(key.pub)
        txin.witness = []
    elif key.kind in ("p2wpkh", "p2sh-p2wpkh"):
        code = p2wpkh_script_code(hash160(key.pub))
        z = bip143_sighash(tx, n, code, amount, hash_type)
        sig = ecdsa.der_encode(*ecdsa.sign(key.sec, z)) + bytes([hash_type])
        txin.witness = [sig, key.pub]
        txin.script_sig = push_data(b"\x00\x14" + hash160(key.pub)) if key.kind == "p2sh-p2wpkh" else b""
    else:
        dq, _ = key.tweaked()
        z = bip341_sighash(tx, n, spent, hash_type)
        sig = schnorr.sign(dq.to_bytes(32, "big"), z, sha256(z + b"aux"))
        txin.witness = [sig if hash_type == 0 else sig + bytes([hash_type])]
        txin.script_sig = b""
    tx.clear_cache()


class Generator:
    def __init__(self, seed: int = 7279):
        self.rng = random.Random(seed)
        self.key_n = 0
        self.utxos: List[dict] = []
        self.files: Dict[str, dict] = {}
        self.expected_invalid: Dict[str, str] = {}
        self.raw_lines: List[str] = []
        self.keys: Dict[bytes, Key] = {}      # scriptPubKey -> key, to spend our outputs

    # ---------- helpers ----------

    def new_key(self, kind: Optional[str] = None) -> Key:
        self.key_n += 1
        k = sample_key(self.key_n, kind or KINDS[self.key_n % 4])
        self.keys[k.script()] = k
        return k

    def confirmed(self, value: int, kind: Optional[str] = None, coinbase: bool = False,
                  height: Optional[int] = None) -> Tuple[TxIn, TxOut]:
        """Make a confirmed UTXO owned by a fresh key."""
        k = self.new_key(kind)
        txid = sha256(f"funding {self.key_n}".encode())
        out = TxOut(value, k.script())
        h = height if height is not None else TIP_HEIGHT - self.rng.randint(100, 5000)
        self.utxos.append({"txid": txid[::-1].hex(), "vout": 0, "value": value,
                           "scriptpubkey": out.script_pubkey.hex(), "height": h,
                           "coinbase": coinbase})
        return TxIn(txid, 0, sequence=0xFFFFFFFD), out

    def build(self, ins: List[Tuple[TxIn, TxOut]], pays: List[TxOut], feerate: float,
              locktime: int = 0, hash_types: Optional[List[int]] = None,
              change: bool = True, version: int = 2) -> Tx:
        """Sign, measure, set change for the fee rate, sign again."""
        spent = [o for _, o in ins]
        change_key = self.new_key() if change else None
        outs = list(pays) + ([TxOut(0, change_key.script())] if change_key else [])
        tx = Tx(version, [TxIn(i.prev_txid, i.vout, b"", i.sequence) for i, _ in ins], outs, locktime)
        hts = hash_types or [SIGHASH_ALL] * len(ins)

        def sign_all():
            for n, (_, o) in enumerate(ins):
                sign_input(tx, n, self.keys[o.script_pubkey], spent, hts[n])

        if change_key:
            sign_all()
            fee = int(tx.vsize() * feerate) + 1
            tx.outputs[-1].value = sum(o.value for o in spent) - sum(p.value for p in pays) - fee
            if tx.outputs[-1].value < 0:
                raise ValueError("not enough input value")
        sign_all()
        return tx

    def save(self, tx: Tx, spent: List[TxOut], invalid: Optional[str] = None) -> Tx:
        if len(tx.outputs) > 100:   # batch payouts use the short form to keep files small
            self.files[tx.txid_hex()] = {
                "txid": tx.txid_hex(), "hex": tx.serialize().hex(),
                "prevouts": [{"value": o.value, "scriptpubkey": o.script_pubkey.hex()} for o in spent]}
        else:
            self.files[tx.txid_hex()] = tx_to_json(tx, spent)
        if invalid:
            self.expected_invalid[tx.txid_hex()] = invalid
        return tx

    def pay(self, value: int, kind: Optional[str] = None) -> TxOut:
        return TxOut(value, self.new_key(kind).script())

    def kind_for(self, i: int) -> str:
        return KINDS[i % 4]

    # ---------- scenarios ----------

    def normal(self, count: int) -> None:
        for i in range(count):
            kind = self.kind_for(i)
            n_in = 1 if self.rng.random() < 0.7 else 2
            ins = [self.confirmed(self.rng.randint(50_000, 5_000_000), kind) for _ in range(n_in)]
            total = sum(o.value for _, o in ins)
            pays = [self.pay(self.rng.randint(10_000, total // 3))
                    for _ in range(self.rng.randint(1, 2))]
            hts = None
            if kind == "p2wpkh" and i % 10 == 2:
                hts = [SIGHASH_ALL | SIGHASH_ANYONECANPAY] * n_in
            if kind == "p2tr":
                hts = [SIGHASH_ALL if i % 13 == 3 else 0] * n_in
            rate = round(self.rng.choice([1, 2, 3, 5, 8, 12, 20, 30, 45, 60]) * self.rng.uniform(0.8, 1.2), 2)
            tx = self.build(ins, pays, rate, hash_types=hts)
            self.save(tx, [o for _, o in ins])

    def big(self, count: int) -> None:
        """Many-output txs (batch payouts). Together they overflow one block."""
        for i in range(count):
            n_out = self.rng.randint(800, 2600)
            kind = "p2pkh" if i % 9 == 0 else None
            if kind:                       # these carry 4 sigops per output
                n_out = min(n_out, 1800)
            ins = [self.confirmed(n_out * 1_000 + 3_000_000, self.kind_for(i))]
            pays = [TxOut(1_000, (p2pkh_script(sha256(b"b%d.%d" % (i, j))[:20]) if kind
                                  else p2wpkh_script(sha256(b"b%d.%d" % (i, j))[:33])))
                    for j in range(n_out)]
            rate = self.rng.choice([2, 3, 4, 6, 9, 14])
            tx = self.build(ins, pays, rate)
            self.save(tx, [o for _, o in ins])

    def cpfp(self, families: int) -> None:
        """Cheap parent (1 sat/vB) with rich children, a few with grandchildren."""
        for i in range(families):
            ins = [self.confirmed(self.rng.randint(400_000, 2_000_000), self.kind_for(i))]
            pays = [self.pay(150_000, self.kind_for(i + 1)), self.pay(120_000, self.kind_for(i + 2))]
            parent = self.build(ins, pays, 1.0)
            self.save(parent, [o for _, o in ins])
            n_kids = 2 if i % 4 == 0 else 1
            for k in range(n_kids):
                out = parent.outputs[k]
                kin = [(TxIn(parent.txid(), k, sequence=0xFFFFFFFD), out)]
                child = self.build(kin, [self.pay(out.value // 3)], self.rng.choice([80, 100, 150]))
                self.save(child, [out])
                if i % 5 == 0 and k == 0:
                    gout = child.outputs[-1]
                    gin = [(TxIn(child.txid(), len(child.outputs) - 1, sequence=0xFFFFFFFD), gout)]
                    grand = self.build(gin, [self.pay(gout.value // 4)], 120)
                    self.save(grand, [gout])

    def invalid(self) -> None:
        # bad signature: flip a byte inside r (DER stays valid)
        for i, kind in enumerate(KINDS):
            ins = [self.confirmed(300_000, kind)]
            tx = self.build(ins, [self.pay(100_000)], 10)
            txin = tx.inputs[0]
            if kind == "p2pkh":
                b = bytearray(txin.script_sig)
                b[10] ^= 0x01
                txin.script_sig = bytes(b)
            else:
                w = bytearray(txin.witness[0])
                w[10] ^= 0x01
                txin.witness[0] = bytes(w)
            tx.clear_cache()
            self.save(tx, [o for _, o in ins], "bad-signature")
            if i < 2:   # its child must fail too
                out = tx.outputs[0]
                child = self.build([(TxIn(tx.txid(), 0), out)], [self.pay(50_000)], 50)
                self.save(child, [out], "invalid-parent")
        # double spends: same UTXO, two valid txs; the cheaper one must lose
        for i in range(3):
            utxo = self.confirmed(500_000, self.kind_for(i))
            hi = self.build([utxo], [self.pay(200_000)], 40)
            lo = self.build([utxo], [self.pay(210_000)], 4)
            self.save(hi, [utxo[1]])
            self.save(lo, [utxo[1]], "double-spend")
        # overspend: outputs worth more than inputs, correctly signed
        for i in range(3):
            ins = [self.confirmed(100_000, self.kind_for(i))]
            tx = self.build(ins, [self.pay(100_500 + i)], 0, change=False)
            self.save(tx, [o for _, o in ins], "overspend")
        # missing parent: spends an output nobody has (prevout still embedded)
        for i in range(3):
            k = self.new_key(self.kind_for(i))
            fake = TxOut(250_000, k.script())
            ghost = (TxIn(sha256(b"ghost %d" % i), 1, sequence=0xFFFFFFFD), fake)
            tx = self.build([ghost], [self.pay(100_000)], 10)
            self.save(tx, [fake], "missing-input")
        # non-final: height lock in the future, then a time lock in the future
        for lock in (TIP_HEIGHT + 10, TIP_HEIGHT + 500, TIP_MTP + 86_400):
            ins = [self.confirmed(300_000)]
            tx = self.build(ins, [self.pay(100_000)], 20, locktime=lock)
            self.save(tx, [o for _, o in ins], "non-final")
        # a height lock that is already final is fine (kept as a valid control)
        ins = [self.confirmed(300_000)]
        self.save(self.build(ins, [self.pay(100_000)], 20, locktime=TIP_HEIGHT - 5), [ins[0][1]])
        # BIP68: relative lock of 5 blocks on an unconfirmed parent
        ins = [self.confirmed(300_000, "p2wpkh")]
        parent = self.build(ins, [self.pay(150_000, "p2wpkh")], 5)
        self.save(parent, [ins[0][1]])
        out = parent.outputs[0]
        child = self.build([(TxIn(parent.txid(), 0, sequence=5), out)], [self.pay(50_000)], 30)
        self.save(child, [out], "non-bip68-final")
        # oversize: more than 400,000 weight units
        ins = [self.confirmed(10_000_000, "p2wpkh")]
        pays = [TxOut(1_000, p2wpkh_script(sha256(b"o%d" % j)[:33])) for j in range(3_300)]
        tx = self.build(ins, pays, 2)
        self.save(tx, [ins[0][1]], "oversize")
        # negative output value (signed, so only the amount rule catches it)
        ins = [self.confirmed(200_000)]
        tx = self.build(ins, [TxOut(-1, self.new_key().script())], 10)
        self.save(tx, [ins[0][1]], "negative-output")
        # premature coinbase spend: coinbase output only 20 blocks deep
        ins = [self.confirmed(625_000_000, "p2wpkh", coinbase=True, height=TIP_HEIGHT - 20)]
        tx = self.build(ins, [self.pay(100_000_000)], 10)
        self.save(tx, [ins[0][1]], "premature-coinbase-spend")
        # JSON fields that disagree with the raw hex (load error, not a tx result)
        ins = [self.confirmed(200_000)]
        tx = self.build(ins, [self.pay(90_000)], 10)
        d = tx_to_json(tx, [ins[0][1]])
        d["vout"][0]["value"] += 50_000
        self.files["zz_mismatch_" + tx.txid_hex()] = d

    def raw_hex(self, count: int) -> None:
        """A few txs given only as raw hex lines (prevouts come from utxos.json)."""
        for i in range(count):
            ins = [self.confirmed(self.rng.randint(100_000, 900_000), self.kind_for(i))]
            tx = self.build(ins, [self.pay(50_000)], self.rng.choice([6, 25, 70]))
            self.raw_lines.append(tx.serialize().hex())

    def write(self, folder: str) -> Dict[str, int]:
        os.makedirs(folder, exist_ok=True)
        for name, d in self.files.items():
            with open(os.path.join(folder, name + ".json"), "w") as f:
                json.dump(d, f, indent=None if "prevouts" in d else 1)
        with open(os.path.join(folder, "raw_txs.hex"), "w") as f:
            f.write("# raw transactions, one per line; prevouts are in utxos.json\n")
            f.write("\n".join(self.raw_lines) + "\n")
        with open(os.path.join(folder, "utxos.json"), "w") as f:
            json.dump({"note": "confirmed UTXOs for the sample (regtest test keys only)",
                       "tip_height": TIP_HEIGHT, "tip_mtp": TIP_MTP, "utxos": self.utxos}, f, indent=0)
        with open(os.path.join(folder, "expected_invalid.txt"), "w") as f:
            json.dump(self.expected_invalid, f, indent=1, sort_keys=True)
        return {"json_files": len(self.files), "raw_lines": len(self.raw_lines),
                "utxos": len(self.utxos), "expected_invalid": len(self.expected_invalid)}


def generate(folder: str, seed: int = 7279, normal: int = 240, big: int = 30,
             cpfp: int = 16, raw: int = 6) -> Dict[str, int]:
    g = Generator(seed)
    g.normal(normal)
    g.big(big)
    g.cpfp(cpfp)
    g.invalid()
    g.raw_hex(raw)
    return g.write(folder)


def payout_script() -> bytes:
    """Coinbase payout for the sample: a P2WPKH test key."""
    return sample_key(0, "p2wpkh").script()
