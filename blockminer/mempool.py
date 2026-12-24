"""Load a mempool from a folder.

Accepted files (any mix):
  *.json      one transaction. Either the full form (Esplora-style JSON, the
              transaction format of the public Esplora API: version, locktime,
              vin with prevout, vout, plus "hex"),
              or the short form {"hex": ..., "prevouts": [{"value", "scriptpubkey"}]}.
  *.hex       one raw transaction per line; prevouts are looked up in the
              UTXO set or in parent transactions of the same mempool.
  utxos.json  optional confirmed UTXO set: {"tip_height": h, "utxos": [
              {"txid", "vout", "value", "scriptpubkey", "height", "coinbase", "mtp"?}]}.
              With it, an input that is in neither the UTXO set nor the
              mempool is a missing input. Without it, embedded prevouts are trusted.

Files that can not be read become load errors, reported with the reason.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from keyforge.address import classify, script_to_address

from .tx import Tx, TxIn, TxOut

Outpoint = Tuple[str, int]   # (txid display hex, vout)


@dataclass
class Utxo:
    value: int
    script_pubkey: bytes
    height: Optional[int] = None
    coinbase: bool = False
    mtp: Optional[int] = None


@dataclass
class Entry:
    """One mempool transaction plus the prevouts its file declared (may be None)."""
    tx: Tx
    declared_prevouts: List[Optional[TxOut]]
    source: str
    order: int                      # load order, used only to break ties

    @property
    def txid(self) -> str:
        return self.tx.txid_hex()


@dataclass
class Mempool:
    entries: Dict[str, Entry] = field(default_factory=dict)
    utxos: Optional[Dict[Outpoint, Utxo]] = None
    tip_height: Optional[int] = None
    load_errors: List[Tuple[str, str]] = field(default_factory=list)

    def add(self, tx: Tx, prevouts: List[Optional[TxOut]], source: str) -> None:
        txid = tx.txid_hex()
        if txid in self.entries:
            self.load_errors.append((source, "duplicate-txid " + txid))
            return
        self.entries[txid] = Entry(tx, prevouts, source, len(self.entries))

    def __len__(self) -> int:
        return len(self.entries)


def _prevout_from_json(p: Optional[dict]) -> Optional[TxOut]:
    if not p:
        return None
    return TxOut(int(p["value"]), bytes.fromhex(p["scriptpubkey"]))


def tx_from_fields(d: dict) -> Tx:
    """Build a Tx from the JSON fields (used when no hex is given)."""
    ins = [TxIn(bytes.fromhex(v["txid"])[::-1], int(v["vout"]),
                bytes.fromhex(v.get("scriptsig", "")), int(v.get("sequence", 0xFFFFFFFF)),
                [bytes.fromhex(w) for w in v.get("witness", [])]) for v in d["vin"]]
    outs = [TxOut(int(o["value"]), bytes.fromhex(o["scriptpubkey"])) for o in d["vout"]]
    return Tx(int(d["version"]), ins, outs, int(d["locktime"]))


def parse_json_tx(d: dict) -> Tuple[Tx, List[Optional[TxOut]]]:
    """Parse one JSON transaction. Raises ValueError if hex and fields disagree."""
    if "vin" in d:
        built = tx_from_fields(d)
        prevouts = [_prevout_from_json(v.get("prevout")) for v in d["vin"]]
        if d.get("hex"):
            tx = Tx.from_hex(d["hex"])
            if tx.serialize() != built.serialize():
                raise ValueError("json-hex-mismatch")
        else:
            tx = built
    elif d.get("hex"):
        tx = Tx.from_hex(d["hex"])
        raw = d.get("prevouts") or []
        prevouts = [_prevout_from_json(p) for p in raw] + [None] * (len(tx.inputs) - len(raw))
        if len(prevouts) != len(tx.inputs):
            raise ValueError("more prevouts than inputs")
    else:
        raise ValueError("no vin and no hex")
    if d.get("txid") and d["txid"] != tx.txid_hex():
        raise ValueError("txid-mismatch")
    return tx, prevouts


def load_utxos(path: str) -> Tuple[Dict[Outpoint, Utxo], Optional[int]]:
    with open(path) as f:
        doc = json.load(f)
    utxos = {}
    for u in doc["utxos"]:
        utxos[(u["txid"], int(u["vout"]))] = Utxo(int(u["value"]), bytes.fromhex(u["scriptpubkey"]),
                                                  u.get("height"), bool(u.get("coinbase", False)),
                                                  u.get("mtp"))
    return utxos, doc.get("tip_height")


def load_mempool(folder: str) -> Mempool:
    """Read every .json and .hex file in folder (sorted by name for determinism)."""
    mp = Mempool()
    names = sorted(os.listdir(folder))
    if "utxos.json" in names:
        mp.utxos, mp.tip_height = load_utxos(os.path.join(folder, "utxos.json"))
    for name in names:
        path = os.path.join(folder, name)
        if name == "utxos.json" or not os.path.isfile(path):
            continue
        if name.endswith(".json"):
            try:
                with open(path) as f:
                    d = json.load(f)
                tx, prevouts = parse_json_tx(d)
            except (ValueError, KeyError, TypeError) as e:
                mp.load_errors.append((name, f"bad-json: {e}"))
                continue
            mp.add(tx, prevouts, name)
        elif name.endswith(".hex"):
            with open(path) as f:
                for n, line in enumerate(f, 1):
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        tx = Tx.from_hex(line)
                    except ValueError as e:
                        mp.load_errors.append((f"{name}:{n}", f"bad-hex: {e}"))
                        continue
                    mp.add(tx, [None] * len(tx.inputs), f"{name}:{n}")
    return mp


def tx_to_json(tx: Tx, prevouts: List[TxOut], network: str = "regtest") -> dict:
    """Serialize a transaction in the folder format (used by samplegen)."""

    def spk_info(spk: bytes) -> dict:
        d = {"scriptpubkey": spk.hex(), "scriptpubkey_type": script_type(spk)}
        try:
            d["scriptpubkey_address"] = script_to_address(spk, network)
        except ValueError:
            pass
        return d

    return {
        "txid": tx.txid_hex(),
        "version": tx.version,
        "locktime": tx.locktime,
        "vin": [{
            "txid": i.prev_txid[::-1].hex(), "vout": i.vout,
            "prevout": {**spk_info(p.script_pubkey), "value": p.value},
            "scriptsig": i.script_sig.hex(),
            "witness": [w.hex() for w in i.witness],
            "is_coinbase": False,
            "sequence": i.sequence,
        } for i, p in zip(tx.inputs, prevouts)],
        "vout": [{**spk_info(o.script_pubkey), "value": o.value} for o in tx.outputs],
        "hex": tx.serialize().hex(),
    }


def script_type(spk: bytes) -> str:
    """Script type names as the Esplora API writes them (scriptpubkey_type)."""
    kind, payload = classify(spk)
    if kind == "witness":
        ver, prog = payload
        if ver == 0 and len(prog) == 20:
            return "v0_p2wpkh"
        if ver == 0 and len(prog) == 32:
            return "v0_p2wsh"
        if ver == 1 and len(prog) == 32:
            return "v1_p2tr"
        return "unknown"
    return {"p2pkh": "p2pkh", "p2sh": "p2sh", "op_return": "op_return",
            "p2pk": "p2pk"}.get(kind, "unknown")
