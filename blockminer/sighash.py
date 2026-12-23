"""Signature hashes: legacy (pre-segwit), BIP143 (segwit v0) and BIP341 (taproot).

All functions return the 32-byte digest that the signature commits to.
"""

import struct
from typing import List, Optional

from keyforge.hashes import hash256, sha256, tagged_hash

from .encoding import ser_bytes, ser_compact_size
from .script import OP_CODESEPARATOR, OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4
from .tx import Tx, TxOut

SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80

# uint256 ONE in internal order: what Core returns for the SIGHASH_SINGLE bug.
ONE = b"\x01" + b"\x00" * 31


def _core_get_op(script: bytes, pos: int):
    """Like Core's GetScriptOp: returns (ok, opcode, new_pos).

    On failure the position has moved past what was read, just like Core,
    which matters for how a malformed scriptCode is serialized.
    """
    if pos >= len(script):
        return False, None, pos
    op = script[pos]
    pos += 1
    if op <= OP_PUSHDATA4:
        if op < OP_PUSHDATA1:
            n = op
        else:
            width = {OP_PUSHDATA1: 1, OP_PUSHDATA2: 2, OP_PUSHDATA4: 4}[op]
            if len(script) - pos < width:
                return False, op, pos
            n = int.from_bytes(script[pos:pos + width], "little")
            pos += width
        if len(script) - pos < n:
            return False, op, pos
        pos += n
    return True, op, pos


def _script_code_without_separators(script: bytes) -> bytes:
    """Serialize scriptCode the way CTransactionSignatureSerializer does."""
    seps = 0
    pos = 0
    while True:
        ok, op, pos = _core_get_op(script, pos)
        if not ok:
            break
        if op == OP_CODESEPARATOR:
            seps += 1
    out = [ser_compact_size(len(script) - seps)]
    begin = 0
    pos = 0
    while True:
        ok, op, pos = _core_get_op(script, pos)
        if not ok:
            break
        if op == OP_CODESEPARATOR:
            out.append(script[begin:pos - 1])
            begin = pos
    if begin != len(script):
        out.append(script[begin:pos])
    return b"".join(out)


def legacy_sighash(tx: Tx, n_in: int, script_code: bytes, hash_type: int) -> bytes:
    """Original SignatureHash (SigVersion::BASE), including the SINGLE bug."""
    if n_in >= len(tx.inputs):
        return ONE
    base = hash_type & 0x1F
    anyone = bool(hash_type & SIGHASH_ANYONECANPAY)
    if base == SIGHASH_SINGLE and n_in >= len(tx.outputs):
        return ONE
    parts = [struct.pack("<i", tx.version)]
    ins = [n_in] if anyone else range(len(tx.inputs))
    parts.append(ser_compact_size(len(ins)))
    for i in ins:
        txin = tx.inputs[i]
        parts.append(txin.prev_txid + struct.pack("<I", txin.vout))
        if i == n_in:
            parts.append(_script_code_without_separators(script_code))
        else:
            parts.append(b"\x00")
        if i != n_in and base in (SIGHASH_NONE, SIGHASH_SINGLE):
            parts.append(struct.pack("<I", 0))
        else:
            parts.append(struct.pack("<I", txin.sequence))
    if base == SIGHASH_NONE:
        parts.append(ser_compact_size(0))
    elif base == SIGHASH_SINGLE:
        parts.append(ser_compact_size(n_in + 1))
        for i in range(n_in):
            parts.append(TxOut(-1, b"").serialize())
        parts.append(tx.outputs[n_in].serialize())
    else:
        parts.append(ser_compact_size(len(tx.outputs)))
        parts.extend(o.serialize() for o in tx.outputs)
    parts.append(struct.pack("<I", tx.locktime))
    parts.append(struct.pack("<i", hash_type if hash_type < 2**31 else hash_type - 2**32))
    return hash256(b"".join(parts))


def bip143_preimage(tx: Tx, n_in: int, script_code: bytes, amount: int, hash_type: int) -> bytes:
    """BIP143 digest preimage. script_code is given without its length prefix."""
    base = hash_type & 0x1F
    anyone = bool(hash_type & SIGHASH_ANYONECANPAY)
    zero = b"\x00" * 32
    if not anyone:
        hash_prevouts = hash256(b"".join(i.prev_txid + struct.pack("<I", i.vout) for i in tx.inputs))
    else:
        hash_prevouts = zero
    if not anyone and base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_sequence = hash256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs))
    else:
        hash_sequence = zero
    if base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = hash256(b"".join(o.serialize() for o in tx.outputs))
    elif base == SIGHASH_SINGLE and n_in < len(tx.outputs):
        hash_outputs = hash256(tx.outputs[n_in].serialize())
    else:
        hash_outputs = zero
    txin = tx.inputs[n_in]
    return b"".join([
        struct.pack("<i", tx.version), hash_prevouts, hash_sequence,
        txin.prev_txid, struct.pack("<I", txin.vout),
        ser_bytes(script_code), struct.pack("<q", amount), struct.pack("<I", txin.sequence),
        hash_outputs, struct.pack("<I", tx.locktime), struct.pack("<I", hash_type),
    ])


def bip143_sighash(tx: Tx, n_in: int, script_code: bytes, amount: int, hash_type: int) -> bytes:
    return hash256(bip143_preimage(tx, n_in, script_code, amount, hash_type))


def p2wpkh_script_code(h160: bytes) -> bytes:
    """BIP143 scriptCode for P2WPKH: the P2PKH script of the key hash."""
    return b"\x76\xa9\x14" + h160 + b"\x88\xac"


VALID_TAPROOT_HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def bip341_sigmsg(tx: Tx, n_in: int, spent: List[TxOut], hash_type: int,
                  annex: Optional[bytes] = None, ext: bytes = b"", ext_flag: int = 0) -> bytes:
    """BIP341 SigMsg. spent holds the outputs spent by every input, in order.

    ext and ext_flag are for script path spends (BIP342); key path uses neither.
    """
    if hash_type not in VALID_TAPROOT_HASH_TYPES:
        raise ValueError("invalid taproot hash type")
    if len(spent) != len(tx.inputs):
        raise ValueError("need one spent output per input")
    out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else hash_type & 3
    anyone = bool(hash_type & SIGHASH_ANYONECANPAY)
    parts = [bytes([hash_type]), struct.pack("<i", tx.version), struct.pack("<I", tx.locktime)]
    if not anyone:
        parts.append(sha256(b"".join(i.prev_txid + struct.pack("<I", i.vout) for i in tx.inputs)))
        parts.append(sha256(b"".join(struct.pack("<q", o.value) for o in spent)))
        parts.append(sha256(b"".join(ser_bytes(o.script_pubkey) for o in spent)))
        parts.append(sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs)))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        parts.append(sha256(b"".join(o.serialize() for o in tx.outputs)))
    parts.append(bytes([ext_flag * 2 + (1 if annex is not None else 0)]))
    txin = tx.inputs[n_in]
    if anyone:
        parts.append(txin.prev_txid + struct.pack("<I", txin.vout))
        parts.append(struct.pack("<q", spent[n_in].value))
        parts.append(ser_bytes(spent[n_in].script_pubkey))
        parts.append(struct.pack("<I", txin.sequence))
    else:
        parts.append(struct.pack("<I", n_in))
    if annex is not None:
        parts.append(sha256(ser_bytes(annex)))
    if out_type == SIGHASH_SINGLE:
        if n_in >= len(tx.outputs):
            raise ValueError("SIGHASH_SINGLE without a matching output")
        parts.append(sha256(tx.outputs[n_in].serialize()))
    parts.append(ext)
    return b"".join(parts)


def bip341_sighash(tx: Tx, n_in: int, spent: List[TxOut], hash_type: int,
                   annex: Optional[bytes] = None) -> bytes:
    """Key path taproot sighash: TapSighash(0x00 || SigMsg)."""
    return tagged_hash("TapSighash", b"\x00" + bip341_sigmsg(tx, n_in, spent, hash_type, annex))
