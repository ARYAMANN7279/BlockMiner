"""Small script helpers: pushes, script numbers, opcode walking, sigop counting.

This is not a script interpreter. Signature checks for the supported output
types live in validate.py and only need these helpers.
"""

from typing import Iterator, List, Tuple

OP_0 = 0x00
OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4 = 0x4C, 0x4D, 0x4E
OP_1NEGATE = 0x4F
OP_1, OP_16 = 0x51, 0x60
OP_RETURN = 0x6A
OP_CODESEPARATOR = 0xAB
OP_CHECKSIG, OP_CHECKSIGVERIFY = 0xAC, 0xAD
OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY = 0xAE, 0xAF


def get_op(script: bytes, pos: int) -> Tuple[int, bytes, int]:
    """Read one op at pos. Returns (opcode, push data, next pos).

    Raises ValueError on a truncated push. Mirrors Core's GetScriptOp.
    """
    if pos >= len(script):
        raise ValueError("end of script")
    op = script[pos]
    pos += 1
    if op > OP_PUSHDATA4:
        return op, b"", pos
    if op < OP_PUSHDATA1:
        n = op
    elif op == OP_PUSHDATA1:
        if pos + 1 > len(script):
            raise ValueError("truncated PUSHDATA1")
        n = script[pos]
        pos += 1
    elif op == OP_PUSHDATA2:
        if pos + 2 > len(script):
            raise ValueError("truncated PUSHDATA2")
        n = int.from_bytes(script[pos:pos + 2], "little")
        pos += 2
    else:
        if pos + 4 > len(script):
            raise ValueError("truncated PUSHDATA4")
        n = int.from_bytes(script[pos:pos + 4], "little")
        pos += 4
    if pos + n > len(script):
        raise ValueError("push past end of script")
    return op, script[pos:pos + n], pos + n


def iter_ops(script: bytes) -> Iterator[Tuple[int, bytes]]:
    """Yield (opcode, data) for every op. Raises ValueError if malformed."""
    pos = 0
    while pos < len(script):
        op, data, pos = get_op(script, pos)
        yield op, data


def push_only_data(script: bytes) -> List[bytes]:
    """Return the pushed items of a push-only scriptSig. Raises if not push-only."""
    items = []
    for op, data in iter_ops(script):
        if op > OP_16:
            raise ValueError("scriptSig is not push-only")
        if op == OP_0:
            items.append(b"")
        elif op == OP_1NEGATE:
            items.append(b"\x81")
        elif OP_1 <= op <= OP_16:
            items.append(bytes([op - OP_1 + 1]))
        else:
            items.append(data)
    return items


def push_data(data: bytes) -> bytes:
    """Minimal push of data (BIP62 minimal push rules for byte pushes)."""
    n = len(data)
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data
    return bytes([OP_PUSHDATA4]) + n.to_bytes(4, "little") + data


def script_num(n: int) -> bytes:
    """CScriptNum encoding: little-endian magnitude, sign bit in the last byte."""
    if n == 0:
        return b""
    neg = n < 0
    a = abs(n)
    out = bytearray()
    while a:
        out.append(a & 0xFF)
        a >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def decode_script_num(b: bytes) -> int:
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        return -(v & ~(0x80 << (8 * (len(b) - 1))))
    return v


def push_int(n: int) -> bytes:
    """Push an integer the way Core's `CScript() << n` does (OP_0, OP_1..16, or bytes)."""
    if n == 0:
        return bytes([OP_0])
    if n == -1:
        return bytes([OP_1NEGATE])
    if 1 <= n <= 16:
        return bytes([OP_1 + n - 1])
    return push_data(script_num(n))


def bip34_height(script_sig: bytes) -> int:
    """Decode the block height at the start of a coinbase scriptSig."""
    op, data, _ = get_op(script_sig, 0)
    if op == OP_0:
        return 0
    if OP_1 <= op <= OP_16:
        return op - OP_1 + 1
    if op > OP_PUSHDATA4:
        raise ValueError("coinbase does not start with a height push")
    return decode_script_num(data)


def legacy_sigops(script: bytes) -> int:
    """Core's GetSigOpCount(false): CHECKSIG = 1, CHECKMULTISIG = 20."""
    count = 0
    pos = 0
    while pos < len(script):
        try:
            op, _, pos = get_op(script, pos)
        except ValueError:
            break
        if op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            count += 1
        elif op in (OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY):
            count += 20
    return count
