"""Byte-level helpers: compact size integers and a reader over a bytes buffer."""

import struct


def ser_compact_size(n: int) -> bytes:
    """Encode n as a Bitcoin CompactSize (varint)."""
    if n < 0:
        raise ValueError("compact size must be non-negative")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_bytes(b: bytes) -> bytes:
    """Length-prefixed bytes."""
    return ser_compact_size(len(b)) + b


class Reader:
    """Sequential reader. Every read checks bounds and raises ValueError."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise ValueError("unexpected end of data")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.read(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]

    def u64(self) -> int:
        return struct.unpack("<Q", self.read(8))[0]

    def i64(self) -> int:
        return struct.unpack("<q", self.read(8))[0]

    def compact_size(self) -> int:
        """Read a CompactSize and reject non-canonical encodings."""
        first = self.u8()
        if first < 0xFD:
            return first
        if first == 0xFD:
            n = struct.unpack("<H", self.read(2))[0]
            low = 0xFD
        elif first == 0xFE:
            n = struct.unpack("<I", self.read(4))[0]
            low = 0x10000
        else:
            n = struct.unpack("<Q", self.read(8))[0]
            low = 0x100000000
        if n < low:
            raise ValueError("non-canonical compact size")
        return n

    def var_bytes(self) -> bytes:
        n = self.compact_size()
        if n > self.remaining():
            raise ValueError("length prefix past end of data")
        return self.read(n)
