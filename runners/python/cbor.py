"""Small, bounded CBOR subset for the mCBOR and JSON profiles (stdlib only)."""
from dataclasses import dataclass
import struct


class Rejected(ValueError):
    """The input is outside the profile."""


def require(condition, reason):
    if not condition:
        raise Rejected(reason)


@dataclass(frozen=True)
class Tag:
    number: int
    value: object


def head(major, value):
    if value < 24:
        return bytes([major * 32 + value])
    for ai, size in enumerate((1, 2, 4, 8), 24):
        if value < 1 << (size * 8):
            return bytes([major * 32 + ai]) + value.to_bytes(size, "big")
    raise Rejected("argument exceeds uint64")


def encode(value):
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        negative = value < 0
        n = ~value if negative else value
        if n < 1 << 64:
            return head(int(negative), n)
        size = (n.bit_length() + 7) // 8
        require(size <= 416, "bignum limit")
        return head(6, 3 if negative else 2) + encode(n.to_bytes(size, "big"))
    if isinstance(value, float):
        # Prefer the narrowest IEEE representation that preserves the value.
        if value != value:
            return b"\xf9\x7e\x00"
        for marker, fmt in ((249, ">e"), (250, ">f"), (251, ">d")):
            try:
                raw = struct.pack(fmt, value)
            except OverflowError:
                continue
            if struct.unpack(fmt, raw)[0] == value:
                return bytes([marker]) + raw
    if isinstance(value, str):
        try:
            raw = value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise Rejected("unpaired surrogate") from exc
        return head(3, len(raw)) + raw
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, Tag):
        return head(6, value.number) + encode(value.value)
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(encode, value))
    if isinstance(value, dict):
        pairs = sorted((encode(k), encode(v)) for k, v in value.items())
        return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)
    raise Rejected("unsupported encoding type")


class Reader:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0
        self.remaining = 1_000_000

    def take(self, count):
        end = self.pos + count
        require(end <= len(self.data), "truncated CBOR")
        raw = self.data[self.pos:end]
        self.pos = end
        return raw

    def item(self, depth=0):
        self.remaining -= 1
        require(depth <= 64 and self.remaining >= 0, "CBOR resource limit")
        major, ai = divmod(self.take(1)[0], 32)
        if major == 7:
            if ai in (20, 21, 22):
                return (False, True, None)[ai - 20]
            require(ai in (25, 26, 27), "unsupported simple value")
            return struct.unpack(">" + "efd"[ai - 25], self.take(1 << (ai - 24)))[0]
        require(ai < 28, "reserved or indefinite head")
        n = ai
        if ai >= 24:
            n = int.from_bytes(self.take(1 << (ai - 24)), "big")
            require(n >= (24, 256, 65536, 1 << 32)[ai - 24], "non-preferred head")
        if major < 2:
            return n if major == 0 else ~n
        if major in (2, 3):
            require(n <= 16 * 1024 * 1024, "string limit")
            raw = bytes(self.take(n))
            if major == 2:
                return raw
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise Rejected("invalid UTF-8") from exc
        if major == 4:
            require(n <= self.remaining, "array limit")
            return [self.item(depth + 1) for _ in range(n)]
        if major == 5:
            require(2 * n <= self.remaining, "map limit")
            result = {}
            for _ in range(n):
                key = self.item(depth + 1)
                require(type(key) in (str, int) and key not in result, "invalid or repeated key")
                result[key] = self.item(depth + 1)
            return result
        value = self.item(depth + 1)
        if n in (2, 3):
            require(isinstance(value, bytes) and 8 < len(value) <= 416 and value[0], "invalid bignum")
            magnitude = int.from_bytes(value, "big")
            return magnitude if n == 2 else ~magnitude
        return Tag(n, value)


def decode(data, *, deterministic=False):
    reader = Reader(data)
    item = reader.item()
    require(reader.pos == len(data), "trailing bytes")
    if deterministic:
        require(encode(item) == data, "non-deterministic encoding")
    return item
