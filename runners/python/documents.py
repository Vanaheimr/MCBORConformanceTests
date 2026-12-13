"""Exact JSON text conversion, metrological-text.md section 3."""
import base64
from datetime import datetime, timedelta
import json
import math
from uuid import UUID

from cbor import Tag, Rejected, require, encode
from reading import digits, number, parse, render


def epoch(seconds):
    require(type(seconds) in (int, float) and -62135596801 <= seconds <= 253402300800,
            "epoch outside supported range")
    scaled = abs(seconds) * 1_000_000
    micros = math.floor(scaled)
    if scaled - micros >= 0.5:
        micros += 1
    millis = (-micros if seconds < 0 else micros) // 1000
    try:
        instant = datetime(1970, 1, 1) + timedelta(milliseconds=millis)
    except OverflowError as exc:
        raise Rejected("epoch outside supported range") from exc
    return instant.isoformat(timespec="milliseconds") + "Z"


def to_json(item):
    if isinstance(item, Tag):
        tag, value = item.number, item.value
        if tag == 4:
            return digits(item, document=True)
        if tag == 44252:
            return to_json(render(item))
        if tag == 55799:
            return to_json(value)
        if tag == 1:
            return to_json(epoch(value))
        if tag == 37 and isinstance(value, bytes) and len(value) == 16:
            return to_json(str(UUID(bytes=value)))
        require(tag in (0, 32, 33, 34, 36) and isinstance(value, str), "unsupported tag")
        return to_json(value)
    if isinstance(item, bytes):
        return to_json(base64.urlsafe_b64encode(item).decode().rstrip("="))
    if isinstance(item, list):
        return "[" + ",".join(map(to_json, item)) + "]"
    if isinstance(item, dict):
        require(all(isinstance(key, str) for key in item), "non-text JSON key")
        return "{" + ",".join(to_json(k) + ":" + to_json(v) for k, v in item.items()) + "}"
    require(not isinstance(item, float) or math.isfinite(item), "non-finite float")
    return json.dumps(item, ensure_ascii=False)


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate JSON key")
    return result


def convert(item, auto, depth=0):
    require(depth <= 64, "JSON depth limit")
    if isinstance(item, list):
        return [convert(v, auto, depth + 1) for v in item]
    if isinstance(item, dict):
        return {k: convert(v, auto, depth + 1) for k, v in item.items()}
    if isinstance(item, str) and auto:
        try:
            return parse(item)
        except Rejected:
            pass
    return item


def from_json(text, auto=True):
    def exact(token):
        return number(token, limit=65536)

    try:
        value = json.loads(text, parse_int=exact, parse_float=exact, parse_constant=exact,
                           object_pairs_hook=unique)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise Rejected("malformed or deeply nested JSON") from exc
    return encode(convert(value, auto))
