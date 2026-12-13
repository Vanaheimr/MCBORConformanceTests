"""Protocol v1 adapter. No expected output fields are read here."""
import argparse
import hashlib
import json
from pathlib import Path
import platform

from cbor import Rejected, decode, encode
from reading import canonical, parse, render
from documents import from_json, to_json


def ok(**output):
    return dict(status="ok", **output)


def encoded(data):
    return ok(hex=data.hex().upper())


def check(phase, read, accepted):
    try:
        value = read()
    except Rejected as exc:
        return dict(status="rejected", phase=phase, message=str(exc))
    # A failure after acceptance is an adapter error, never a successful refusal.
    return accepted(value)


def parse_text(text):
    return check("parse", lambda: parse(text), lambda value: encoded(encode(value)))


def convert(text, auto=True):
    return check("toCbor", lambda: from_json(text, auto), encoded)


def observe(suite, case):
    results = {}
    if suite == "values":
        reading = canonical(decode(bytes.fromhex(case["hex"]), deterministic=True))
        results.update(decode=ok(), reencode=encoded(encode(reading)), format=ok(text=render(reading)))
        if "text" in case:
            results["parse"] = parse_text(case["text"])
        for i, entry in enumerate(case.get("parseTexts", [])):
            results[f"parse:{i}"] = parse_text(entry["text"])
    elif suite == "values-invalid":
        if "hex" in case:
            data = bytes.fromhex(case["hex"])
            results["decode"] = check("decode", lambda: canonical(decode(data, deterministic=True)), lambda _: ok())
        if "text" in case:
            results["parse"] = parse_text(case["text"])
    elif suite == "parse-texts":
        results["parse"] = parse_text(case["text"])
    elif suite == "default-encoding":
        results["defaultEncoding"] = encoded(encode(parse(case["text"])))
    elif suite == "cbor-robustness":
        data = bytes.fromhex(case["hex"])
        results["decode"] = check("decode", lambda: decode(data), lambda item: encoded(encode(item)))
    elif suite == "default-readings":
        results["defaultReadings"] = encoded(from_json(case["json"], auto=False))
    elif suite == "json-to-cbor" or (suite == "json-escapes" and case["direction"] == "read"):
        results["toCbor"] = convert(case["json"])
    elif suite in ("documents", "json-tags", "json-escapes"):
        data = bytes.fromhex(case["cborHex"])
        result = check("toJson", lambda: to_json(decode(data)), lambda text: ok(json=text))
        results["toJson"] = result
        if result["status"] == "ok":
            results["roundtrip"] = convert(result["json"])
    else:
        raise ValueError(f"unsupported suite {suite}")
    return results


def record(paths):
    results, hashes = {}, []
    for path in paths:
        raw = path.read_bytes()
        hashes.append(hashlib.sha256(raw).hexdigest())
        doc = json.loads(raw)
        suite = doc["suite"]
        for case in doc["cases"]:
            key = suite + ":" + case["id"]
            if key in results:
                raise ValueError("duplicate " + key)
            try:
                results[key] = observe(suite, case)
            except Exception as exc:
                results[key] = {"runner": dict(status="error", message=f"{type(exc).__name__}: {exc}")}
    return dict(protocolVersion=1, runner="python", implementation="Python mCBOR",
                version="1.0 (Python " + platform.python_version() + ")", inputSha256=hashes, results=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--protocol", choices=["1"], default="1")
    cli.add_argument("output", type=Path)
    cli.add_argument("inputs", nargs="+", type=Path)
    args = cli.parse_args()
    args.output.write_text(json.dumps(record(args.inputs), ensure_ascii=False, indent=2), encoding="utf-8")
