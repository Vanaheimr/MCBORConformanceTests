"""Observe one private registration and decode the same bytes on either side."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "libs" / "MetrologicalCBOR.PY"))
from metrological_cbor import STANDARD_REGISTRY, Measurement, Rejected

identifier = int(sys.argv[1])
wire = bytes.fromhex(sys.argv[2])


def read_unit(registry):
    try:
        reading = Measurement.from_cbor(wire, registry=registry)
    except Rejected:
        return None
    return str(reading)


before = read_unit(STANDARD_REGISTRY)
try:
    registry = STANDARD_REGISTRY.register(identifier, "pulse")
    registered = True
except Rejected:
    registry = STANDARD_REGISTRY
    registered = False
print(json.dumps(dict(before=before, registered=registered, after=read_unit(registry))))
