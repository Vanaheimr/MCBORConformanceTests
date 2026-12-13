"""Probe registry isolation in a separate process."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "libs" / "MetrologicalCBOR.PY"))
from metrological_cbor import STANDARD_REGISTRY, Measurement, Rejected

check = unittest.TestCase()
for identifier, symbol in [(32768, "pulse"), (65535, "tick")]:
    registry = STANDARD_REGISTRY.register(identifier, symbol)
    check.assertRaises(Rejected, registry.register, identifier, symbol)
    wire = Measurement.from_json(f'"5 {symbol}"', registry=registry).to_cbor()
    check.assertRaises(Rejected, Measurement.from_cbor, wire)
    check.assertEqual(str(Measurement.from_cbor(wire, registry=registry)), f"5 {symbol}")
    print(wire.hex().upper())
