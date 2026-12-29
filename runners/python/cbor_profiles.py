"""Shared deterministic bytes and the boundary between the two Python CBOR profiles."""
from pathlib import Path
import sys
import unittest

LIBS = Path(__file__).resolve().parents[2] / "libs"
sys.path[:0] = [str(LIBS / name) for name in ("MetrologicalCBOR.PY", "COSE.PY")]

from metrological_cbor import cbor
from metrological_cbor.errors import Rejected
from vanaheimr_cose.cbor_bridge import decode_lenient, encode_deterministic, encode_preserve


class PythonCborProfiles(unittest.TestCase):
    def test_same_wire_core(self):
        from metrological_cbor import _cbor_core as source
        from vanaheimr_cose import _cbor_core as bundled

        self.assertEqual(Path(source.__file__).read_text(encoding="utf-8"),
                         Path(bundled.__file__).read_text(encoding="utf-8"),
                         "Run python tools/sync_python_cbor.py --write")

    def test_shared_deterministic_subset(self):
        # RFC 8949 and tag 44252 §3.1. Each codec must reproduce the input bytes.
        for hex_value in ("00", "20", "1818", "18ff", "190100", "19ffff",
                          "1a00010000", "1b0000000100000000", "1bffffffffffffffff",
                          "3bffffffffffffffff", "c249010000000000000000", "c349010000000000000000",
                          "f98000", "f97e00", "f97c00", "fa47c35000", "fb3ff199999999999a",
                          "43000102", "62c2b5", "83f5f4f6",
                          "a201020304", "d9acdc82c482381b0104", "d9acdc82c482381c0104"):
            with self.subTest(hex_value=hex_value):
                data = bytes.fromhex(hex_value)
                self.assertEqual(cbor.encode(cbor.decode(data, deterministic=True)), data)
                self.assertEqual(encode_deterministic(decode_lenient(data)), data)

    def test_only_the_envelope_accepts_nonpreferred_heads_and_bignums(self):
        for hex_value in ("1801", "c24101", "c25f4101ff"):
            with self.subTest(hex_value=hex_value):
                data = bytes.fromhex(hex_value)
                self.assertEqual(encode_deterministic(decode_lenient(data)), b"\x01")
                with self.assertRaises(Rejected):
                    cbor.decode(data)
        self.assertEqual(cbor.decode(b"\x01"), 1)

    def test_header_order_is_not_deterministic_sort_order(self):
        wire = bytes.fromhex("a20441010126")
        sorted_map = bytes.fromhex("a20126044101")
        self.assertEqual(encode_preserve(decode_lenient(wire)), wire)
        self.assertEqual(encode_deterministic(decode_lenient(wire)), sorted_map)
        self.assertEqual(cbor.encode(cbor.decode(wire)), sorted_map)

    def test_indefinite_input_is_specific_to_the_envelope_reader(self):
        definite = bytes.fromhex("820102")
        self.assertEqual(cbor.decode(definite), [1, 2])
        for data in (definite, bytes.fromhex("9f0102ff")):
            self.assertEqual(encode_preserve(decode_lenient(data)), definite)
        with self.assertRaises(Rejected):
            cbor.decode(bytes.fromhex("9f0102ff"))


if __name__ == "__main__":
    unittest.main()
