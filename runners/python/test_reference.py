"""Independent examples outside the shared annex."""
import unittest
from cbor import decode, encode, Tag, Rejected
from documents import from_json, to_json
from reading import parse, render, canonical
from runner import observe


class ReferenceTests(unittest.TestCase):
    def test_integer_widths_and_negative_bignums(self):
        for width in (8, 16, 32, 63, 64, 128, 1024):
            for delta in (-1, 0, 1):
                n = (1 << width) + delta
                for value in (n, -n, ~n):
                    self.assertEqual(decode(encode(value)), value)
        self.assertEqual(encode(-(1 << 64) - 1).hex(), "c349010000000000000000")

    def test_deterministic_map_and_strict_input(self):
        self.assertEqual(encode({"abc": 1, "b": 2}).hex(), "a26162026361626301")
        self.assertRaises(Rejected, decode, bytes.fromhex("a202000100"), deterministic=True)
        self.assertEqual(encode(1.5).hex(), "f93e00")
        for raw in ("", "1800", "1817", "00ff", "8200", "a201000101", "c249000100000000000000",
                    "9f01ff", "61ff", "81" * 65 + "00"):
            with self.subTest(raw=raw):
                self.assertRaises(Rejected, decode, bytes.fromhex(raw))

    def test_scale_and_prefix_ambiguities(self):
        for text, expected in [("1.020e-1 kg", "0.1020 kg"), ("1.50 dam", "1.50 dam"),
                               ("1x10^-2 d", "1×10^-2 d"), ("1 cd", "1 cd"),
                               ("3 μOhm", "3 µΩ"), ("1 m*s⁻²", "1 m·s^-2")]:
            value = parse(text)
            self.assertEqual(render(decode(encode(value))), expected)
            self.assertEqual(parse(expected), value)
        self.assertNotEqual(parse("1.00 V"), parse("1.0 V"))

    def test_uncertainty_and_unit_validation(self):
        self.assertEqual(render(parse("(2 +-0.10) V, nu=2, dist=t, k=3")),
                         "(2 ±0.10) V, k=3, dist=student-t, ν=2")
        for text in ("1 km³", "2 A·ms", "(1 ±2) V, p=1.1", "3 V^2/4", "1e1000 A"):
            self.assertRaises(Rejected, parse, text)
        for array in ([True, 4], [1, True], [1, 4, 0, {1: 1, 4: True}]):
            self.assertRaises(Rejected, canonical, Tag(44252, array))

    def test_json_numbers_tags_and_defaults(self):
        text = '{"n":18446744073709551618,"v":["1.00 V",0.30]}'
        self.assertEqual(to_json(decode(from_json(text))), text)
        self.assertEqual(decode(from_json('"5 A"', auto=False)), "5 A")
        self.assertEqual(decode(from_json('"5 A"')), parse("5 A"))
        self.assertEqual(to_json(Tag(1, -0.0007)), '"1969-12-31T23:59:59.999Z"')
        for raw in ('{"x":0,"x":1}', "NaN", "1e1000", '"\ud800"'):
            self.assertRaises(Rejected, from_json, raw)

    def test_protocol_distinguishes_bad_input_from_bad_fixture(self):
        self.assertRaises(ValueError, observe, "values-invalid", {"hex": "gg"})
        self.assertEqual(observe("values-invalid", {"hex": "00"})["decode"]["phase"], "decode")
        self.assertRaises(ValueError, observe, "unknown", {})


if __name__ == "__main__":
    unittest.main()
