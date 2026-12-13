"""Tag 44252 model and metrological-text grammar, implemented from sections 3 and 4."""
import math
import re
from cbor import Tag, require, Rejected

SYMBOLS = dict(enumerate(
    "1 Wh W A V % °C s Hz var VA Ah varh Ω m g K h min J Pa bit/s S mol cd N C F Wb T H lm lx Bq Gy Sv kat rad sr".split(), 1))
SYMBOLS.update(dict(enumerate("d ° l t ‰ ppm".split(), 60)))
SYMBOLS.update({120: "bit", 121: "B", 122: "B/s", 140: "m²", 141: "m³"})
IDS = {v: k for k, v in SYMBOLS.items()}
IDS.update(Metre=15, Ohm=14, Cel=7, deg=61, L=62, Liter=62, one=1, bps=22, m2=140, m3=141)
IDS.update({"/": 1})
PREFIX = dict(zip([*range(-30, 0, 3), -2, -1, 0, 1, 2, *range(3, 31, 3)],
                  [*"qryzafpnµmcd", "", "da", *"hkMGTPEZYRQ"], strict=True))
DIST = ["", "normal", "rectangular", "triangular", "u-shaped", "student-t"]
FIELDS = ["", "magnitude", "k", "p", "dist", "ν"]
NUM = r"[+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?"
SUP = str.maketrans("⁻⁰¹²³⁴⁵⁶⁷⁸⁹", "-0123456789")


def small(text):
    digits = text.lstrip("+-").lstrip("0") or "0"
    require(len(digits) <= 9, "exponent limit")
    return int(digits) * (-1 if text.startswith("-") else 1)


def number(text, limit=10000):
    require(re.fullmatch(NUM, text), "invalid number")
    base, _, power = text.lower().partition("e")
    whole, _, fraction = base.lstrip("+-").partition(".")
    digits = (whole + fraction).lstrip("0") or "0"
    exp = small(power or "0") - len(fraction)
    require(abs(exp) <= limit, "decimal exponent limit")
    require(digits == "0" or len(digits) + max(0, exp) <= 1000, "mantissa limit")
    n = int(digits) * (-1 if text.startswith("-") else 1)
    if exp < 0:
        return Tag(4, [exp, n])
    return n * 10**exp if n else 0


def parts(value, document=False):
    if type(value) is int:
        return value, 0
    require(isinstance(value, Tag) and value.number == 4 and
            isinstance(value.value, list) and len(value.value) == 2, "expected decimal")
    exp, n = value.value
    require(type(exp) is int and type(n) is int, "invalid decimal components")
    require((-65536 <= exp <= 65536) if document else (-10000 <= exp < 0), "invalid exponent")
    return n, exp


def digits(value, document=False):
    n, exp = parts(value, document)
    if exp >= 0:
        return str(n) + ("0" * exp if n else "")
    raw = str(abs(n)).zfill(1 - exp)
    return ("-" if n < 0 else "") + raw[:exp] + "." + raw[exp:]


def named(unit):
    if isinstance(unit, str):
        unit = IDS.get(unit)
    require(type(unit) is int and unit in SYMBOLS, "unknown unit")
    return unit


def canonical_unit(unit):
    if not isinstance(unit, list):
        return named(unit)
    require(unit, "empty product")
    factors = []
    for factor in unit:
        require(isinstance(factor, list) and len(factor) == 2, "invalid factor")
        symbol, power = factor
        if isinstance(power, list):
            require(len(power) == 2 and all(type(i) is int for i in power), "invalid rational")
            n, d = power
            require(n and d > 1 and math.gcd(n, d) == 1, "noncanonical rational")
        else:
            require(type(power) is int and power, "invalid power")
        factors.append([named(symbol), power])
    require(len(factors) != 1 or factors[0][1] != 1, "redundant unit product")
    return factors


def canonical(item):
    require(isinstance(item, Tag) and item.number == 44252, "expected tag 44252")
    a = item.value
    require(isinstance(a, list) and 2 <= len(a) <= 4, "wrong reading arity")
    prefix = a[2] if len(a) >= 3 else 0
    require(type(prefix) is int and prefix in PREFIX and (len(a) != 3 or prefix), "invalid prefix")
    fields = {}
    if len(a) == 4:
        fields = a[3] if isinstance(a[3], dict) else {1: a[3]}
        require(1 in fields and (not isinstance(a[3], dict) or len(fields) > 1), "invalid uncertainty")
        require(all(type(k) is int and 1 <= k <= 5 for k in fields), "unknown statement")
    for key, value in [(0, a[0]), *fields.items()]:
        if key == 4:
            require(type(value) is int and 1 <= value <= 5, "invalid distribution")
            continue
        n, exp = parts(value)
        require(len(str(abs(n))) <= 1000, "mantissa limit")
        if key:
            require(n >= 0 if key == 1 else n > 0, "invalid uncertainty range")
        if key == 3:
            require(n <= 10**(-exp), "invalid probability")
    return Tag(44252, [a[0], canonical_unit(a[1]), *a[2:]])


def split_symbol(symbol):
    if symbol in IDS:
        return IDS[symbol], 0
    for exp, token in sorted(PREFIX.items(), key=lambda pair: -len(pair[1])):
        if token and symbol.startswith(token):
            unit = IDS.get(symbol[len(token):])
            if unit and unit not in (140, 141):
                return unit, exp
    raise Rejected("unknown symbol")


def unit_text(unit, prefix):
    factors = unit if isinstance(unit, list) else [[unit, 1]]
    tokens = []
    for symbol, exponent in factors:
        token = SYMBOLS[symbol]
        if isinstance(exponent, list):
            token += f"^{exponent[0]}/{exponent[1]}"
        elif exponent != 1:
            token += f"^{exponent}"
        tokens.append(token)
    scale = ""
    if prefix:
        symbol, power = factors[0]
        candidate = PREFIX[prefix] + SYMBOLS[symbol]
        if power == 1 and symbol not in (140, 141) and split_symbol(candidate) == (symbol, prefix):
            tokens[0] = candidate
        else:
            scale = f"×10^{prefix}"
    return scale + " " + "·".join(tokens)


def render(item):
    a = canonical(item).value
    text = digits(a[0])
    tail = ""
    if len(a) == 4:
        fields = a[3] if isinstance(a[3], dict) else {1: a[3]}
        text = f"({text} ±{digits(fields[1])})"
        for key in sorted(fields.keys() - {1}):
            v = fields[key]
            if key == 2 and v == 1:
                continue
            tail += f", {FIELDS[key]}=" + (DIST[v] if key == 4 else digits(v))
    return text + unit_text(a[1], a[2] if len(a) > 2 else 0) + tail


def parse(text):
    text = text.strip().replace("μ", "µ").replace("Ω", "Ω")
    text = re.sub(r"(?<=10)([⁻⁰¹²³⁴⁵⁶⁷⁸⁹]+)", lambda m: "^" + m[1].translate(SUP), text)
    main, *statements = re.split(r"\s*,\s*", text)
    match = re.fullmatch(
        rf"(?:({NUM})|\(\s*({NUM})\s*(?:±|\+/?-)\s*({NUM})\s*\))"
        r"(?:[×*x]10\^(-?[0-9]+))?\s+(.+)", main)
    require(match, "invalid reading syntax")
    value = number(match[1] or match[2])
    prefix = small(match[4] or "0")
    factors = []
    for token in re.split(r"\s*[·*]\s*", match[5]):
        if token not in IDS:
            token = re.sub(r"([⁻⁰¹²³⁴⁵⁶⁷⁸⁹]+)$", lambda m: "^" + m[1].translate(SUP), token)
        symbol, caret, power = token.partition("^")
        unit, folded = split_symbol(symbol)
        exponent = 1
        if caret:
            require(re.fullmatch(r"-?[0-9]+(?:/[0-9]+)?", power), "invalid unit power")
            exponent = [small(x) for x in power.split("/")] if "/" in power else small(power)
        if folded:
            require(not factors and not match[4] and exponent == 1, "misplaced prefix")
            prefix = folded
        factors.append([unit, exponent])
    unit = factors[0][0] if len(factors) == 1 and factors[0][1] == 1 else factors
    a = [value, unit]
    if prefix or match[3]:
        a.append(prefix)
    require(not statements or match[3], "missing uncertainty")
    if match[3]:
        fields = {1: number(match[3])}
        for entry in statements:
            key, _, arg = entry.partition("=")
            key = "ν" if key == "nu" else key
            require(key in FIELDS[2:] and FIELDS.index(key) not in fields, "invalid statement")
            if key == "dist":
                arg = "student-t" if arg == "t" else arg
                require(arg in DIST[1:], "unknown distribution")
                fields[4] = DIST.index(arg)
            else:
                fields[FIELDS.index(key)] = number(arg)
        if fields.get(2) == 1:
            del fields[2]
        a.append(fields if len(fields) > 1 else fields[1])
    return canonical(Tag(44252, a))
