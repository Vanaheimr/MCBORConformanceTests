# Copyright (c) 2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of Vanaheimr MCBORConformanceTests
# SPDX-License-Identifier: Apache-2.0

"""Check or refresh the private CBOR core shipped in the standalone COSE wheel."""

import argparse
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Update the bundled copy in COSE.PY")
    args = parser.parse_args()
    libs = Path(__file__).resolve().parents[1] / "libs"
    source = libs / "MetrologicalCBOR.PY/metrological_cbor/_cbor_core.py"
    target = libs / "COSE.PY/vanaheimr_cose/_cbor_core.py"
    if args.write:
        target.write_bytes(source.read_bytes())
    if not target.is_file() or source.read_text(encoding="utf-8") != target.read_text(encoding="utf-8"):
        parser.error("CBOR cores differ. Review the source and rerun with --write.")
    print("Both packages ship the same CBOR core.")


if __name__ == "__main__":
    main()
