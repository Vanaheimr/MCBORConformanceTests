"""Launch the Python implementation pinned by the conformance suite."""
from pathlib import Path
import sys

if __name__ == "__main__":
    library = Path(__file__).resolve().parents[2] / "libs" / "MetrologicalCBOR.PY"
    if not (library / "metrological_cbor" / "runner.py").is_file():
        sys.exit("Missing MetrologicalCBOR.PY. Run git submodule update --init libs/MetrologicalCBOR.PY")
    sys.path.insert(0, str(library))
    from metrological_cbor.runner import main

    main()
