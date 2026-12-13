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

    import os
    if path := os.environ.get("MCBOR_PEAK_FILE"):
        if sys.platform == "win32":
            import ctypes as ct
            from ctypes import wintypes

            class Counters(ct.Structure):
                _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD),
                            ("peak", ct.c_size_t), ("rest", ct.c_size_t * 7)]

            counters = Counters()
            counters.size = ct.sizeof(counters)
            if not ct.windll.psapi.GetProcessMemoryInfo(
                    wintypes.HANDLE(-1), ct.byref(counters), counters.size):
                raise ct.WinError()
            peak = counters.peak
        else:
            import resource
            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if sys.platform != "darwin":
                peak *= 1024
        Path(path).write_text(str(peak), encoding="ascii")
