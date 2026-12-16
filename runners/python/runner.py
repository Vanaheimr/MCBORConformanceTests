"""Launch the Python mCBOR + COSE implementations pinned by the conformance suite."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import sys


def _record(paths: list[Path]) -> dict:
    from metrological_cbor._version import __version__
    from metrological_cbor.runner import observe

    results: dict = {}
    hashes: list[str] = []
    cose_mod = None
    loaded_corpus = None  # tuple[Path, Corpus]

    for path in paths:
        raw = path.read_bytes()
        hashes.append(hashlib.sha256(raw).hexdigest())
        doc = json.loads(raw)
        suite = doc["suite"]
        is_cose = suite.startswith("cose-")
        if is_cose and cose_mod is None:
            import cose_runner as cose_mod  # type: ignore[import-not-found]
        corpus = None
        if suite in ("cose-x509", "cose-x509-validate", "cose-x509-messages"):
            assert cose_mod is not None
            parent = path.resolve().parent
            if loaded_corpus is None or loaded_corpus[0] != parent:
                loaded_corpus = (parent, cose_mod.Corpus(parent))
            corpus = loaded_corpus[1]

        for case in doc["cases"]:
            key = suite + ":" + case["id"]
            if key in results:
                raise ValueError("duplicate " + key)
            try:
                if is_cose:
                    assert cose_mod is not None
                    results[key] = cose_mod.observe_cose(suite, case, corpus)
                else:
                    results[key] = observe(suite, case)
            except Exception as exc:
                results[key] = {"runner": dict(status="error", message=f"{type(exc).__name__}: {exc}")}

    return dict(
        protocolVersion=1,
        runner="python",
        implementation="Python mCBOR + COSE",
        version=__version__,
        runtime=platform.python_version(),
        inputSha256=hashes,
        results=results,
    )


def _record_peak_memory() -> None:
    if path := os.environ.get("MCBOR_PEAK_FILE"):
        if sys.platform == "win32":
            import ctypes as ct
            from ctypes import wintypes

            class Counters(ct.Structure):
                _fields_ = [
                    ("size", wintypes.DWORD),
                    ("faults", wintypes.DWORD),
                    ("peak", ct.c_size_t),
                    ("rest", ct.c_size_t * 7),
                ]

            counters = Counters()
            counters.size = ct.sizeof(counters)
            if not ct.windll.psapi.GetProcessMemoryInfo(
                wintypes.HANDLE(-1), ct.byref(counters), counters.size
            ):
                raise ct.WinError()
            peak = counters.peak
        else:
            import resource

            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            if sys.platform != "darwin":
                peak *= 1024
        Path(path).write_text(str(peak), encoding="ascii")


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[2]
    mcbor_lib = root / "libs" / "MetrologicalCBOR.PY"
    cose_lib = root / "libs" / "COSE.PY"
    runner_dir = Path(__file__).resolve().parent

    if not (mcbor_lib / "metrological_cbor" / "runner.py").is_file():
        sys.exit("Missing MetrologicalCBOR.PY. Run git submodule update --init libs/MetrologicalCBOR.PY")
    if not (cose_lib / "vanaheimr_cose" / "__init__.py").is_file():
        sys.exit("Missing COSE.PY. Run git submodule update --init libs/COSE.PY")

    sys.path.insert(0, str(runner_dir))
    sys.path.insert(0, str(cose_lib))
    sys.path.insert(0, str(mcbor_lib))

    cli = argparse.ArgumentParser()
    cli.add_argument("--protocol", choices=["1"], default="1")
    cli.add_argument("output", type=Path)
    cli.add_argument("inputs", nargs="+", type=Path)
    args = cli.parse_args()
    args.output.write_text(
        json.dumps(_record(args.inputs), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    _record_peak_memory()
