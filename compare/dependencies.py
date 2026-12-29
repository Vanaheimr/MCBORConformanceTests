"""Generate the portable dependency map and a separate snapshot of a built suite."""
import argparse
import ast
import configparser
from importlib.metadata import version
import json
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return path.read_text(encoding="utf-8-sig")


def code(value):
    return f"`{value}`"


def npm(base, resolved, section="dependencies"):
    pkg = json.loads(read(base / "package.json"))
    packages = json.loads(read(base / "package-lock.json"))["packages"]
    deps = []
    for name, spec in sorted(pkg.get(section, {}).items()):
        path = "node_modules/" + name
        locked = packages[path]["version"]
        if packages[""][section][name] != spec:
            raise ValueError(f"{base.name}: lockfile disagrees on {name}")
        if resolved:
            installed = json.loads(read(base / path / "package.json"))["version"]
            if installed != locked:
                raise ValueError(f"{base.name}: installed {name} {installed}, expected {locked}")
        deps.append(f"{code(name)} {code(spec)} → {code(locked)}")
    for parent, overrides in pkg.get("overrides", {}).items():
        if parent not in pkg.get("dependencies", {}):
            continue
        if isinstance(overrides, str):
            deps.append(f"Override {code(parent)} → {code(overrides)}")
            continue
        for name, target in overrides.items():
            if target.startswith("$"):
                target = packages["node_modules/" + target[1:]]["version"]
            deps.append(f"{code(parent)} overrides {code(name)} → {code(target)}")
    return pkg.get("version", "private"), "Node.js " + code(pkg["engines"]["node"]), deps


def python(base, resolved):
    manifest = tomllib.loads(read(base / "pyproject.toml"))
    project = manifest["project"]
    module, attr = manifest["tool"]["setuptools"]["dynamic"]["version"]["attr"].rsplit(".", 1)
    source = ast.parse(read(base.joinpath(*module.split(".")).with_suffix(".py")))
    release = next(ast.literal_eval(n.value) for n in source.body if isinstance(n, ast.Assign)
                   and isinstance(n.targets[0], ast.Name) and n.targets[0].id == attr)
    deps = []
    for requirement in project.get("dependencies", []):
        name = re.match(r"[\w.-]+", requirement)[0]
        deps.append(code(requirement) + (" → " + code(version(name)) if resolved else ""))
    return release, "Python " + code(project["requires-python"]), deps


def dotnet(base, resolved):
    directory = base / base.stem
    project = ET.parse(directory / (base.stem + ".csproj"))
    props = ET.parse(base / "Directory.Packages.props")
    versions = {p.attrib["Include"]: p.attrib["Version"] for p in props.iter("PackageVersion")}
    release = project.findtext(".//Version", "SDK default")
    if resolved:
        # MSBuild has evaluated conditions on both items and their ItemGroups.
        # Only direct dependencies of the selected target belong in this row.
        assets = json.loads(read(directory / "obj/project.assets.json"))
        release = assets["project"]["version"]
        target = project.findtext(".//TargetFramework")
        versions = dict(key.rsplit("/", 1) for key, entry in assets["libraries"].items()
                        if entry["type"] == "package")
        packages = assets["project"]["frameworks"][target].get("dependencies", {})
        references = assets["project"]["restore"]["frameworks"][target].get("projectReferences", {})
        deps = [code(name) + " " + code(versions[name]) for name in sorted(packages)]
        deps.extend(code(Path(path.replace("\\", "/")).parent.parent.name) for path in sorted(references))
    else:
        deps = []
        for ref in project.iter("PackageReference"):
            name = ref.attrib["Include"]
            label = code(name) + " " + code(versions[name])
            if "Condition" in ref.attrib:
                label += " (when " + code(ref.attrib["Condition"]) + ")"
            deps.append(label)
        for ref in project.iter("ProjectReference"):
            path = ref.attrib["Include"]
            if path.startswith("$("):
                path = ET.parse(ROOT / "Directory.Build.props").findtext(".//" + path[2:-1])
            deps.append(code(Path(path.replace("\\", "/")).parent.parent.name))
    return release, code(project.findtext(".//TargetFramework")), deps


def rust(base, resolved):
    manifest = tomllib.loads(read(base / "Cargo.toml"))
    package = manifest["package"]
    deps = []
    if resolved:
        packages = tomllib.loads(read(ROOT / "runners/rust/Cargo.lock"))["package"]
        locked = next(p for p in packages if p["name"] == package["name"] and p["version"] == package["version"])
        for entry in locked.get("dependencies", []):
            parts = entry.split()
            if len(parts) == 1:
                (release,) = [p["version"] for p in packages if p["name"] == entry]
            else:
                release = parts[1]
            deps.append(code(parts[0]) + " " + code(release))
    else:
        for name, spec in manifest.get("dependencies", {}).items():
            if isinstance(spec, dict) and "git" in spec:
                source = Path(spec["git"]).stem
                requirement = f"{source} ({spec['branch']})"
            else:
                requirement = spec if isinstance(spec, str) else spec["version"]
            deps.append(code(name) + " " + code(requirement))
    return package["version"], "Rust " + code(package["rust-version"]), deps


def golang(base, resolved):
    mod = read(base / "go.mod")
    go_match = re.search(r"^go\s+(\S+)", mod, re.MULTILINE)
    runtime = "Go " + code(">=" + go_match.group(1)) if go_match else "Go"
    release = "0.1.0"
    doc_path = base / "doc.go"
    if doc_path.exists():
        v_match = re.search(r'Version\s*=\s*"([^"]+)"', read(doc_path))
        if v_match:
            release = v_match.group(1)
    deps = []
    in_require = False
    for line in mod.splitlines():
        s = line.strip()
        if s.startswith("require ("):
            in_require = True
            continue
        if in_require and s == ")":
            in_require = False
            continue
        if s.startswith("require ") and "(" not in s:
            s = s[len("require "):].strip()
        elif not in_require:
            continue
        if not s or s.startswith("//") or "// indirect" in s:
            continue
        parts = s.split()
        if len(parts) >= 2:
            deps.append(code(parts[0]) + " " + code(parts[1]))
    return release, runtime, deps


def render(resolved):
    modules = configparser.ConfigParser()
    modules.read(ROOT / ".gitmodules", encoding="utf-8")
    readers = {".PY": python, ".RS": rust, ".NET": dotnet, ".TS": npm, ".GO": golang}
    rows = []
    intro = ("Source versions, direct runtime requirements and pinned npm versions. "
             "NuGet versions come from central package properties. Rust and Python ranges "
             "describe the manifests. The [repository map](architecture.md) explains runner overrides.")
    if resolved:
        manifest = json.loads(read(ROOT / "results/manifest.json"))
        intro = ("Full run on Node.js " + code(manifest["runtime"]["node"]) +
                 ". Direct versions from installed npm packages, Python distribution metadata, "
                 "NuGet restore assets and the combined runner's Cargo.lock. Revisions identify the source checkouts.")
    for label, base in [("MCBORConformanceTests", ROOT), ("TypeScript runner", ROOT / "runners/typescript")]:
        release, runtime, deps = npm(base, resolved, "devDependencies")
        rows.append(f"| {label} | {release} | {runtime} | {'<br>'.join(deps)} |")
    for name in sorted(Path(section["path"]).name for section in modules.values() if "path" in section):
        base = ROOT / "libs" / name
        if name == "specification":
            release, runtime, deps = "Whitepapers", "Test input", []
        elif name == "wycheproof":
            release, runtime, deps = "Wycheproof", "Test input", []
        else:
            reader = npm if name == "MetrologicalCBORValidator" else readers[base.suffix]
            release, runtime, deps = reader(base, resolved)
        if resolved:
            info = manifest["repositories"][name]
            commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=base, text=True).strip()
            if commit != info["commit"]:
                raise ValueError(f"{name} changed since the run")
            label = f"{name} {code(commit[:12])}" + (" (modified)" if info["dirty"] else "")
        else:
            label = f"[{name}](../libs/{name})"
        rows.append(f"| {label} | {release} | {runtime} | {'<br>'.join(deps) or '—'} |")
    return "\n".join([
        "# COSE and MetrologicalCBOR dependencies", "", intro, "",
        "| Project | Version | Target | Direct dependencies |", "| --- | --- | --- | --- |",
        *rows, "",
        "Regenerate the project table with `npm run docs:dependencies`. "
        "Run `npm run docs:resolved` after a full build for the installed versions in `results/dependencies.md`.", "",
    ])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["write", "check", "resolved"])
    args = parser.parse_args()
    resolved = args.action == "resolved"
    path = ROOT / ("results" if resolved else "docs") / "dependencies.md"
    content = render(resolved)
    if args.action == "check":
        if read(path) != content:
            raise SystemExit("Dependency map is stale. Run npm run docs:dependencies.")
    else:
        path.write_text(content, encoding="utf-8", newline="\n")
    print(f"{args.action}: {path.relative_to(ROOT)}")
