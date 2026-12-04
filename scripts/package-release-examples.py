#!/usr/bin/env python3
"""Package release binaries with notices from the exact Go modules they link."""

import argparse
import functools
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


LEGAL_NAME = re.compile(
    r"^(?:licen[cs]e|copying|copyright|notice|patents|authors|third[-_ ]party[-_ ]notices?)"
    r"(?:$|[._ -])", re.IGNORECASE
)


def go(*args):
    return subprocess.check_output(["go", *args], text=True).strip()


def legal_files(root, subtree):
    """Keep upstream paths because a module can contain separately licensed code."""
    paths = {p for p in root.iterdir() if p.is_file() and LEGAL_NAME.match(p.name)}
    if not any(p.name.lower().startswith(("licen", "copying")) for p in paths):
        raise ValueError(f"missing upstream license under {root}")
    for directory, children, files in os.walk(subtree):
        children[:] = [name for name in children if name != ".git"]
        directory = Path(directory)
        in_licenses = any(p.lower() == "licenses" for p in directory.relative_to(root).parts)
        paths.update(directory / name for name in files if in_licenses or LEGAL_NAME.match(name))
    return [(path, path.relative_to(root)) for path in sorted(paths)]


@functools.lru_cache(maxsize=None)
def module_notices(path, version, checksum):
    downloaded = json.loads(go("mod", "download", "-json", f"{path}@{version}"))
    if not checksum or downloaded["Sum"] != checksum:
        raise ValueError(f"module checksum mismatch for {path}@{version}")
    root = Path(downloaded["Dir"])
    return legal_files(root, root)


def package(binary, dest, tag, root, module, go_version, go_notices):
    info = json.loads(go("version", "-m", "-json", str(binary)))
    if info["Main"]["Path"] != module or info["Main"]["Version"] != tag:
        raise ValueError(f"{binary}: expected {module}@{tag}, got {info['Main']}")
    if info["GoVersion"] != go_version:
        raise ValueError(f"{binary}: expected runtime {go_version}, got {info['GoVersion']}")
    files = [(binary, binary.name), (root / "LICENSE", "LICENSE"), (root / "NOTICE", "NOTICE")]
    for origin, name in go_notices:
        files.append((origin, f"third_party/{go_version}/{name.as_posix()}"))
    for dep in info["Deps"]:
        if dep.get("Replace"):
            raise ValueError(f"{binary}: release contains a replaced module {dep['Path']}")
        prefix = f"third_party/{dep['Path']}@{dep['Version']}"
        for origin, name in module_notices(dep["Path"], dep["Version"], dep["Sum"]):
            files.append((origin, f"{prefix}/{name.as_posix()}"))
    target = dest / f"{binary.stem}-{tag}.zip"
    partial = target.with_suffix(".partial")
    try:
        with zipfile.ZipFile(partial, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for origin, name in files:
                archive.write(origin, name)
        with tempfile.TemporaryDirectory() as scratch, zipfile.ZipFile(partial) as archive:
            extracted = archive.extract(binary.name, scratch)
            packed = json.loads(go("version", "-m", "-json", extracted))
            if packed["Main"] != info["Main"]:
                raise ValueError(f"{target}: packaged binary has different release metadata")
        partial.replace(target)
    finally:
        partial.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("destination", type=Path)
    parser.add_argument("binaries", type=Path, nargs="+")
    args = parser.parse_args()
    root = Path(go("env", "GOMOD")).parent
    subprocess.run(["sh", root / "scripts/release-version.sh", args.tag], check=True)
    module = go("list", "-m", "-f", "{{.Path}}")
    goroot = Path(go("env", "GOROOT"))
    # The standard library includes third-party sources under src/vendor.
    go_notices = legal_files(goroot, goroot / "src")
    go_version = go("env", "GOVERSION")
    args.destination.mkdir(parents=True, exist_ok=True)
    for binary in args.binaries:
        package(binary, args.destination, args.tag, root, module, go_version, go_notices)


if __name__ == "__main__":
    main()
