#!/usr/bin/env python3
"""Generate the CycloneDX inventory from reviewed inputs and static binary headers."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
BOM = "sbom.cdx.json"
SOURCE = "sbom-source.json"
ROOT_REF = "source:heartleech"

# Existing files outside the build and binary inventory.
SUPPORT_FILES = {
    ".github/workflows/sbom.yml",
    "LICENSE",
    "bin/.gitignore",
    "bin/README",
    "challenge.pem",
    "heartleech.8",
    "heartleech.8.html",
    "heartleech.8.markdown",
    "scripts/sbom.py",
    "scripts/test_sbom.py",
    "vs10/.gitignore",
    BOM,
    SOURCE,
}

BINARY_FORMATS = {
    b"\x7fELF": ("ELF", re.compile(r"^\s*NEEDED\s+(\S+)\s*$", re.MULTILINE)),
    b"MZ": ("PE", re.compile(r"^\s*DLL Name:\s+(\S+)\s*$", re.MULTILINE)),
}
OPENSSL_VERSION = re.compile(rb"(?<![A-Za-z0-9])OpenSSL [0-9]+(?:\.[0-9]+){2}[A-Za-z0-9]*\b")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tracked_paths(root):
    output = subprocess.check_output(["git", "ls-files", "-z", "--cached"], cwd=root)
    return {os.fsdecode(path) for path in output.split(b"\0") if path}


def library(ref, name, description):
    return {"type": "library", "bom-ref": ref, "name": name, "description": description}


def inventory_binary(root, path):
    artifact_path = root / path
    if artifact_path.is_symlink():
        raise ValueError(f"Tracked binary must be a regular file: {path}")
    data = artifact_path.read_bytes()
    for magic, (platform, pattern) in BINARY_FORMATS.items():
        if data.startswith(magic):
            break
    else:
        raise ValueError(f"Unsupported tracked binary: {path}")

    headers = subprocess.check_output(
        ["objdump", "-p", str(artifact_path)],
        env={**os.environ, "LC_ALL": "C"},
        text=True,
    )
    names = set(pattern.findall(headers))
    if not names:
        raise ValueError(f"No dynamic imports found in {path}; review its inventory")
    if platform == "PE":
        names = {name.upper() for name in names}

    properties = [{"name": "heartleech:binary:format", "value": platform}]
    for marker in sorted(set(OPENSSL_VERSION.findall(data))):
        properties.append(
            {"name": "heartleech:binary:openssl-version-string", "value": marker.decode("ascii")}
        )

    artifact = {
        "type": "file",
        "bom-ref": f"artifact:{path}",
        "name": path,
        "hashes": [{"alg": "SHA-256", "content": sha256(data)}],
        "properties": properties,
    }
    imports = [
        library(f"import:{platform}:{name}", name, f"Dynamic {platform} import")
        for name in sorted(names)
    ]
    return artifact, imports


def generate(root):
    paths = tracked_paths(root)
    source = json.loads((root / SOURCE).read_text(encoding="utf-8"))
    for path, expected in sorted(source["inputs"].items()):
        build_input = root / path
        if not build_input.is_file() or build_input.is_symlink() or path not in paths:
            raise ValueError(f"Reviewed build input is missing or no longer a tracked file: {path}")
        if sha256(build_input.read_bytes()) != expected:
            raise ValueError(f"Review build dependency declarations in {path} and update {SOURCE}")

    candidates = paths - SUPPORT_FILES - source["inputs"].keys()
    unknown = sorted(
        path for path in candidates if not path.startswith("bin/") and not path.endswith(".md")
    )
    if unknown:
        raise ValueError(f"Review unclassified tracked paths: {', '.join(unknown)}")

    components = {component["bom-ref"]: component for component in source["dependencies"]}
    assemblies = [ROOT_REF]
    dependencies = [{"ref": ROOT_REF, "dependsOn": sorted(components)}]
    for path in sorted(path for path in candidates if path.startswith("bin/")):
        artifact, imports = inventory_binary(root, path)
        ref = artifact["bom-ref"]
        assemblies.append(ref)
        components[ref] = artifact
        components.update((component["bom-ref"], component) for component in imports)
        dependencies.append(
            {"ref": ref, "dependsOn": [component["bom-ref"] for component in imports]}
        )

    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": ROOT_REF, "name": "heartleech"},
            "properties": [
                {"name": f"heartleech:source:sha256:{path}", "value": digest}
                for path, digest in sorted(source["inputs"].items())
            ],
        },
        "components": sorted(components.values(), key=lambda component: component["bom-ref"]),
        "dependencies": dependencies,
        "compositions": [
            {"aggregate": "incomplete", "assemblies": assemblies, "dependencies": assemblies}
        ],
    }


def main(root=ROOT, argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    options = parser.parse_args(argv)

    try:
        rendered = json.dumps(generate(root), indent=2, ensure_ascii=False) + "\n"
        bom = root / BOM
        if bom.is_symlink():
            raise ValueError(f"{BOM} must be a regular file")
        if options.write:
            bom.write_bytes(rendered.encode("utf-8"))
        elif not bom.is_file() or bom.read_bytes() != rendered.encode("utf-8"):
            raise ValueError(f"{BOM} is missing or stale. Run python3 scripts/sbom.py --write")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
