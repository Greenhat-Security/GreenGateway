#!/usr/bin/env python3
"""Write or check THIRD_PARTY_LICENSES.md, the third-party packages the
released programs are built from and the license each declares. Packages come
from Cargo.lock and the npm lock files. Versions are left out, so the list
changes only when a package is added or removed, or changes its license."""
import argparse
import difflib
import json
from pathlib import Path
import subprocess
import sys

from ggctl_release import REGISTRY, license_expression

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "THIRD_PARTY_LICENSES.md"
PROGRAMS = ("gateway", "ggctl")
NPM = (("admin-ui/package-lock.json", "Admin UI",
        "Built into `gateway`, which serves it to the browser."),
       ("package-lock.json", "Cloudflare Worker",
        "Used only when you deploy to Cloudflare."))
INTRODUCTION = """# Third-party licenses

GreenGateway is licensed under [Apache-2.0](LICENSE). It is built from the open source packages below, each under its own license.

- **What is listed:** every package the released programs are compiled or bundled from, on any platform. Some are used only on platforms other than yours. Tools used only for development and tests are left out.
- **Where a license comes from:** it is what the package declares, as an [SPDX expression](https://spdx.org/licenses/). With `OR`, you may choose. With `AND`, all of them apply.
- **What is not listed:** the versions, which are in [`Cargo.lock`](Cargo.lock) and the `package-lock.json` files, the license texts, which are in each package, and the Debian packages in the container image's base.
- **Which licenses are allowed:** the [dependency policy](docs/deployment/cargo-dependency-policy.md) checks every Rust package.

This file is generated, and CI fails when it is out of date. Do not edit it. Run `python scripts/third_party_licenses.py write`.
"""


def declared(name, value):
    expression = license_expression(value)
    if expression == "NOASSERTION":
        raise ValueError(f"{name} declares no license this list can state: {value!r}")
    return expression


def rust_packages(metadata):
    """{(name, license): programs} for everything each program reaches through
    normal and build dependencies, never dev-dependencies."""
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    found = {}
    for program in PROGRAMS:
        roots = [identity for identity in metadata["workspace_members"]
                 if packages[identity]["name"] == program]
        if len(roots) != 1:
            raise ValueError(f"cargo metadata names no single {program} workspace package")
        reached, pending = set(roots), list(roots)
        while pending:
            for dependency in nodes[pending.pop()]["deps"]:
                if all(kind.get("kind") == "dev" for kind in dependency["dep_kinds"]):
                    continue
                if dependency["pkg"] not in reached:
                    reached.add(dependency["pkg"])
                    pending.append(dependency["pkg"])
        for identity in reached - set(metadata["workspace_members"]):
            package = packages[identity]
            if package["source"] != REGISTRY:
                raise ValueError(f"{package['name']} comes from an unreviewed source")
            key = package["name"], declared(package["name"], package.get("license"))
            found.setdefault(key, set()).add(program)
    return found


def npm_packages(lock):
    """{(name, license)} for the packages npm installs without devDependencies."""
    if lock.get("lockfileVersion") != 3:
        raise ValueError("the npm lock file is not version 3")
    found = set()
    for path, package in lock["packages"].items():
        if not path or package.get("dev"):
            continue
        name = package.get("name") or path.rpartition("node_modules/")[2]
        found.add((name, declared(name, package.get("license"))))
    return found


def table(header, rows):
    lines = ["| " + " | ".join(header) + " |", "| " + " | ".join("---" for _ in header) + " |"]
    return "\n".join(lines + ["| " + " | ".join(row) + " |" for row in rows]) + "\n"


def document(metadata, locks):
    rust = rust_packages(metadata)
    rows = [(f"[{name}](https://crates.io/crates/{name})", expression,
             ", ".join(f"`{program}`" for program in PROGRAMS if program in programs))
            for (name, expression), programs in sorted(rust.items())]
    parts = [INTRODUCTION, "## Rust packages\n",
             "`libsqlite3-sys` includes the SQLite source, which is in the "
             "[public domain](https://www.sqlite.org/copyright.html).\n",
             table(("Package", "License", "Used in"), rows)]
    for (_, title, note), lock in zip(NPM, locks, strict=True):
        parts += [f"## {title}\n", note + "\n", table(("Package", "License"), [
            (f"[{name}](https://www.npmjs.com/package/{name})", expression)
            for name, expression in sorted(npm_packages(lock))])]
    return "\n".join(parts)


def generate(root=ROOT):
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=root, check=True, stdout=subprocess.PIPE).stdout)
    locks = [json.loads((root / path).read_text(encoding="utf-8")) for path, _, _ in NPM]
    return document(metadata, locks)


def check(expected, path):
    """The differences between the committed list and the expected one."""
    actual = path.read_text(encoding="utf-8") if path.exists() else ""
    return "".join(difflib.unified_diff(
        actual.splitlines(keepends=True), expected.splitlines(keepends=True),
        f"{path.name} (committed)", f"{path.name} (expected)", n=0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("write", "check"))
    command = parser.parse_args().command
    expected, path = generate(), ROOT / OUTPUT
    if command == "write":
        path.write_text(expected, encoding="utf-8", newline="\n")
        return 0
    difference = check(expected, path)
    if difference:
        print(difference, end="", file=sys.stderr)
        print(f"{OUTPUT} is out of date. Run: python scripts/third_party_licenses.py write", file=sys.stderr)
        return 1
    print(f"{OUTPUT} is up to date.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
