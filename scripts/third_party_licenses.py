#!/usr/bin/env python3
"""Write or check the two records of the third-party packages the released
programs are built from: THIRD_PARTY_LICENSES.md, the license each declares,
and THIRD_PARTY_NOTICES.txt, the license texts and copyright notices, which
the container image and the ggctl archives carry. Packages come from Cargo.lock
and the npm lock files. Versions are left out, so the records change only when
a package is added or removed, or changes its license or its text."""
import argparse
import base64
import difflib
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import urllib.request

from ggctl_release import REGISTRY, license_expression

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = "THIRD_PARTY_LICENSES.md"
NOTICES = "THIRD_PARTY_NOTICES.txt"
PROGRAMS = ("gateway", "ggctl")
NPM = (("admin-ui/package-lock.json", "Admin UI",
        "Built into `gateway`, which serves it to the browser."),
       ("package-lock.json", "Cloudflare Worker",
        "Used only when you deploy to Cloudflare."))
INTRODUCTION = """# Third-party licenses

GreenGateway is licensed under [Apache-2.0](LICENSE). It is built from the open source packages below, each under its own license.

- **What is listed:** every package the released programs are compiled or bundled from, on any platform. Some are used only on platforms other than yours. Tools used only for development and tests are left out.
- **Where a license comes from:** it is what the package declares, as an [SPDX expression](https://spdx.org/licenses/). With `OR`, you may choose. With `AND`, all of them apply.
- **What is not listed:** the versions, which are in [`Cargo.lock`](Cargo.lock) and the `package-lock.json` files, and the Debian packages in the container image's base.
- **Where the license texts are:** in [`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt). The container image has it in `/usr/share/doc/greengateway`, and each `ggctl` archive has it beside the program. Both also carry the notices of the Rust standard library.
- **Which licenses are allowed:** the [dependency policy](docs/deployment/cargo-dependency-policy.md) checks every Rust package.

Both files are generated, and CI fails when one is out of date. Do not edit them. Run `python scripts/third_party_licenses.py write`.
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


NOTICES_INTRODUCTION = """Third-party notices for GreenGateway

GreenGateway's gateway and ggctl programs, and the admin UI that gateway serves,
are built from the open source packages below. Each text stands under the names
of the packages it covers. Where a package offers a choice of licenses, every
text it ships is included. Where it ships none, the text is the one its project
ships in another package, or else the standard text of the MIT license it offers.

The license each package declares is in THIRD_PARTY_LICENSES.md. This file is
generated by scripts/third_party_licenses.py.
"""
# Names such as LICENSE, LICENSE-MIT, COPYING.txt, NOTICE and UNLICENSE, and any
# text in a directory named LICENSES. Workflow files about licenses are not texts.
NOTICE_NAME = re.compile(r"(un)?licen[cs]e|copying|notice|copyright", re.IGNORECASE)
NOTICE_DIRECTORY = re.compile(r"licen[cs]es?", re.IGNORECASE)
NOT_A_TEXT = {".yml", ".yaml", ".toml", ".json", ".rs", ".js", ".ts", ".html", ".py", ".sh"}
MIT = """Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE."""


def is_notice(path):
    path = PurePosixPath(path)
    if path.suffix.lower() in NOT_A_TEXT or any(part.startswith(".") for part in path.parts):
        return False
    return bool(NOTICE_NAME.match(path.name) or NOTICE_DIRECTORY.fullmatch(path.parent.name))


def text_of(data):
    lines = data.decode("utf-8-sig", "replace").splitlines()
    return "\n".join(line.rstrip() for line in lines).strip("\n")


def rust_texts(metadata):
    """[(package, [text])] for every Rust package the list names. One that ships
    no text gets those of another package from its repository, or else the
    standard MIT text under its declared authors when it offers MIT."""
    listed = {name for name, _ in rust_packages(metadata)}
    packages = sorted((package for package in metadata["packages"]
                       if package["source"] == REGISTRY and package["name"] in listed),
                      key=lambda package: (package["name"], package["version"]))
    shipped, repositories = [], {}
    for package in packages:
        directory = Path(package["manifest_path"]).parent
        paths = sorted(path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file())
        texts = [text_of((directory / path).read_bytes()) for path in paths if is_notice(path)]
        shipped.append((package, texts))
        if texts and package.get("repository"):
            repositories.setdefault(package["repository"], texts)
    found = []
    for package, texts in shipped:
        if not texts:
            texts = repositories.get(package.get("repository"))
        if not texts:
            name = package["name"]
            if "MIT" not in re.split(r"[^A-Za-z0-9.-]+", declared(name, package["license"])):
                raise ValueError(f"{name} ships no license text and does not offer MIT")
            holders = ", ".join(package.get("authors") or []) or f"The {name} authors"
            texts = [f"{name} ships no license text. It offers the MIT license:\n\nCopyright (c) {holders}\n\n{MIT}"]
        found.append((package["name"], texts))
    return found


def fetch(url):
    if not url.startswith("https://registry.npmjs.org/"):
        raise ValueError("an npm package comes from an unreviewed registry")
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def npm_texts(lock, fetch=fetch):
    """[(package, [text])] from each package's archive, which must have the
    digest the lock file pins."""
    found = []
    for path, package in sorted(lock["packages"].items()):
        if not path or package.get("dev"):
            continue
        name = package.get("name") or path.rpartition("node_modules/")[2]
        archive = fetch(package["resolved"])
        digest = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode("ascii")
        if digest != package["integrity"]:
            raise ValueError(f"{name} differs from its digest in the npm lock file")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as files:
            texts = [text_of(files.extractfile(entry).read())
                     for entry in sorted(files.getmembers(), key=lambda entry: entry.name)
                     if entry.isfile() and is_notice(entry.name.partition("/")[2])]
        if not texts:
            raise ValueError(f"{name} ships no license text")
        found.append((name, texts))
    return found


def notices(found):
    """One document with each distinct text once, under the packages it covers.
    Texts that differ only in white space are the same text."""
    texts, covered = {}, {}
    for name, package_texts in found:
        for text in package_texts:
            key = " ".join(text.split())
            texts.setdefault(key, text)
            covered.setdefault(key, set()).add(name)
    parts = [NOTICES_INTRODUCTION]
    for key in sorted(texts, key=lambda key: (sorted(covered[key]), key)):
        parts.append("\n".join(["=" * 78, *sorted(covered[key]), "-" * 78, "", texts[key], ""]))
    return "\n".join(parts)


def generate(root=ROOT):
    metadata = json.loads(subprocess.run(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=root, check=True, stdout=subprocess.PIPE).stdout)
    locks = [json.loads((root / path).read_text(encoding="utf-8")) for path, _, _ in NPM]
    return {OUTPUT: document(metadata, locks),
            NOTICES: notices(rust_texts(metadata) + npm_texts(locks[0]))}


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
    status = 0
    for name, expected in generate().items():
        path = ROOT / name
        if command == "write":
            path.write_text(expected, encoding="utf-8", newline="\n")
        elif difference := check(expected, path):
            print("".join(difference.splitlines(keepends=True)[:60]), file=sys.stderr)
            print(f"{name} is out of date. Run: python scripts/third_party_licenses.py write", file=sys.stderr)
            status = 1
        else:
            print(f"{name} is up to date.")
    return status


if __name__ == "__main__":
    sys.exit(main())
