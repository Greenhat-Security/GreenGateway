"""Tests for the third-party license list on inert metadata fixtures. The
committed list is compared with the live lock files only by
`third_party_licenses.py check`."""
import base64
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import third_party_licenses as licenses


def package(name, license="MIT", source=licenses.REGISTRY, version="1.0.0"):
    return {"id": f"{name}@{version}", "name": name, "version": version,
            "source": source, "license": license}


def node(name, *dependencies):
    return {"id": f"{name}@1.0.0", "deps": [
        {"pkg": f"{target}@1.0.0", "dep_kinds": [{"kind": kind} for kind in kinds]}
        for target, kinds in dependencies]}


def metadata(**changes):
    """gateway and ggctl share `shared`; only gateway reaches `builder`, through
    a build dependency, and `tester` is reached only by a dev-dependency."""
    return {
        "workspace_members": ["gateway@1.0.0", "ggctl@1.0.0"],
        "packages": [package("gateway", None, None), package("ggctl", None, None),
                     package("shared", "MIT/Apache-2.0"), package("builder", "ISC"),
                     package("tester", "GPL-3.0-only")],
        "resolve": {"nodes": [
            node("gateway", ("shared", [None, "dev"]), ("tester", ["dev"])),
            node("ggctl", ("shared", [None])),
            node("shared", ("builder", ["build"])), node("builder"), node("tester")]},
        **changes}


def lock(**packages):
    return {"lockfileVersion": 3, "packages": {"": {"name": "root"}, **packages}}


class RustTests(unittest.TestCase):
    def test_lists_normal_and_build_dependencies_but_not_dev_ones(self):
        self.assertEqual(licenses.rust_packages(metadata()), {
            ("shared", "MIT OR Apache-2.0"): {"gateway", "ggctl"},
            ("builder", "ISC"): {"gateway", "ggctl"}})

    def test_names_only_the_programs_that_use_a_package(self):
        data = metadata()
        data["resolve"]["nodes"][1] = node("ggctl")
        self.assertEqual(licenses.rust_packages(data)[("shared", "MIT OR Apache-2.0")], {"gateway"})

    def test_refuses_a_package_without_a_usable_license(self):
        for value in (None, "", "see the LICENSE file"):
            with self.subTest(value=value):
                data = metadata()
                data["packages"][2]["license"] = value
                with self.assertRaisesRegex(ValueError, "shared declares no license"):
                    licenses.rust_packages(data)

    def test_refuses_an_unreviewed_source(self):
        data = metadata()
        data["packages"][2]["source"] = "git+https://example.com/shared"
        with self.assertRaisesRegex(ValueError, "unreviewed source"):
            licenses.rust_packages(data)

    def test_refuses_metadata_without_a_program(self):
        with self.assertRaisesRegex(ValueError, "no single ggctl"):
            licenses.rust_packages(metadata(workspace_members=["gateway@1.0.0"]))


class NpmTests(unittest.TestCase):
    def test_lists_nested_and_scoped_packages_but_not_dev_ones(self):
        self.assertEqual(licenses.npm_packages(lock(**{
            "node_modules/react": {"license": "MIT"},
            "node_modules/react/node_modules/@scope/inner": {"license": "ISC"},
            "node_modules/vite": {"license": "MIT", "dev": True}})),
            {("react", "MIT"), ("@scope/inner", "ISC")})

    def test_refuses_a_missing_license_and_another_lock_version(self):
        with self.assertRaisesRegex(ValueError, "react declares no license"):
            licenses.npm_packages(lock(**{"node_modules/react": {}}))
        with self.assertRaisesRegex(ValueError, "not version 3"):
            licenses.npm_packages({"lockfileVersion": 2, "packages": {}})


class DocumentTests(unittest.TestCase):
    def setUp(self):
        self.locks = [lock(**{"node_modules/react": {"license": "MIT"}}), lock()]

    def test_a_version_change_alone_leaves_the_list_as_it_is(self):
        before = licenses.document(metadata(), self.locks)
        data = metadata()
        data["packages"][2]["version"] = "2.0.0"
        self.assertEqual(licenses.document(data, self.locks), before)

    def test_check_reports_a_missing_an_outdated_and_a_current_list(self):
        expected = licenses.document(metadata(), self.locks)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / licenses.OUTPUT
            self.assertIn("+| [shared]", licenses.check(expected, path))
            path.write_text(expected.replace("| ISC |", "| MIT |"), encoding="utf-8")
            self.assertIn("-| [builder](https://crates.io/crates/builder) | MIT |", licenses.check(expected, path))
            path.write_text(expected, encoding="utf-8")
            self.assertEqual(licenses.check(expected, path), "")


def npm_archive(**files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name, text in files.items():
            info = tarfile.TarInfo(f"package/{name}")
            info.size = len(text.encode())
            archive.addfile(info, io.BytesIO(text.encode()))
    return raw.getvalue()


def locked(archive):
    digest = base64.b64encode(hashlib.sha512(archive).digest()).decode()
    return lock(**{"node_modules/react": {
        "license": "MIT", "resolved": "https://registry.npmjs.org/react.tgz", "integrity": f"sha512-{digest}"}})


class NoticeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = metadata()
        for entry in self.data["packages"]:
            directory = self.root / entry["name"]
            directory.mkdir()
            entry["manifest_path"] = str(directory / "Cargo.toml")

    def write(self, path, text):
        (self.root / path).parent.mkdir(parents=True, exist_ok=True)
        (self.root / path).write_text(text, encoding="utf-8")

    def test_finds_every_text_and_nothing_else(self):
        for path, expected in {"LICENSE": True, "LICENSE-MIT": True, "COPYING.txt": True, "UNLICENSE": True,
                               "third_party/fiat/LICENSE": True, "LICENSES/MIT.txt": True, "NOTICE": True,
                               "src/license.rs": False, ".github/workflows/copyrights.yml": False,
                               ".github/LICENSE": False, "README.md": False}.items():
            with self.subTest(path=path):
                self.assertEqual(licenses.is_notice(path), expected)

    def test_collects_nested_texts_and_leaves_out_development_packages(self):
        self.write("shared/LICENSE", "shared text\n")
        self.write("shared/vendor/LICENSE", "vendored text")
        self.write("builder/LICENSE", "builder text")
        self.write("tester/LICENSE", "tester text")
        self.assertEqual(licenses.rust_texts(self.data), [
            ("builder", ["builder text"]), ("shared", ["shared text", "vendored text"])])

    def test_a_package_without_a_text_borrows_its_repositorys_or_states_mit(self):
        self.write("builder/LICENSE", "builder text")
        shared, builder = self.data["packages"][2:4]
        shared["repository"] = builder["repository"] = "https://example.com/one"
        self.assertEqual(dict(licenses.rust_texts(self.data))["shared"], ["builder text"])
        shared["repository"], shared["authors"] = None, ["Ada"]
        text = dict(licenses.rust_texts(self.data))["shared"][0]
        self.assertIn("Copyright (c) Ada", text)
        self.assertIn(licenses.MIT, text)

    def test_refuses_a_package_without_a_text_that_does_not_offer_mit(self):
        for value in ("ISC", "MIT-0"):
            with self.subTest(value=value):
                self.data["packages"][3]["license"] = value
                with self.assertRaisesRegex(ValueError, "builder ships no license text"):
                    licenses.rust_texts(self.data)

    def test_reads_npm_texts_only_from_the_pinned_archive(self):
        archive = npm_archive(LICENSE="react text", **{"index.js": "code"})
        self.assertEqual(licenses.npm_texts(locked(archive), lambda url: archive), [("react", ["react text"])])
        with self.assertRaisesRegex(ValueError, "differs from its digest"):
            licenses.npm_texts(locked(archive), lambda url: npm_archive(LICENSE="other"))
        bare = npm_archive(**{"index.js": "code"})
        with self.assertRaisesRegex(ValueError, "ships no license text"):
            licenses.npm_texts(locked(bare), lambda url: bare)

    def test_refuses_another_npm_registry(self):
        with self.assertRaisesRegex(ValueError, "unreviewed registry"):
            licenses.fetch("https://example.com/react.tgz")

    def test_a_text_appears_once_under_every_package_it_covers(self):
        document = licenses.notices([("b", ["same  text"]), ("a", ["same\ntext", "own text"])])
        self.assertEqual(document.count("same"), 1)
        self.assertIn("\na\nb\n---", document)
        self.assertIn("own text", document)


if __name__ == "__main__":
    unittest.main()
