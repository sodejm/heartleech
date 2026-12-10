import contextlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import sbom


class SbomTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        source = json.loads((sbom.ROOT / sbom.SOURCE).read_text(encoding="utf-8"))
        self.linux = "bin/kali32/heartleech"
        self.windows = "bin/win32/heartleech.exe"
        for path in [sbom.SOURCE, *source["inputs"], self.linux, self.windows]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(sbom.ROOT / path, target)
        self.git("init", "--quiet")
        self.git("add", "--all")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True)

    def run_sbom(self, mode):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = sbom.main(root=self.root, argv=[mode])
        return code, errors.getvalue()

    def test_inventory_contains_declared_source_and_observed_imports(self):
        document = sbom.generate(self.root)
        components = {entry["bom-ref"]: entry for entry in document["components"]}
        dependencies = {entry["ref"]: entry["dependsOn"] for entry in document["dependencies"]}
        self.assertEqual(components["source:openssl-1.0.1f"]["version"], "1.0.1f")
        self.assertNotIn("version", components["source:openssl-x64"])
        self.assertIn("source:winsock", dependencies[sbom.ROOT_REF])
        self.assertIn("import:ELF:libc.so.6", dependencies[f"artifact:{self.linux}"])
        self.assertIn("import:PE:WS2_32.DLL", dependencies[f"artifact:{self.windows}"])
        self.assertIn("import:PE:MSVCR100D.DLL", dependencies[f"artifact:{self.windows}"])
        self.assertEqual(
            components[f"artifact:{self.linux}"]["hashes"],
            [{"alg": "SHA-256", "content": sbom.sha256((self.root / self.linux).read_bytes())}],
        )
        self.assertEqual(document["compositions"][0]["aggregate"], "incomplete")

    def test_missing_and_stale_bom_fail(self):
        self.assertEqual(self.run_sbom("--check")[0], 1)
        self.assertEqual(self.run_sbom("--write"), (0, ""))
        self.assertEqual(self.run_sbom("--check"), (0, ""))
        (self.root / sbom.BOM).write_text("{}\n", encoding="utf-8")
        self.assertEqual(self.run_sbom("--check")[0], 1)

    def test_binary_content_change_makes_bom_stale(self):
        self.assertEqual(self.run_sbom("--write"), (0, ""))
        with (self.root / self.linux).open("ab") as artifact:
            artifact.write(b"changed artifact bytes")
        code, errors = self.run_sbom("--check")
        self.assertEqual(code, 1)
        self.assertIn("missing or stale", errors)

    def test_changed_build_input_requires_review_before_regeneration(self):
        with (self.root / "Makefile").open("ab") as manifest:
            manifest.write(b"\n# changed build input\n")
        code, errors = self.run_sbom("--write")
        self.assertEqual(code, 1)
        self.assertIn("Review build dependency declarations in Makefile", errors)

    def test_new_tracked_manifest_requires_review(self):
        manifest = self.root / "CMakeLists.txt"
        manifest.touch()
        self.git("add", manifest.name)
        code, errors = self.run_sbom("--write")
        self.assertEqual(code, 1)
        self.assertIn("Review unclassified tracked paths: CMakeLists.txt", errors)

    def test_unsupported_binary_requires_review(self):
        artifact = self.root / "bin" / "unknown.bin"
        artifact.write_bytes(b"unknown file format")
        self.git("add", str(artifact))
        code, errors = self.run_sbom("--write")
        self.assertEqual(code, 1)
        self.assertIn("Unsupported tracked binary: bin/unknown.bin", errors)


if __name__ == "__main__":
    unittest.main()
