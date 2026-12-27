import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parents[1] / "src" / "build_tools"
BUILD = "240229235900000042"
DATE = "2024-02-29T23:59:00+00:00"


class ManifestTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "app.zip").write_bytes(b"example")

    def run_tool(self, command, build, *args):
        subprocess.run([
            sys.executable, str(CLI), command, "manifest.json",
            "--version", "1.0", "--build-number", build, *args,
        ], cwd=self.root, check=True)
        return json.loads((self.root / "manifest.json").read_text())

    def add_artifact(self, build, arch="arm64"):
        return self.run_tool(
            "add-artifact", build, "--project", "app", "--path", "app.zip",
            "--format", "zip", "--git-sha", "00002a", "--supports-os", "macos",
            "--supports-version", "15", "--supports-codename", "sequoia",
            "--supports-architecture", arch,
        )

    def test_init_uses_the_build_timestamp(self):
        manifest = self.run_tool("init-manifest", BUILD)
        self.assertEqual(manifest["date"], DATE)
        self.assertEqual(manifest["time_zone"], "UTC")
        self.assertEqual(manifest["metadata"]["build_number"], BUILD)
        self.assertEqual(manifest["artifacts"], [])

    def test_artifact_and_manifest_keep_their_own_dates(self):
        self.run_tool("init-manifest", BUILD)
        self.add_artifact("240301000000000042")
        manifest = self.add_artifact("240301000000000042", "x86_64")
        self.assertEqual(manifest["date"], DATE)
        artifact, = manifest["artifacts"]
        self.assertEqual(artifact["date"], "2024-03-01T00:00:00+00:00")
        self.assertEqual(artifact["time_zone"], "UTC")
        self.assertEqual(len(artifact["supports"]), 2)

    def test_legacy_manifest_uses_only_a_shared_build(self):
        manifest = self.add_artifact(BUILD)
        self.assertEqual(manifest["version"], 1)
        self.assertEqual(manifest["date"], DATE)
        self.assertEqual(manifest["time_zone"], "UTC")
        manifest = self.add_artifact("240301000000000042")
        self.assertNotIn("date", manifest)
        self.assertNotIn("time_zone", manifest)
        self.assertEqual(manifest["artifacts"][0]["date"], DATE)

    def test_preserve_explicit_dates_in_existing_manifests(self):
        dates = {"date": "2024-03-01T00:59:00+01:00", "time_zone": "Europe/Paris"}
        old_manifest = {"version": 1, "artifacts": [], **dates}
        (self.root / "manifest.json").write_text(json.dumps(old_manifest))
        self.add_artifact(BUILD)
        manifest = self.add_artifact("240301000000000042")
        self.assertEqual(manifest["date"], dates["date"])
        self.assertEqual(manifest["time_zone"], dates["time_zone"])

    def test_custom_build_numbers_still_work(self):
        for build in ("42", "custom", "230229235900000042"):
            with self.subTest(build=build):
                manifest = self.run_tool("init-manifest", build)
                self.assertEqual(manifest["metadata"]["build_number"], build)
                self.assertNotIn("date", manifest)
                self.assertNotIn("time_zone", manifest)
