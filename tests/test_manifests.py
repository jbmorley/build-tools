import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_tools import build_tools as cli


class ManifestTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.manifest = Path(directory.name) / "manifest.json"
        self.artifact = self.manifest.with_name("demo.zip")
        self.artifact.write_bytes(b"demo")
        self.version = ["--version", "1.2.3", "--build-number", "260906120000000001"]

    def command(self, *args):
        with patch.object(sys, "argv", ["build-tools", *args]):
            cli.main()

    def add_artifact(self, architecture="arm64"):
        self.command("add-artifact", str(self.manifest), *self.version,
                     "--project", "demo", "--path", str(self.artifact), "--format", "zip",
                     "--git-sha", "abc123", "--supports-os", "macos", "--supports-version", "26",
                     "--supports-codename", "tahoe", "--supports-architecture", architecture)

    def test_packaged_schema_is_valid(self):
        validator = cli.manifest_validator()
        validator.check_schema(validator.schema)

    def test_add_artifact_creates_v1_and_extends_supports(self):
        self.add_artifact()
        self.add_artifact("x86_64")
        result = json.loads(self.manifest.read_text())
        self.assertEqual(result["version"], 1)
        artifact, = result["artifacts"]
        self.assertEqual([s["architecture"] for s in artifact["supports"]], ["arm64", "x86_64"])

    def test_v2_preserves_extra_fields(self):
        self.command("init-manifest", str(self.manifest), *self.version)
        manifest = json.loads(self.manifest.read_text())
        self.assertEqual(manifest["version"], 2)
        self.assertEqual(manifest["artifacts"], [])
        manifest["metadata"]["custom"] = True
        self.manifest.write_text(json.dumps(manifest))
        self.add_artifact()
        self.assertTrue(json.loads(self.manifest.read_text())["metadata"]["custom"])

    def test_invalid_manifest_is_not_modified(self):
        for data, error in [
            ("{", "line 1"),
            ('{"version": true, "artifacts": []}', "$.version"),
            ('{"version": 3, "artifacts": []}', "$.version"),
            ('{"version": 1, "artifacts": {}}', "$.artifacts"),
            ('{"version": 2, "artifacts": []}', "metadata"),
            ('{"version": 2, "artifacts": [], "metadata": {}}', "$.metadata"),
        ]:
            with self.subTest(data=data):
                self.manifest.write_text(data)
                with self.assertRaises(SystemExit) as caught:
                    self.add_artifact()
                self.assertIn(str(self.manifest), str(caught.exception))
                self.assertIn(error, str(caught.exception))
                self.assertEqual(self.manifest.read_text(), data)

    def test_nested_error_identifies_the_target(self):
        self.add_artifact()
        manifest = json.loads(self.manifest.read_text())
        del manifest["artifacts"][0]["supports"][0]["architecture"]
        self.manifest.write_text(json.dumps(manifest))
        with self.assertRaisesRegex(SystemExit, r"\$\.artifacts\[0\]\.supports\[0\].*architecture"):
            self.add_artifact()

    def test_invalid_output_is_rejected_before_opening_for_write(self):
        self.command("init-manifest", str(self.manifest), *self.version)
        original = self.manifest.read_bytes()
        with patch.object(cli, "shasum", return_value="invalid"):
            with self.assertRaisesRegex(SystemExit, r"\$\.artifacts\[0\]\.sha256"):
                self.add_artifact()
        self.assertEqual(self.manifest.read_bytes(), original)

    def releases(self, data):
        url = "https://example.org/manifest.json"
        release = {
            "name": "v1", "body": "", "prerelease": False, "draft": False,
            "html_url": "https://example.org/v1",
            "assets": [{"name": "manifest.json", "browser_download_url": url}],
        }
        with patch.object(cli, "github_get_paginated", side_effect=[[], [release]]), \
             patch.object(cli, "github_get") as get, contextlib.redirect_stdout(io.StringIO()) as output:
            get.return_value.content = data
            self.command("github-releases", "owner", "repo")
            return json.loads(output.getvalue())[0]

    def test_downloaded_manifest_is_validated_before_augmentation(self):
        with self.assertRaisesRegex(SystemExit, r"example.org/manifest.json.*\$\.artifacts"):
            self.releases(b'{"version": 1, "artifacts": null}')

    def test_v1_release_uses_artifact_metadata(self):
        self.add_artifact()
        release = self.releases(self.manifest.read_bytes())
        self.assertEqual(release["commit_url"], "https://github.com/owner/repo/commit/abc123")
        self.assertEqual(release["artifacts"][0]["support"]["architecture"], "arm64")

    def test_v2_release_without_optional_git_sha(self):
        self.command("init-manifest", str(self.manifest), *self.version)
        release = self.releases(self.manifest.read_bytes())
        self.assertNotIn("commit_url", release)
        self.assertEqual(release["time_zone"], "UTC")
