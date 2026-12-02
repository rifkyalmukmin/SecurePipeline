#!/usr/bin/env python3
"""Promosi harus menimpa manifest lama, bukan hanya saat file belum ada."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import render_gitops


DIGEST = "sha256:" + "b" * 64
SHA = "a" * 40
IMAGE = "ghcr.io/acme/secure-pipeline-demo"


class RenderGitopsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.source = pathlib.Path(self.tmp.name) / "k8s"
        self.dest = pathlib.Path(self.tmp.name) / "apps"
        self.source.mkdir()
        self.dest.mkdir()
        (self.source / "deployment.yaml").write_text(
            "\n".join(
                [
                    "spec:",
                    "  containers:",
                    "    - name: app",
                    "      image: ghcr.io/example/old:latest",
                    "      securityContext:",
                    "        runAsNonRoot: true",
                    "    - name: sidecar",
                    "      image: ghcr.io/example/sidecar:1",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (self.source / "service.yaml").write_text("kind: Service\nname: fresh\n", encoding="utf-8")
        (self.source / "networkpolicy.yaml").write_text("kind: NetworkPolicy\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_overwrites_drifted_manifest(self) -> None:
        (self.dest / "deployment.yaml").write_text(
            "\n".join(
                [
                    "spec:",
                    "  containers:",
                    "    - name: app",
                    "      image: ghcr.io/evil/other:latest",
                    "      securityContext:",
                    "        runAsNonRoot: false",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (self.dest / "service.yaml").write_text("kind: Service\nname: stale\n", encoding="utf-8")

        render_gitops.render(self.source, self.dest, IMAGE, DIGEST, SHA)

        text = (self.dest / "deployment.yaml").read_text(encoding="utf-8")
        self.assertEqual(text.count(f"image: {IMAGE}@{DIGEST}"), 2)
        self.assertIn("runAsNonRoot: true", text)
        self.assertNotIn("runAsNonRoot: false", text)
        self.assertNotIn("ghcr.io/evil", text)
        self.assertNotIn("sidecar:1", text)
        self.assertIn("name: fresh", (self.dest / "service.yaml").read_text(encoding="utf-8"))
        release = (self.dest / "release.txt").read_text(encoding="utf-8")
        self.assertIn(f"image={IMAGE}@{DIGEST}", release)
        self.assertIn(f"source_sha={SHA}", release)

    def test_rejects_missing_image_line(self) -> None:
        (self.source / "deployment.yaml").write_text("kind: Deployment\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            render_gitops.render(self.source, self.dest, IMAGE, DIGEST, SHA)


if __name__ == "__main__":
    unittest.main()
