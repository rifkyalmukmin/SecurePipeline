#!/usr/bin/env python3
"""Tulis ulang manifest GitOps dari k8s/ pada setiap promosi.

Salin sekali lalu biarkan file tujuan menyimpang membuat securityContext lama
ikut terbit lagi. Sumber di repo ini selalu menang, lalu digest yang baru dipasang.
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import textwrap

MANIFESTS = ("deployment.yaml", "service.yaml", "networkpolicy.yaml")


def render(source: pathlib.Path, dest: pathlib.Path, image: str, digest: str, sha: str) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    for name in MANIFESTS:
        origin = source / name
        if not origin.is_file():
            raise SystemExit(f"manifest sumber tidak ada: {origin}")
        shutil.copyfile(origin, dest / name)

    deployment = dest / "deployment.yaml"
    text = deployment.read_text(encoding="utf-8")
    replacement = f"image: {image}@{digest}"
    updated, count = re.subn(
        r"(?m)^(\s*)image:\s*\S+",
        lambda match: f"{match.group(1)}{replacement}",
        text,
    )
    if count < 1:
        raise SystemExit("baris image pada deployment.yaml tidak ditemukan")
    deployment.write_text(updated, encoding="utf-8")
    (dest / "release.txt").write_text(
        textwrap.dedent(
            f"""\
            image={image}@{digest}
            source_sha={sha}
            """
        ),
        encoding="utf-8",
    )


def main() -> None:
    root = pathlib.Path(os.environ["SECUREPIPELINE_ROOT"])
    dest = pathlib.Path(os.environ.get("GITOPS_DEST", "apps/secure-pipeline"))
    render(
        root / "k8s",
        dest,
        os.environ["IMAGE"],
        os.environ["DIGEST"],
        os.environ["SOURCE_SHA"],
    )


if __name__ == "__main__":
    main()
