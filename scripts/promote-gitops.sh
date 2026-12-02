#!/usr/bin/env bash
# Buka pull request promosi digest ke repo GitOps. Tidak melakukan apa-apa bila secret belum diisi.
set -euo pipefail

if [[ -z "${GITOPS_REPO:-}" || -z "${GITOPS_TOKEN:-}" ]]; then
  echo "GITOPS_REPO atau GITOPS_TOKEN kosong. Promosi GitOps dilewati."
  exit 0
fi

: "${IMAGE:?}"
: "${DIGEST:?}"
: "${SOURCE_SHA:?}"

if [[ ! "${GITOPS_REPO}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "GITOPS_REPO harus berbentuk owner/name" >&2
  exit 1
fi
if [[ ! "${IMAGE}" =~ ^ghcr.io/[a-z0-9._-]+/secure-pipeline-demo$ ]]; then
  echo "IMAGE di luar kontrak" >&2
  exit 1
fi
if [[ ! "${DIGEST}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "DIGEST tidak valid" >&2
  exit 1
fi
if [[ ! "${SOURCE_SHA}" =~ ^[a-f0-9]{40}$ ]]; then
  echo "SOURCE_SHA tidak valid" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
workdir="$(mktemp -d)"
trap 'rm -rf "${workdir}"' EXIT

echo "clone ${GITOPS_REPO}"
if ! git -c http.extraheader="AUTHORIZATION: bearer ${GITOPS_TOKEN}" \
  clone --depth 1 "https://github.com/${GITOPS_REPO}.git" "${workdir}/repo"; then
  echo "Clone gagal. Repo GitOps perlu branch default yang sudah punya commit, dan token perlu akses contents." >&2
  exit 1
fi

cd "${workdir}/repo"
base="$(git rev-parse --abbrev-ref HEAD)"
branch="securepipeline/${SOURCE_SHA}"
git checkout -B "${branch}"

export IMAGE DIGEST SOURCE_SHA SECUREPIPELINE_ROOT="${ROOT}"
python3 - << 'PY'
import os
import pathlib
import re
import shutil
import textwrap

root = pathlib.Path(os.environ["SECUREPIPELINE_ROOT"])
dest = pathlib.Path("apps/secure-pipeline")
image = os.environ["IMAGE"]
digest = os.environ["DIGEST"]
sha = os.environ["SOURCE_SHA"]
dest.mkdir(parents=True, exist_ok=True)
for name in ("deployment.yaml", "service.yaml", "networkpolicy.yaml"):
    target = dest / name
    if not target.exists():
        shutil.copy(root / "k8s" / name, target)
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
PY

if [[ -z "$(git status --porcelain)" ]]; then
  echo "Repo GitOps sudah memuat digest ini."
  exit 0
fi

git -c user.name="SecurePipeline CI" -c user.email="securepipeline-ci@users.noreply.github.com" add apps/secure-pipeline
git -c user.name="SecurePipeline CI" -c user.email="securepipeline-ci@users.noreply.github.com" \
  commit -m "Promote secure-pipeline-demo ${SOURCE_SHA}"

# Branch promosi milik pipeline ini, bukan branch default. --force-with-lease memakai ulang SHA yang sama.
git -c http.extraheader="AUTHORIZATION: bearer ${GITOPS_TOKEN}" \
  push --force-with-lease origin "HEAD:refs/heads/${branch}"

export GH_TOKEN="${GITOPS_TOKEN}"
existing="$(gh pr list --repo "${GITOPS_REPO}" --head "${branch}" --json number --jq '.[0].number')"
if [[ -n "${existing}" && "${existing}" != "null" ]]; then
  echo "PR #${existing} sudah ada untuk ${branch}"
  exit 0
fi

gh pr create \
  --repo "${GITOPS_REPO}" \
  --base "${base}" \
  --head "${branch}" \
  --title "Promote secure-pipeline-demo ${SOURCE_SHA:0:7}" \
  --body "$(cat <<EOF
## Promosi

- Image: \`${IMAGE}@${DIGEST}\`
- Commit sumber: \`${SOURCE_SHA}\`
- Workflow: ${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-SecurePipeline}/actions/runs/${GITHUB_RUN_ID:-manual}

Digest ini sudah melewati gate CVE, policy Kubernetes, dan pembuatan SBOM. Argo CD baru menyinkronkan setelah PR ini digabung.
EOF
)"
