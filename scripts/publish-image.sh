#!/usr/bin/env bash
# Push tarball yang sudah di-scan, lalu tandatangani digest dan lampirkan SBOM.
set -euo pipefail

if [[ "$#" -ne 1 ]]; then
  echo "pemakaian: scripts/publish-image.sh <image.tar>" >&2
  exit 1
fi

: "${IMAGE:?IMAGE wajib, contoh ghcr.io/owner/secure-pipeline-demo}"
: "${GITHUB_SHA:?GITHUB_SHA wajib}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
tar_path="$1"
if [[ ! -f "${tar_path}" ]]; then
  tar_path="$(find . -name "$(basename "$1")" -type f -print -quit)"
fi
sbom="$(find . -name sbom.spdx.json -type f -print -quit)"

if [[ ! "${IMAGE}" =~ ^ghcr.io/[a-z0-9._-]+/secure-pipeline-demo$ ]]; then
  echo "IMAGE di luar kontrak: ${IMAGE}" >&2
  exit 1
fi
if [[ -z "${tar_path}" || ! -f "${tar_path}" ]]; then
  echo "tarball image tidak ditemukan" >&2
  exit 1
fi
if [[ -z "${sbom}" || ! -f "${sbom}" ]]; then
  echo "sbom.spdx.json tidak ada. Jalankan scan-image.sh pada tarball yang sama." >&2
  exit 1
fi

docker load -i "${tar_path}"
push_out="$(docker push "${IMAGE}:${GITHUB_SHA}")"
printf '%s\n' "${push_out}"
digest="$(printf '%s\n' "${push_out}" | grep -Eo 'sha256:[a-f0-9]{64}' | tail -1)"
if [[ ! "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
  echo "digest tidak terbaca dari keluaran docker push" >&2
  exit 1
fi

cosign sign --yes "${IMAGE}@${digest}"
cosign attest --yes --predicate "${sbom}" --type spdxjson "${IMAGE}@${digest}"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "digest=${digest}" >> "${GITHUB_OUTPUT}"
fi
echo "signed ${IMAGE}@${digest}"
