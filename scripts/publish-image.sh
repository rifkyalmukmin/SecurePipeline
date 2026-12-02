#!/usr/bin/env bash
# Push tarball yang sudah di-scan, lalu tandatangani digest dan lampirkan SBOM.
# Digest hanya diambil dari baris "digest:" milik docker push, bukan dari sha256 lain di log.
set -euo pipefail

# Cetak satu digest, atau gagal bila baris digest tidak tepat satu.
parse_push_digest() {
  local push_out="$1"
  local lines count line digest
  lines="$(printf '%s\n' "${push_out}" | grep -E 'digest:[[:space:]]*sha256:[a-f0-9]{64}' || true)"
  if [[ -z "${lines}" ]]; then
    echo "keluaran docker push tidak memuat baris digest" >&2
    return 1
  fi
  count="$(printf '%s\n' "${lines}" | grep -c . || true)"
  if [[ "${count}" -ne 1 ]]; then
    echo "keluaran docker push memuat ${count} baris digest, diharapkan satu" >&2
    return 1
  fi
  line="${lines}"
  if [[ ! "${line}" =~ digest:[[:space:]]*(sha256:[a-f0-9]{64}) ]]; then
    echo "digest tidak terbaca dari baris digest" >&2
    return 1
  fi
  digest="${BASH_REMATCH[1]}"
  if [[ ! "${digest}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "digest tidak valid: ${digest}" >&2
    return 1
  fi
  printf '%s\n' "${digest}"
}

self_test() {
  local got
  got="$(parse_push_digest "$(printf '%s\n' \
    'The push refers to repository [ghcr.io/acme/secure-pipeline-demo]' \
    'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef: Pushed' \
    'deadbeef: digest: sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb size: 1234')")"
  if [[ "${got}" != "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ]]; then
    echo "parser memilih digest yang salah: ${got}" >&2
    return 1
  fi

  # sha256 setelah baris digest tidak boleh menang. Itulah kegagalan tail -1.
  got="$(parse_push_digest "$(printf '%s\n' \
    'main: digest: sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc size: 10' \
    'warning includes sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd')")"
  if [[ "${got}" != "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" ]]; then
    echo "parser mengambil sha256 terakhir, bukan baris digest: ${got}" >&2
    return 1
  fi

  if parse_push_digest "$(printf '%s\n' 'only sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee')" >/dev/null; then
    echo "parser menerima keluaran tanpa baris digest" >&2
    return 1
  fi

  if parse_push_digest "$(printf '%s\n' \
    'a: digest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa size: 1' \
    'b: digest: sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff size: 1')" >/dev/null; then
    echo "parser menerima dua baris digest" >&2
    return 1
  fi

  echo "parse digest self-test lulus"
}

if [[ "${1:-}" == "--self-test" ]]; then
  self_test
  exit 0
fi

if [[ "$#" -ne 1 ]]; then
  echo "pemakaian: scripts/publish-image.sh <image.tar>" >&2
  exit 1
fi

: "${IMAGE:?IMAGE wajib, contoh ghcr.io/owner/secure-pipeline-demo}"
: "${GITHUB_SHA:?GITHUB_SHA wajib}"
: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY wajib untuk cosign verify}"
: "${GITHUB_REF:?GITHUB_REF wajib untuk cosign verify}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
mkdir -p reports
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
push_out="$(docker push "${IMAGE}:${GITHUB_SHA}" 2>&1)"
printf '%s\n' "${push_out}"
digest="$(parse_push_digest "${push_out}")"

# Identitas ini sama dengan subject yang diminta policy Kyverno.
issuer="https://token.actions.githubusercontent.com"
identity="https://github.com/${GITHUB_REPOSITORY}/.github/workflows/ci.yml@${GITHUB_REF}"

cosign sign --yes "${IMAGE}@${digest}"
cosign attest --yes --predicate "${sbom}" --type spdxjson "${IMAGE}@${digest}"

echo "cosign verify ${identity}"
cosign verify \
  --certificate-identity "${identity}" \
  --certificate-oidc-issuer "${issuer}" \
  "${IMAGE}@${digest}" > reports/cosign-verify.txt
cosign verify-attestation \
  --type spdxjson \
  --certificate-identity "${identity}" \
  --certificate-oidc-issuer "${issuer}" \
  "${IMAGE}@${digest}" > reports/cosign-attestation.txt

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "digest=${digest}" >> "${GITHUB_OUTPUT}"
fi
echo "signed and verified ${IMAGE}@${digest}"
