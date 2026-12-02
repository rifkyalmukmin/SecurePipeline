#!/usr/bin/env bash
# Scan tarball OCI yang sama dengan artefak yang akan di-push.
# Trivy hanya menulis laporan. Conftest yang menggagalkan proses.
set -euo pipefail

export SYFT_CHECK_FOR_APP_UPDATE=false
export GRYPE_CHECK_FOR_APP_UPDATE=false

if [[ "$#" -ne 1 ]]; then
  echo "pemakaian: scripts/scan-image.sh <image.tar>" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
tar_path="$1"
if [[ ! -f "${tar_path}" ]]; then
  echo "tarball tidak ada: ${tar_path}" >&2
  exit 1
fi
mkdir -p reports

trivy image \
  --config trivy-image.yaml \
  --input "${tar_path}" \
  --format json \
  --output reports/trivy-image.json \
  --quiet

version="${GITHUB_SHA:-local}"
syft "docker-archive:${tar_path}" \
  --source-name secure-pipeline-demo \
  --source-version "${version}" \
  -o spdx-json=reports/sbom.spdx.json \
  -o cyclonedx-json=reports/sbom.cdx.json

grype "sbom:reports/sbom.spdx.json" -o json > reports/grype.json

python3 scripts/summarize-report.py reports/trivy-image.json reports/grype.json

conftest test reports/trivy-image.json \
  --policy policy/trivy \
  --namespace trivy \
  --data policy
