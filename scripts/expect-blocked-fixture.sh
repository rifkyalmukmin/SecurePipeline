#!/usr/bin/env bash
# Fixture harus ditolak. Job ini gagal jika fixture tiba-tiba lolos.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
mkdir -p reports

set +e
policy_out="$(conftest test fixtures/vulnerable-k8s --policy policy/kubernetes --no-color 2>&1)"
policy_status=$?
set -e
printf '%s\n' "${policy_out}"
if [[ "${policy_status}" -eq 0 ]]; then
  echo "manifest rentan lolos policy Kubernetes" >&2
  exit 1
fi
if ! printf '%s\n' "${policy_out}" | grep -q "privileged"; then
  echo "penolakan privileged tidak muncul (status ${policy_status})" >&2
  exit 1
fi

set +e
trivy fs \
  --config fixtures/trivy-fs.yaml \
  --format json \
  --output reports/fixture-trivy.json \
  --quiet \
  fixtures/vulnerable-app
trivy_status=$?
set -e
if [[ "${trivy_status}" -ne 1 ]]; then
  echo "Trivy pada fixture seharusnya exit 1, dapat ${trivy_status}" >&2
  exit 1
fi
python3 scripts/assert-blocking-cve.py reports/fixture-trivy.json
echo "kontrol negatif lulus: fixture CVE dan manifest berbahaya ditolak"
