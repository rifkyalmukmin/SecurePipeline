#!/usr/bin/env bash
# Bangun image fixture dan pastikan policy CVE menolaknya.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
mkdir -p reports

docker build -t secure-pipeline-demo:vulnerable fixtures/vulnerable-app
docker save secure-pipeline-demo:vulnerable -o reports/vulnerable-image.tar

trivy image \
  --config trivy-image.yaml \
  --input reports/vulnerable-image.tar \
  --format json \
  --output reports/fixture-image-trivy.json \
  --quiet

set +e
gate_out="$(conftest test reports/fixture-image-trivy.json --policy policy/trivy --namespace trivy --data policy --no-color 2>&1)"
gate_status=$?
set -e
printf '%s\n' "${gate_out}"
if [[ "${gate_status}" -eq 0 ]]; then
  echo "image rentan lolos gate CVE" >&2
  exit 1
fi
python3 scripts/assert-blocking-cve.py reports/fixture-image-trivy.json
echo "demo image lulus: pipeline menolak image yang membawa PyYAML rentan"
