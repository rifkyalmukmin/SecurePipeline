#!/usr/bin/env bash
set -euo pipefail

export SYFT_CHECK_FOR_APP_UPDATE=false

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
mkdir -p reports

conftest verify --policy policy/kubernetes
conftest verify --policy policy/trivy
scripts/check-k8s-policy.sh
scripts/publish-image.sh --self-test
python3 scripts/test_render_gitops.py
python3 tests/test_app.py

syft dir:app --source-name secure-pipeline-demo --source-version local -o spdx-json=reports/sbom-source.spdx.json

rc=0
trivy fs --config trivy-fs.yaml --format json --output reports/trivy-fs.json --quiet . || rc=$?
trivy config --config trivy-misconfig.yaml --format json --output reports/trivy-config-k8s.json --quiet k8s || rc=$?
trivy config --config trivy-misconfig.yaml --format json --output reports/trivy-config-app.json --quiet app || rc=$?
python3 scripts/summarize-report.py reports/trivy-fs.json reports/trivy-config-k8s.json reports/trivy-config-app.json || true
if [[ "${rc}" -ne 0 ]]; then
  echo "scan repositori gagal dengan exit ${rc}" >&2
  exit "${rc}"
fi

scripts/expect-blocked-fixture.sh
