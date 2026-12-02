#!/usr/bin/env bash
# Manifest di k8s/deployment.yaml sengaja memakai digest contoh dan harus ditolak.
# Salinan dengan digest berbentuk rilis harus lulus, bersama Service dan NetworkPolicy.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

set +e
raw_out="$(conftest test k8s/deployment.yaml --policy policy/kubernetes --no-color 2>&1)"
raw_status=$?
set -e
printf '%s\n' "${raw_out}"
if [[ "${raw_status}" -eq 0 ]]; then
  echo "deployment sumber lolos padahal image-nya masih contoh" >&2
  exit 1
fi
if ! printf '%s\n' "${raw_out}" | grep -q "digest contoh"; then
  echo "penolakan digest contoh tidak muncul" >&2
  exit 1
fi

conftest test k8s/service.yaml k8s/networkpolicy.yaml --policy policy/kubernetes

rendered="$(mktemp -d)"
trap 'rm -rf "${rendered}"' EXIT
cp k8s/deployment.yaml "${rendered}/deployment.yaml"
python3 - "${rendered}/deployment.yaml" << 'PY'
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
text = path.read_text(encoding="utf-8")
updated, count = re.subn(
    r"(?m)^(\s*)image:\s*\S+",
    lambda match: f"{match.group(1)}image: ghcr.io/acme/secure-pipeline-demo@{digest}",
    text,
)
if count < 1:
    raise SystemExit("baris image pada deployment.yaml tidak ditemukan")
path.write_text(updated, encoding="utf-8")
PY

conftest test "${rendered}/deployment.yaml" --policy policy/kubernetes
echo "policy Kubernetes: digest contoh ditolak, manifest yang sudah diganti lulus"
