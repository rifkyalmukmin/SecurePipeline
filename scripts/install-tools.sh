#!/usr/bin/env bash
# Unduh Conftest, Syft, Grype, dan Trivy dari rilis resmi, lalu cek sha256.
# Checksum mendeteksi unduhan rusak. Checksum dari rilis yang sama tidak melindungi
# dari rilis yang sudah dikompromikan; pin versi dan tinjau bump-nya.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/versions.env"
: "${CONFTEST_VERSION:?versions.env wajib mengisi CONFTEST_VERSION}"
: "${SYFT_VERSION:?versions.env wajib mengisi SYFT_VERSION}"
: "${GRYPE_VERSION:?versions.env wajib mengisi GRYPE_VERSION}"
: "${TRIVY_VERSION:?versions.env wajib mengisi TRIVY_VERSION}"

DEST="${DEST:-${ROOT}/.tools}"
mkdir -p "${DEST}"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}-${ARCH}" in
  Darwin-arm64)
    CONFTEST_ARCHIVE="conftest_${CONFTEST_VERSION}_Darwin_arm64.tar.gz"
    SYFT_ARCHIVE="syft_${SYFT_VERSION}_darwin_arm64.tar.gz"
    GRYPE_ARCHIVE="grype_${GRYPE_VERSION}_darwin_arm64.tar.gz"
    TRIVY_ARCHIVE="trivy_${TRIVY_VERSION}_macOS-ARM64.tar.gz"
    ;;
  Darwin-x86_64)
    CONFTEST_ARCHIVE="conftest_${CONFTEST_VERSION}_Darwin_x86_64.tar.gz"
    SYFT_ARCHIVE="syft_${SYFT_VERSION}_darwin_amd64.tar.gz"
    GRYPE_ARCHIVE="grype_${GRYPE_VERSION}_darwin_amd64.tar.gz"
    TRIVY_ARCHIVE="trivy_${TRIVY_VERSION}_macOS-64bit.tar.gz"
    ;;
  Linux-x86_64)
    CONFTEST_ARCHIVE="conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz"
    SYFT_ARCHIVE="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
    GRYPE_ARCHIVE="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"
    TRIVY_ARCHIVE="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
    ;;
  Linux-aarch64 | Linux-arm64)
    CONFTEST_ARCHIVE="conftest_${CONFTEST_VERSION}_Linux_arm64.tar.gz"
    SYFT_ARCHIVE="syft_${SYFT_VERSION}_linux_arm64.tar.gz"
    GRYPE_ARCHIVE="grype_${GRYPE_VERSION}_linux_arm64.tar.gz"
    TRIVY_ARCHIVE="trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz"
    ;;
  *)
    echo "sistem tidak didukung: ${OS}-${ARCH}" >&2
    exit 1
    ;;
esac

verify_checksum() {
  local file="$1"
  local sums="$2"
  local expected actual
  expected="$(awk -v target="${file}" '$2 == target { print $1 }' "${sums}")"
  if [[ -z "${expected}" ]]; then
    echo "entri checksum tidak ada untuk ${file}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${file}" | awk '{ print $1 }')"
  else
    actual="$(shasum -a 256 "${file}" | awk '{ print $1 }')"
  fi
  if [[ "${expected}" != "${actual}" ]]; then
    echo "checksum tidak cocok untuk ${file}" >&2
    exit 1
  fi
}

has_version() {
  local binary="$1"
  local version="$2"
  [[ -x "${DEST}/${binary}" ]] || return 1
  "${DEST}/${binary}" --version 2>&1 | grep -q "${version}"
}

install_archive() {
  local binary="$1"
  local version="$2"
  local archive="$3"
  local archive_url="$4"
  local checksum_url="$5"
  if has_version "${binary}" "${version}"; then
    echo "${binary} ${version} sudah ada"
    return 0
  fi
  local work
  work="$(mktemp -d)"
  (
    cd "${work}"
    curl -fsSL --retry 5 --retry-delay 2 -o "${archive}" "${archive_url}"
    curl -fsSL --retry 5 --retry-delay 2 -o checksums.txt "${checksum_url}"
    verify_checksum "${archive}" checksums.txt
    tar -xzf "${archive}" "${binary}"
  )
  install -m 0755 "${work}/${binary}" "${DEST}/${binary}"
  rm -rf "${work}"
  echo "terpasang ${binary} ${version}"
}

want() {
  local tool="$1"
  if [[ "$#" -eq 1 ]]; then
    return 0
  fi
  local item
  for item in "${@:2}"; do
    if [[ "${item}" == "${tool}" ]]; then
      return 0
    fi
  done
  return 1
}

requested=("$@")
if [[ "${#requested[@]}" -eq 0 ]]; then
  requested=(conftest syft grype trivy)
fi

if want conftest "${requested[@]}"; then
  install_archive conftest "${CONFTEST_VERSION}" "${CONFTEST_ARCHIVE}" \
    "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/${CONFTEST_ARCHIVE}" \
    "https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/checksums.txt"
fi

if want syft "${requested[@]}"; then
  install_archive syft "${SYFT_VERSION}" "${SYFT_ARCHIVE}" \
    "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${SYFT_ARCHIVE}" \
    "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_checksums.txt"
fi

if want grype "${requested[@]}"; then
  install_archive grype "${GRYPE_VERSION}" "${GRYPE_ARCHIVE}" \
    "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/${GRYPE_ARCHIVE}" \
    "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_checksums.txt"
fi

if want trivy "${requested[@]}"; then
  install_archive trivy "${TRIVY_VERSION}" "${TRIVY_ARCHIVE}" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TRIVY_ARCHIVE}" \
    "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt"
fi
