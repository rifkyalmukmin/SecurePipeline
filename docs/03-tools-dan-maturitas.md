# Alat dan tahap kematangan

Versi yang di-pin ada di `scripts/install-tools.sh` dan di komentar workflow. Menaikkan versi adalah perubahan yang di-review, sama seperti menaikkan dependency aplikasi.

## Mengapa rangkaian ini

**Trivy** menutup tiga pertanyaan dengan satu biner: CVE filesystem, CVE image, secret, dan misconfig Dockerfile serta Kubernetes. Ia bukan policy organisasi. Severity bawaan Trivy tidak tahu bahwa tim ini hanya ingin memblokir CRITICAL yang bisa diperbaiki, dan tidak tahu masa berlaku sebuah pengecualian.

**Syft** membuat SBOM tanpa sekaligus menjadi pemindai. Inventaris bisa disimpan, di-attest, dan dipindai ulang bulan depan dengan database CVE yang baru tanpa membangun ulang image.

**Grype** membaca SBOM itu. Pada image demo tanggal 25 November 2026, Grype melaporkan CVE-2026-5450 sebagai critical `wont-fix`, sementara Trivy tidak menaruh CVE itu di HIGH atau CRITICAL. Grype juga tidak mengelompokkan CVE-2023-45853 seperti Trivy. Kalau keduanya menggagalkan build, pipeline berkedip setiap kali salah satu database berubah. Grype tetap diunduh dan laporannya diarsipkan supaya ketidaksepakatan itu kelihatan.

**Conftest** menjalankan Rego yang sama di laptop dan di runner. `conftest verify` mengunci perilaku: pengecualian 90 hari, pengecualian tanpa `expires`, manifest `privileged`, dan laporan bersih. Perubahan policy yang menjatuhkan tes ini tidak lolos job statis.

**Cosign** keyless memakai OIDC GitHub Actions. Tidak ada private key di secret. Predicate attestation untuk `--type spdxjson` adalah `https://spdx.dev/Document`, dan policy Kyverno meminta tipe itu.

**Action GitHub** yang tetap dipakai adalah yang sulit diganti dengan baik: checkout, cache database, buildx, login GHCR, upload/download artifact, dan installer Cosign. Semuanya di-pin ke commit. Biner pemindai tidak diambil dari Action pihak ketiga; skrip rilis yang dicek sha256 lebih mudah diaudit.

## Checksum bukan tanda tangan rilis

`install-tools.sh` menolak arsip yang hash-nya tidak ada di `checksums.txt` rilis yang sama. Itu menangkap unduhan terpotong. Itu tidak menangkap rilis yang penyerangnya terbitkan bersama checksum baru. Pin versi dan review diff Dependabot adalah kontrol tambahannya. Langkah berikutnya yang layak disebut di interview adalah verifikasi tanda tangan rilis Sigstore, bila proyek upstream menerbitkannya.

## Tahap

Jangan menghidupkan semua tahap pada minggu pertama. Tiap tahap punya bukti yang bisa ditunjukkan.

| Tahap | Bukti di repo ini | Belum wajib untuk demo lokal |
| --- | --- | --- |
| 1. Scan dasar | `make verify`, Trivy filesystem, misconfig HIGH/CRITICAL | Registry |
| 2. Laporan | Job summary, artifact JSON | GitHub code scanning |
| 3. Policy gate | `policy/trivy`, `policy/kubernetes`, unit test | — |
| 4. SBOM | SPDX image dan source, CycloneDX image | — |
| 5. Deploy gate | Job publish, Cosign, PR GitOps | Secret `GITOPS_TOKEN` |
| 6. Admission | `gitops/kyverno-clusterpolicy.yaml` | Cluster |
| 7. Operasi | Grype, fixture, workflow ARM, Dependabot | Raspberry Pi |

Code scanning SARIF tidak dipakai. Di repo privat, unggahan SARIF ke code scanning meminta GitHub Advanced Security. Artifact JSON memberi bukti yang sama untuk portofolio tanpa biaya itu.

## Menaikkan ketatnya gate

Urutan yang aman: perbaiki CRITICAL yang ada versinya, baru pertimbangkan HIGH dengan perbaikan, baru kurangi CRITICAL yang belum ada versinya dengan mengganti base image. Melompat ke "gagal pada semua HIGH" di image Debian ini akan memblokir 100 temuan tanpa versi perbaikan dan mengajari tim untuk menambah pengecualian massal.

Penggantian base image adalah kontrol yang terukur. Digest Chainguard Python `sha256:f522a16f34c8aa60f831e6476e396ef3951830a1b9059d19bc531a544d0f1579` pada tanggal yang sama tidak punya temuan HIGH atau CRITICAL di Trivy 0.76.2. Image demo tetap Debian karena endpoint-nya sudah dijalankan dengan root filesystem read-only dan mengembalikan `ok`. Pindah ke base yang lebih kecil adalah PR berikutnya, dengan digest baru dan ulang tes health.
