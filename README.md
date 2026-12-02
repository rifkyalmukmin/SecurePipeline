# SecurePipeline

Pipeline yang menolak artefak berbahaya sebelum artefak itu punya kesempatan masuk ke GitOps. Scanner mengumpulkan sinyal. Policy yang berversi di git yang memutuskan lulus atau gagal.

Aplikasi di `app/` hanya sebuah endpoint kesehatan. Subjek latihannya adalah pipeline-nya: vulnerability, SBOM, policy-as-code, dan promosi digest yang sudah ditandatangani.

## Masalah

Pemeriksaan keamanan yang dijalankan manual, atau yang baru jalan setelah deploy, memberi celah yang sudah cukup untuk sebuah image rentan hidup di production. Tag `:latest` membuat byte yang di-scan berbeda dari byte yang dijalankan. Tanpa SBOM, pertanyaan "apakah kita kena CVE ini?" tidak bisa dijawab dari artefak yang benar-benar terpasang.

## Keputusan yang terlihat di interview

- Trivy menulis JSON dan tidak memegang keputusan rilis. `policy/trivy/gate.rego` yang menggagalkan job.
- Yang diblokir adalah **CRITICAL yang sudah punya versi perbaikan**, tanpa pengecualian yang masih berlaku. HIGH dicatat. CRITICAL yang belum ada perbaikannya menjadi peringatan, karena tidak ada versi yang bisa dinaikkan hari itu.
- Pengecualian punya `id`, `expires` (maksimal 90 hari), `reason`, dan `owner`. Yang kedaluwarsa menolak lagi. Lihat `policy/exceptions/exceptions.yaml`.
- Yang di-scan adalah **tarball OCI yang sama** dengan yang di-push. Publish hanya jalan setelah gate lulus, dan hanya dari push ke `main` atau `master`.
- SBOM yang di-attest adalah SBOM **image** (Syft SPDX), karena itulah yang memuat paket OS. SBOM direktori `app/` hanya memperlihatkan source.
- Grype membaca SBOM yang sama sebagai opini kedua. Grype tidak menggagalkan job. Dua database yang tidak setuju tidak boleh menghasilkan dua keputusan.
- Fixture di `fixtures/` harus terus ditolak. Kalau seseorang "memperbaiki" PyYAML 5.3.1, `scripts/expect-blocked-fixture.sh` gagal.
- Action pihak ketiga di-pin ke commit SHA. Biner Trivy, Syft, Grype, dan Conftest diunduh dari rilis resmi dan dicek sha256.
- Runner self-hosted tidak pernah memasang pemicu `pull_request`.

## Arsitektur

```mermaid
flowchart LR
  pr[Pull request] --> static[Policy dan secret]
  pr --> build[Build tarball OCI]
  static --> repoScan[Trivy filesystem dan misconfig]
  static --> rego[Conftest manifest]
  static --> neg[Kontrol negatif fixture]
  build --> trivy[Trivy image JSON]
  trivy --> sbom[Syft SBOM image]
  sbom --> grype[Grype opini kedua]
  trivy --> gate{CRITICAL dengan perbaikan?}
  gate -->|ada, tanpa exception berlaku| stop[Job gagal, tidak publish]
  gate -->|tidak ada| push[Push GHCR by digest]
  push --> sign[Cosign sign dan attest SBOM]
  sign --> gitops[PR digest ke repo GitOps]
  gitops --> cluster[Argo CD lalu Kyverno verify]
```

Urutan yang dijaga: build, scan, SBOM, policy, baru deploy. Policy membaca hasil scan, jadi SBOM dan keputusan CVE sama-sama menempel pada digest yang sama.

## Alat

| Alat | Peran | Alasan |
| --- | --- | --- |
| Trivy 0.76.2 | CVE image dan filesystem, secret, misconfig Dockerfile/Kubernetes | Satu biner, output JSON, cukup untuk sinyal |
| Syft 1.57.2 | SBOM SPDX dan CycloneDX dari image | Memisahkan inventaris dari pemindai CVE |
| Grype 0.122.1 | CVE dari SBOM yang sudah dibuat | Opini kedua tanpa menjadi gate kedua |
| Conftest 0.71.1 | Policy Rego untuk manifest dan laporan Trivy | Aturan organisasi bisa di-review seperti kode |
| Cosign 3.1.5 | Tanda tangan keyless dan attestation SPDX | Verifikasi di cluster tanpa menyimpan private key |
| GitHub Actions | Orkestrasi, artifact, OIDC | Free tier untuk repo publik; runner self-hosted opsional |

Detail ada di [docs/03-tools-dan-maturitas.md](docs/03-tools-dan-maturitas.md).

## Cara menjalankan

Butuh bash, curl, Python 3, dan `make`. Docker hanya untuk `make demo-image` dan untuk membangun image lokal.

```bash
make verify
```

Perintah itu memasang tool ke `.tools/` (sha256 dicek), menjalankan unit test policy, menolak manifest berbahaya, memindai repo, dan memastikan fixture PyYAML masih diblokir.

```bash
make demo-image
```

Membangun image dengan PyYAML 5.3.1 di atas base image yang sama, lalu memastikan policy **gagal**. Job CI tetap hijau karena yang diuji adalah "apakah gate menutup".

Di GitHub, workflow `Secure Pipeline` berjalan pada pull request dan pada push ke `main` atau `master`. Workflow `Demo image gate` hanya `workflow_dispatch`. Workflow ARM hanya `workflow_dispatch` dan hanya jika variable repository `ENABLE_SELF_HOSTED` bernilai `true`.

## Yang terukur pada 25 November 2026

Trivy 0.76.2, Grype 0.122.1, image `python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` ditambah `app.py`. Angka mengikuti database CVE dan akan berubah. Aturannya tidak.

| Pemeriksaan | Hasil |
| --- | --- |
| Trivy pada image aplikasi | 2 CRITICAL tanpa perbaikan, 100 HIGH tanpa perbaikan, 0 CRITICAL dengan perbaikan |
| Conftest pada laporan itu | 2 peringatan, 0 penolakan, exit 0 |
| Grype pada SBOM image yang sama | 3 kecocokan critical (2 CVE), tidak menggagalkan job |
| SBOM SPDX image | 114 paket |
| `GET /healthz` pada container `--read-only` | `ok` |
| Image dengan PyYAML 5.3.1 | ditolak karena CVE-2020-14343, perbaikan di 5.4 |
| Manifest `fixtures/vulnerable-k8s` | 18 aturan menolak, termasuk `privileged` dan `hostPath` |
| Chainguard Python digest `f522a16f…` | 0 temuan HIGH/CRITICAL pada pemindaian yang sama |

Dua CRITICAL di image Debian:

- **CVE-2025-7458** pada `libsqlite3-0` 3.40.1. Integer overflow di SQLite bila penyerang bisa menjalankan SQL. Aplikasi ini tidak membuka database. Belum ada `FixedVersion` di laporan, jadi gate memberi peringatan.
- **CVE-2023-45853** pada `zlib1g`. Overflow ada di MiniZip (`zipOpenNewFileInZip4_64`), dan catatan upstream menyatakan MiniZip bukan bagian zlib yang didukung. Tidak ada versi perbaikan di laporan. Proses Python ini tidak memanggil MiniZip.

Grype pada saat yang sama menandai **CVE-2026-5450** (glibc, `wont-fix`) sebagai critical dan tidak menaruh CVE-2023-45853 di keranjang yang sama. Itulah sebabnya hanya ada satu gate.

## Tahap kematangan

1. **MVP.** `make verify` memindai filesystem dan manifest, gagal pada CRITICAL yang ada perbaikannya.
2. **Terlihat.** Job summary dan artifact JSON/SBOM 14 hari. Tidak bergantung pada GitHub Advanced Security.
3. **Policy.** Conftest memiliki keputusan, lengkap dengan pengecualian yang kedaluwarsa.
4. **SBOM image.** Syft pada tarball, SPDX untuk attest, CycloneDX sebagai salinan kedua.
5. **Deploy gate.** Push GHCR, Cosign keyless, attestation SPDX, lalu PR digest ke repo GitOps.
6. **Admission.** Kyverno di [gitops/kyverno-clusterpolicy.yaml](gitops/kyverno-clusterpolicy.yaml) menolak Pod yang image-nya tidak ditandatangani workflow ini.
7. **Operasi.** Opini Grype, kontrol negatif, runner ARM terpisah, Dependabot untuk Action dan Dockerfile.

## Integrasi GitOps

Repo ini tidak menerapkan ke cluster. Ia hanya mengeluarkan digest yang sudah lulus.

1. Set repository variable `GITOPS_REPO` ke `owner/GitOpsFlow`.
2. Set secret `GITOPS_TOKEN` berupa fine-grained PAT: Contents baca/tulis dan Pull requests tulis, hanya pada repo GitOps itu.
3. Push ke branch default. Job `Sign and promote` membuka PR yang menulis `apps/secure-pipeline/` di repo GitOps.
4. Argo CD mengikuti branch default repo GitOps, bukan tag mengambang.
5. Di cluster, terapkan policy Kyverno setelah mengganti `REPLACE_OWNER` dan menyesuaikan `refs/heads/main` bila branch penandatangan adalah `master`.

Subject tanda tangan keyless GitHub Actions berbentuk:

`https://github.com/OWNER/SecurePipeline/.github/workflows/ci.yml@refs/heads/BRANCH`

Cocokkan string itu dengan keluaran `cosign verify` pada rilis pertama. Salah satu karakter yang beda membuat admission menolak image yang sah.

Kontrak dan latihan demo ada di [docs/05-demo-dan-gitops.md](docs/05-demo-dan-gitops.md).

## Peta repositori

| Path | Isi |
| --- | --- |
| `.github/workflows/ci.yml` | Gate statis, build, scan, tanda tangan, promosi |
| `policy/kubernetes/` | Aturan manifest dan unit test-nya |
| `policy/trivy/` | Gate CVE dan unit test-nya |
| `policy/exceptions/exceptions.yaml` | Daftar pengecualian yang diaudit |
| `k8s/` | Manifest sumber. Deployment memakai digest contoh dan policy menolaknya sampai promosi mengganti image |
| `fixtures/` | PyYAML rentan dan Deployment berbahaya |
| `scripts/install-tools.sh` | Unduh rilis dan cek sha256 |
| `scripts/scan-repo.sh` | Jalur yang sama dengan job statis |
| `scripts/scan-image.sh` | Jalur yang sama dengan job image |
| `app/` | Proses yang di-scan |

## Dokumentasi

1. [Analisis risiko](docs/01-analisis-risiko.md)
2. [Arsitektur](docs/02-arsitektur.md)
3. [Alat dan tahap kematangan](docs/03-tools-dan-maturitas.md)
4. [GitHub Actions dan Raspberry Pi](docs/04-github-actions.md)
5. [Demo dan GitOps](docs/05-demo-dan-gitops.md)
6. [Keamanan pipeline, false positive, biaya](docs/06-keamanan-biaya.md)
7. [Interview](docs/07-interview.md)
8. [Checklist dan troubleshooting](docs/08-checklist.md)
# SecurePipeline
