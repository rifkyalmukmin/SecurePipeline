# Checklist dan troubleshooting

## Sebelum menyebut proyek ini selesai

- [ ] `make verify` keluar 0 di laptop.
- [ ] `make demo-image` keluar 0, dan log memuat `CVE-2020-14343`.
- [ ] Repo GitHub publik, atau kamu menerima kuota menit repo privat.
- [ ] Branch default `main` atau `master` sudah disebut di workflow. Keduanya diterima job publish.
- [ ] Action tetap di-pin SHA. Dependabot untuk `github-actions` dan Docker di `/app` aktif.
- [ ] Package GHCR bisa ditulis Actions. Job publish punya `packages: write`. Nama image dipaksa huruf kecil.
- [ ] Setelah rilis pertama, `cosign verify` dicek dan subject-nya disalin ke Kyverno, termasuk nama file workflow dan nama branch.
- [ ] `REPLACE_OWNER` di policy Kyverno diganti sebelum policy itu diterapkan.
- [ ] `GITOPS_TOKEN` tidak ada di file. PAT-nya fine-grained, satu repo.
- [ ] Fixture tidak masuk Dependabot dan tidak "diperbaiki" supaya log lebih bersih.
- [ ] Untuk repo publik, workflow kontributor pertama butuh persetujuan.
- [ ] Pi tidak dipasangi pemicu `pull_request`. Variable `ENABLE_SELF_HOSTED` mati bila runner offline.

## Gejala yang sudah terlihat saat menyusun repo ini

**`trivy config` mengatakan multiple targets cannot be specified.**
Trivy 0.76 menolak `trivy config k8s app`. `scripts/scan-repo.sh` memindai `k8s` dan `app` sebagai dua perintah. Jangan digabung lagi.

**Conftest hijau pada JSON yang berisi CVE kritis.**
Namespace bawaan adalah `main`. Policy laporan ada di `package trivy`. Perintah wajib `--namespace trivy`. Tanpa itu, nol aturan diuji dan exit code tetap 0.

**Pengecualian di YAML tidak menekan CVE.**
`--data policy` memetakan `policy/exceptions/exceptions.yaml` ke `data.exceptions`. Isi berkas harus punya kunci `ignore`. `--data` yang menunjuk langsung ke berkas YAML menggabungkan kunci ke akar `data`, dan policy tidak melihatnya.

**Job merah karena peringatan base image.**
Peringatan Conftest untuk CRITICAL tanpa perbaikan tidak menggagalkan proses. Yang menggagalkan adalah baris `FAIL` dan exit code non-nol. Image aplikasi yang di-pin diharapkan tidak memunculkan peringatan itu. Fixture Debian masih boleh.

**`make verify` gagal setelah seseorang menaikkan PyYAML fixture.**
Itu kontrol negatif. Kembalikan `PyYAML==5.3.1`. Jangan melonggarkan `assert-blocking-cve.py`.

**Health check gagal di cluster, lulus di laptop.**
NetworkPolicy hanya membuka ingress dari Pod di namespace yang sama dan egress DNS. Beberapa CNI membutuhkan izin tambahan untuk probe. Image juga `readOnlyRootFilesystem`. Aplikasi ini tidak menulis berkas; `PYTHONDONTWRITEBYTECODE=1` mencegah penulisan `.pyc`. Kalau proses lain butuh menulis, tambah `emptyDir` seperti volume `/tmp` di manifest, jangan mematikan read-only.

**Push GHCR ditolak.**
Cek `packages: write`, nama owner huruf kecil, dan bahwa event-nya push ke branch default, bukan pull request. Package privat pertama kadang perlu visibilitasnya diatur di halaman package.

**Cosign gagal di Rekor atau Fulcio.**
Job publish belum menulis image yang terverifikasi. Ulangi run. Jangan beralih ke kunci jangka panjang hanya karena transparency log sedang gangguan, kecuali kamu siap menyimpan dan merotasi kunci itu.

**Kyverno menolak image yang baru ditandatangani.**
Subject tidak identik. Bandingkan issuer `https://token.actions.githubusercontent.com` dan subject lengkap sampai nama branch. `refs/heads/main` tidak sama dengan `refs/heads/master`.

**Promosi GitOps gagal saat clone.**
Repo tujuan harus sudah punya commit pada branch default. Token butuh akses ke repo itu. `GITHUB_TOKEN` workflow tidak cukup untuk repo lain.

**Artifact publish tidak menemukan SBOM.**
`publish-image.sh` mencari `sbom.spdx.json` dan tarball bila path unduhan bersarang. Kalau keduanya tidak ada, job image tidak mengunggah artifact. Lihat langkah upload, bukan hanya langkah Cosign.

**Runner ARM mengantri selamanya.**
Variable sudah `true`, runner tidak online, atau label bukan `self-hosted`, `linux`, dan `ARM64`. Timeout job tidak membatalkan antrian.

**Database Trivy atau Grype lambat di run pertama.**
Itu unduhan, bukan hang. Run berikut memakai cache Action selama kunci versi tidak berubah.

## Saat menjelaskan kegagalan

Simpan tiga berkas dari artifact, jangan screenshot saja: `trivy-image.json`, `grype.json`, dan log Conftest. Keputusan ada di log Conftest. Dua JSON menjelaskan selisih pemindai.
