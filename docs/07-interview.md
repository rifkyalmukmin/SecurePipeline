# Interview

Angka di bawah ini terikat pada pemindaian 25 November 2026. Kalau ditanya bulan depan, katakan bahwa database berubah dan tunjukkan laporan artifact, jangan mengulang angka lama seolah tetap benar.

## Enam puluh detik

"SecurePipeline menahan artefak sebelum GitOps melihatnya. Trivy dan Grype mengumpulkan temuan. Yang menggagalkan build adalah policy Conftest: CVE critical yang sudah punya versi perbaikan, tanpa pengecualian yang masih berlaku maksimal 90 hari. Image yang di-push adalah tarball yang baru saja di-scan, lalu ditandatangani Cosign beserta SBOM SPDX-nya. Di cluster, Kyverno hanya menerima tanda tangan dari workflow itu. Saya sengaja menyimpan fixture PyYAML 5.3.1 di atas Debian. CI hijau hanya bila fixture itu tetap ditolak. Aplikasi yang diterbitkan memakai digest Wolfi, karena base Debian sebelumnya memuat dua critical tanpa perbaikan dan tidak ada versi yang bisa dinaikkan. Policy tetap memperingatkan CRITICAL tanpa FixedVersion, tidak memblokir. Grype tidak menjadi gate kedua, supaya build tidak berkedip."

## Tiga menit, bila mereka mempersilakan

Tambahkan urutan kepercayaan. Pull request boleh memindai dan menolak. Hanya push branch default yang boleh mendorong GHCR dan meminta OIDC. Repo GitOps hanya menerima digest lewat pull request, dan Argo CD tidak mengikuti tag. Runner ARM, bila dipakai, tidak mendengarkan `pull_request`, karena runner self-hosted plus kode fork adalah eksekusi di mesin sendiri.

Lalu satu contoh perbaikan. Image sehat lulus dengan dua peringatan. Image yang sama ditambah PyYAML 5.3.1 ditolak pada CVE-2020-14343 karena 5.4 sudah ada. Menghapus pin itu mengembalikan build hijau tanpa mengubah ambang policy.

## Pertanyaan yang biasanya menyusul

**Kenapa tidak cukup `trivy --exit-code 1`?**
Exit code Trivy tidak punya masa berlaku pengecualian, tidak memaksa alasan, dan tercampur dengan temuan yang belum ada perbaikannya. Policy-nya bisa dites dengan `conftest verify` tanpa Docker.

**Kenapa SBOM tidak dibuat Trivy saja?**
Bisa, tetapi lalu inventaris dan pemindai satu alat. Syft menghasilkan SPDX yang Cosign attest sebagai `https://spdx.dev/Document`. Bulan depan Grype atau Trivy bisa membaca berkas yang sama.

**Apa bedanya SBOM source dan SBOM image?**
Source `app/` tidak memuat paket distribusi. Image memuatnya. Attestation memakai SBOM image karena itulah yang berjalan.

**Bagaimana kalau false positive hari Jumat?**
PR ke `policy/exceptions/exceptions.yaml` dengan CVE, alasan, pemilik, dan tanggal di bawah 90 hari. Tes menolak pengecualian tanpa tanggal dan yang terlalu panjang. JSON asli tetap di artifact. Senin paginya utang itu masih kelihatan.

**Bagaimana kalau dua scanner tidak setuju?**
Itu sudah terjadi pada image Debian sebelum pindah ke Wolfi. Trivy menandai CVE-2023-45853 critical. Grype menandai CVE-2026-5450 critical `wont-fix` dan tidak menaruh zlib di keranjang yang sama. Keputusannya satu: policy di atas JSON Trivy. Selisihnya ada di artifact Grype untuk ditriase, bukan untuk menggagalkan build kedua kali.

**Bagaimana image tidak tertukar setelah scan?**
Build sekali ke tarball, scan tarball, unggah tarball, push tarball itu, tanda tangani digest yang dicetak registry.

**Kenapa self-hosted berbahaya?**
Workflow `pull_request` pada runner sendiri menjalankan kode orang lain di Pi, dengan akses ke daemon Docker dan berkas di home runner. Workflow ARM di repo ini hanya `workflow_dispatch`, dan hanya setelah variable dihidupkan.

**Apa yang tidak pipeline ini tangkap?**
Backdoor yang belum punya CVE. CVE di paket yang tidak pernah dieksekusi tetap muncul, dan reachability tidak dibuktikan secara otomatis. Dua arsitektur menghasilkan dua digest; yang ditandatangani job publish adalah yang dibangun runner GitHub, bukan yang dibangun Pi.
