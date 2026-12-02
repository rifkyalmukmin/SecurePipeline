# Keamanan pipeline, false positive, biaya

## Pipeline yang mengamankan supply chain juga sebuah supply chain

Action di-pin ke commit karena tag Action bisa dipindah. Biner diunduh dari rilis GitHub dan hash-nya dibandingkan dengan berkas checksum rilis yang sama. Checksum itu tidak membuktikan penerbit. Ia membuktikan isi arsip tidak berubah di jalan. Kenaikan versi tetap lewat diff.

Job publish adalah satu-satunya yang boleh meminta token OIDC dan menulis package. Cosign keyless tidak menyimpan kunci. Identitas yang diverifikasi cluster adalah workflow file ditambah branch, jadi mengganti nama `ci.yml` tanpa mengubah Kyverno akan menolak image yang baru ditandatangani.

Secret tidak masuk log skrip promosi. Skrip menolak `set -x` tidak dengan cara tersembunyi: ia memang tidak mengaktifkannya, dan URL clone tidak menyematkan token. Token tetap bisa terlihat di daftar proses host selama perintah berjalan. Runner bersama yang tidak dipercaya tidak boleh memegang `GITOPS_TOKEN`.

SBOM memuat nama paket. Artifact workflow mengikuti izin repo. Jangan mengubah artifact menjadi publik pada repo privat hanya untuk memamerkan laporan.

## False positive dan temuan yang belum bisa diperbaiki

Ada satu jalur penekanan: `policy/exceptions/exceptions.yaml`. `.trivyignore` sengaja tidak dipakai untuk gate, karena Trivy pada image keluar 0 dan Conftest membaca JSON mentah. Menulis CVE ke `.trivyignore` tidak menghentikan penolakan, dan sebaliknya tidak diperlukan untuk menyembunyikan temuan dari policy.

Pengecualian yang diterima:

- `id` sama dengan CVE yang mau dikecualikan
- `expires` dalam 90 hari ke depan, format RFC3339
- `reason` minimal 20 karakter
- `owner` terisi

Unit test menutup empat penyalahgunaan: tanpa tanggal, tanggal lewat, tanggal tahun 2099, dan pengecualian yang masih berlaku. CVE yang dikecualikan tetap terlihat di JSON artifact. Yang berubah hanya keputusan gagal/lulus.

CRITICAL tanpa `FixedVersion` tidak ditolak. Menolaknya berarti merah permanen sampai distributor menerbitkan versi, dan tim akan belajar mengabaikan merah. Ia tetap peringatan di log Conftest dan di tabel job summary. Untuk dua temuan image demo, alasan triase yang jujur adalah:

- CVE-2025-7458 membutuhkan kemampuan menjalankan SQL pada SQLite 3.40.1. Proses demo tidak membuka SQLite. Paketnya tetap ada di image. Perbaikan yang bersih adalah base image yang lebih kecil, bukan pengecualian diam-diam.
- CVE-2023-45853 berada di kode MiniZip. Catatan CVE sendiri menyatakan MiniZip bukan produk zlib yang didukung. Tidak ada `FixedVersion` pada pemindaian ini.

Keduanya belum dijadikan entri `ignore`, supaya laporan tetap memperlihatkan utang.

HIGH tidak menolak. Seratus temuan HIGH tanpa perbaikan pada Debian bookworm akan membuat pengecualian per CVE menjadi pekerjaan sia-sia. Naikkan batas ke HIGH hanya setelah basisnya sudah kecil, atau batasi ke HIGH yang `FixedVersion`-nya terisi. Perubahan itu satu PR pada `gate.rego` plus tes.

Ketidaksepakatan Grype tidak "diselesaikan" dengan memilih yang lebih menakutkan. Ia dicatat. Kalau sebuah CVE hanya muncul di satu pemindai, buka kedua laporan di artifact dan putuskan apakah itu selisih versi database, pemetaan paket, atau temuan yang benar-benar baru.

## Biaya

Semua biner di pipeline ini gratis. Tidak ada langganan pemindai.

Repo publik: runner standar GitHub-hosted tidak memotong kuota menit private. Repo privat pada paket Free punya kuota menit; dokumentasi GitHub yang sudah lama berlaku menyebut 2.000 menit runner standar per bulan. Angka itu ada di halaman billing dan bisa berubah, jadi jangan menghafalnya sebagai kontrak.

Perkiraan kasar untuk satu push: job statis selesai dalam beberapa menit setelah database Trivy hangat, job image menambah build dan Grype. Pengamatan lokal dengan cache Docker yang sudah ada dan unduhan database Grype pertama: sekitar 113 detik untuk build, scan, SBOM, dan policy. Runner kosong lebih lama pada unduhan database, lalu cache Action menekan pengulangan itu.

Artifact laporan disimpan 14 hari. Tarball image disimpan 1 hari karena ukurannya, dan hanya dibutuhkan job publish pada run yang sama. Jangan menaikkan retensi tarball "untuk jaga-jaga"; itu kuota storage, bukan bukti. Buktinya adalah digest di GHCR plus attestation.

Runner Raspberry Pi tidak mengurangi kuota menit. Ia menambah listrik, perawatan, dan satu mesin yang tidak boleh menjalankan kode PR. Untuk portofolio, runner GitHub cukup. Pi baru berguna bila klaster latihannya memang ARM dan kamu perlu membuktikan policy yang sama berjalan di sana.

Slack hanya HTTP POST bila secret diisi. Tidak ada Action notifikasi tambahan.
