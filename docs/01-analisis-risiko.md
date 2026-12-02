# Analisis risiko

Pipeline ini merespons risiko yang muncul karena artefak production disusun dari kode orang lain, dibangun di mesin bersama, lalu dijalankan dengan hak yang sering lebih besar dari yang dibutuhkan aplikasi.

## Dependency yang tidak ditulis tim

Sebuah image Python "kecil" tetap memuat pustaka dari distribusi. Pada 25 November 2026, SBOM image Debian yang dipakai saat itu berisi 114 entri paket SPDX meskipun `app.py` tidak mengimpor satu pun library pihak ketiga. Aplikasi yang diterbitkan sekarang di-pin ke image Wolfi yang lebih kecil. Risiko CVE tetap ada di base image, bukan di aplikasi.

Dependency transitif memperbesar jarak antara orang yang menambah satu baris `requirements.txt` dan kode yang akhirnya dieksekusi. PyYAML 5.3.1 di fixture adalah contoh yang sempit dan sengaja: CVE-2020-14343 punya perbaikan di 5.4, jadi pipeline punya tindakan yang jelas.

## Referensi yang berubah

Tag `:latest` dan tag mengambang (`python:3.12-slim-bookworm` tanpa digest) tidak menunjuk byte yang tetap. Scan pada pukul 10.00 tidak membuktikan apa yang di-pull pada pukul 10.05. Dockerfile aplikasi mengunci digest manifest list, dan manifest Kubernetes menolak image tanpa `@sha256:` 64 karakter hex.

## Kompromi upstream

Pemindai CVE mengenali kerentanan yang sudah masuk database. Ia tidak mengenali backdoor baru yang belum punya CVE. Contoh yang dipakai di interview, sebagai dampak bukan sebagai prosedur:

- event-stream (2018): maintainer jahat di dependency npm.
- xz-utils (CVE-2024-3094): rilis upstream yang sudah terkompromi masuk ke rantai distribusi.
- Codecov (2021): skrip unggah di CI yang diubah, lalu mencuri token dari environment builder.

Respons yang masuk akal adalah memperkecil himpunan orang yang boleh menerbitkan artefak (tanda tangan keyless dari satu workflow), menyimpan SBOM pada digest itu, dan membuat cluster menolak image lain. Scan tetap perlu untuk CVE yang sudah diketahui.

## CI sebagai batas kredensial

Workflow yang punya `packages: write` atau token cloud adalah jalur produksi. Dua pola yang sering merusak batas itu:

- `pull_request_target` menjalankan kode PR dengan secret dari branch default.
- Runner self-hosted yang ikut `pull_request` mengeksekusi kode kontributor di mesin yang tidak ephemeral. Untuk repo publik, itu eksekusi jarak jauh di Raspberry Pi.

Workflow di repo ini memisahkan job publish, hanya menandatangani dari push branch default, dan workflow ARM tidak memiliki pemicu pull request.

## Konfigurasi runtime

Image yang bebas CVE dan berjalan `privileged`, dengan `hostPath` ke docker socket, tetap bisa mengambil alih node. Karena itu ada policy manifest yang terpisah dari policy CVE. Fixture Kubernetes memuat kombinasi itu supaya aturan tidak hanya hidup di unit test.

## Umpan balik yang terlambat

Scan manual setelah deploy berarti artefak buruk sudah punya konsumen. Gate pada pull request menahan merge. Gate sebelum push menahan registry. Kyverno menahan cluster bila seseorang men-deploy image dari luar pipeline.

## Tidak tahu isi produksi

Tanpa SBOM yang menempel pada digest, jawaban "apakah kita menjalankan paket X?" adalah pencarian di banyak cluster. SBOM image menjawab isi artefak. Admission yang mewajibkan attestation SPDX menjawab bahwa SBOM itu milik digest yang sama, bukan berkas yang diunggah terpisah lalu tertukar.
