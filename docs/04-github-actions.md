# GitHub Actions dan runner ARM

Workflow sumber ada di `.github/workflows/ci.yml`. Skrip di `scripts/` adalah implementasi yang sama dengan yang dijalankan `make`, supaya laptop dan runner tidak punya dua versi perintah.

## Job

`static` dan `image` berjalan paralel. `publish` menunggu keduanya dan hanya pada `push` ke `main` atau `master`. `notify` berjalan bila salah satu job gagal dan secret `SLACK_WEBHOOK_URL` terisi. Tanpa secret itu, langkah Slack keluar 0 setelah menulis bahwa notifikasi dilewati.

Cache `actions/cache` menyimpan `~/.cache/trivy` dan, pada job image, `~/.cache/grype`. Kunci cache memuat versi dari `versions.env`. Database tetap diperbarui oleh tool-nya; cache hanya menyingkat unduhan pertama di runner yang sama.

Build memakai Buildx dengan `outputs: type=docker,dest=reports/image.tar`, `provenance: false`, dan `sbom: false`. SBOM dibuat Syft dengan sengaja, bukan sebagai sampingan BuildKit, supaya format dan perintahnya terlihat.

## Izin dan fork

Pull request dari fork tidak menerima secret dan tokennya tidak bisa menulis package, meskipun YAML meminta `packages: write`. Publish tetap dibatasi event `push` agar PR dari branch dalam repo yang sama juga tidak menerbitkan image.

`persist-credentials: false` pada checkout mencegah kredensial git bawaan ikut ke langkah berikutnya.

Dependabot memantau Action dan Dockerfile di `app/`. Ia tidak memantau `fixtures/`. Menambal PyYAML di fixture akan merusak kontrol negatif, dan itu memang harus gagal di CI, bukan diubah diam-diam oleh bot.

## Raspberry Pi

Workflow `.github/workflows/self-hosted-image.yml` membangun image ARM dan menjalankan `scripts/scan-image.sh`. Ia tidak menandatangani dan tidak mem-push. Penandatanganan tetap di runner GitHub yang identitas OIDC-nya sudah diketahui Kyverno. Menaruh token registry di Pi menambah mesin yang harus dijaga.

Pasang runner hanya bila ini mesin sendiri:

1. Raspberry Pi OS 64-bit, Docker terpasang, user runner boleh memakai Docker.
2. Di repo GitHub: Settings, Actions, Runners, New self-hosted runner. Ikuti perintah unduh untuk Linux ARM64.
3. Label yang dipakai workflow: `self-hosted`, `linux`, `ARM64`.
4. Pastikan runner terlihat idle.
5. Baru setelah itu buat repository variable `ENABLE_SELF_HOSTED` dengan nilai `true`.
6. Jalankan workflow lewat Run workflow. Jangan menambahkan `pull_request` ke file itu.

Tanpa variable itu, job di-skip dan workflow hijau. Dengan variable tetapi runner mati, job mengantri. `timeout-minutes` baru berjalan setelah runner mengambil job, jadi antrian tidak terputus sendiri. Matikan variable bila Pi tidak online.

Untuk repo publik, aktifkan persetujuan workflow bagi kontributor pertama. Itu melindungi menit runner GitHub. Itu tidak melindungi Pi bila suatu saat `pull_request` ditambahkan ke workflow self-hosted.

Image multi-arch tidak dibuat di sini. Digest di Dockerfile adalah manifest list, jadi Pi menarik varian ARM dan runner GitHub menarik varian amd64 dari pin yang sama. Dua build itu dua digest. Jangan menganggap image ARM yang di-scan di Pi otomatis sama dengan image yang ditandatangani di job publish.
