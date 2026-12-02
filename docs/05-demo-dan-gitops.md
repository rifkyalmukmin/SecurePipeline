# Demo dan GitOps

## Yang sudah dijalankan secara lokal

Catatan di bawah ini adalah pengukuran 25 November 2026, sebelum aplikasi pindah ke image Wolfi. Itu bukan status saat ini. Jumlah temuan yang berlaku ada di `reports/gate-summary.md` setelah `make verify` atau di artifact CI.

1. `make verify` lulus. Unit test policy 7 + 9. Manifest di `k8s/` lulus 60 pemeriksaan. Trivy tidak menemukan CVE atau secret pada repo di luar fixture, dan tidak menemukan misconfig HIGH/CRITICAL pada `k8s/` serta `app/`.
2. Fixture Kubernetes ditolak 18 aturan. Pesan `privileged` ada, jadi kontrol tidak hanya "exit non-zero" akibat Rego yang gagal dikompilasi.
3. Fixture PyYAML ditolak: `CVE-2020-14343` `5.3.1` menuju perbaikan `5.4`.
4. `docker build` aplikasi, scan tarball, Conftest memberi 2 peringatan dan 0 penolakan.
5. Container image itu dengan `--read-only` menjawab `ok` pada `/healthz` dan `404` pada path lain.
6. `make demo-image` membangun image dengan PyYAML yang sama di base yang sama. Conftest menolak CVE-2020-14343 dan tetap hanya memperingatkan dua CVE base yang belum ada perbaikannya. Skrip keluar 0 karena penolakan itu memang yang diharapkan.

## Cerita yang diceritakan ke interviewer

Mulai dari image yang lulus. Tambah satu dependency yang punya CVE kritis dan versi perbaikannya. Pipeline image menjadi merah pada aturan yang sama. Hapus dependency itu, atau naikkan ke versi yang sudah diperbaiki, pipeline hijau lagi. Tidak ada perubahan pada "tingkat keparahan yang kita abaikan".

Untuk mengulang secara manual tanpa `make demo-image`:

```bash
# Gate harus menolak. Exit code Conftest tidak nol.
make demo-image

# Aplikasi sehat.
make verify
```

Di GitHub, buka Actions dan jalankan **Demo image gate**. Run yang hijau berarti kontrol bekerja. Log-nya memuat baris `FAIL` untuk CVE-2020-14343. Jangan mengharapkan seluruh run berwarna merah; yang merah adalah keputusan policy di dalam langkah, dan langkah itu menegaskan bahwa penolakan terjadi.

## Memperbaiki dengan sengaja

1. Buat branch.
2. Salin `fixtures/vulnerable-app/requirements.txt` ke `app/` dan tambahkan `RUN pip install` pada `app/Dockerfile`.
3. Push. Job image harus gagal pada CVE-2020-14343.
4. Ubah pin ke `PyYAML==6.0.2` atau hapus dependency bila aplikasi tidak membutuhkannya.
5. Push lagi. Job image harus kembali hanya memberi peringatan CVE base.

Jangan menghapus fixture supaya job utama hijau. Job utama sudah hijau selagi fixture tetap buruk.

## Kontrak ke GitOpsFlow

Repo GitOps, dalam layout ini `GitOpsFlow`, adalah satu-satunya yang dibaca Argo CD. SecurePipeline tidak `kubectl apply`.

`k8s/deployment.yaml` di repo ini memakai digest contoh. Policy menolak file itu apa adanya. Yang lulus adalah salinan yang baris `image`-nya sudah diganti.

Setelah push ke branch default dan secret terpasang, `scripts/promote-gitops.sh`:

- menolak nama repo, image, digest, atau SHA yang bentuknya tidak sesuai
- menulis ulang `k8s/*.yaml` ke `apps/secure-pipeline/` pada setiap promosi, termasuk securityContext yang sebelumnya sudah ada di repo GitOps
- mengganti setiap baris `image:` dengan `ghcr.io/<owner>/secure-pipeline-demo@sha256:…`
- menulis `release.txt` yang memuat digest dan SHA sumber
- membuka pull request

Merge PR itu adalah keputusan manusia. Argo CD baru melihat digest setelah merge. Tidak ada Image Updater yang mengikuti tag.

PAT adalah fine-grained, satu repo, Contents dan Pull requests. `GITHUB_TOKEN` workflow ini tidak bisa menulis ke repo lain.

Bila repo GitOps masih kosong tanpa commit, clone gagal dengan pesan yang mengatakan hal itu. Buat README awal di GitOpsFlow, lalu jalankan ulang.

Kyverno ada di `gitops/kyverno-clusterpolicy.yaml`. Ganti `REPLACE_OWNER`. Bila branch yang menandatangani adalah `master`, ganti `refs/heads/main`. Namespace yang dicocokkan adalah `demo`. Image di luar pola `ghcr.io/*/secure-pipeline-demo*` tidak disentuh policy ini.

NetworkPolicy demo hanya mengizinkan masuk TCP 8080 dari Pod di namespace yang sama, dan keluar hanya DNS. Di beberapa CNI, probe kubelet butuh pengecualian tambahan. Kalau Pod sehat di laptop tetapi tidak siap di cluster, lihat bagian itu di checklist sebelum melepas policy-nya.
