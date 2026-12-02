# Arsitektur

Satu keputusan, beberapa sinyal, dan byte yang sama dari build sampai tanda tangan.

```mermaid
flowchart TD
  dev[Perubahan di pull request] --> static[Job statis]
  dev --> image[Job image]
  static --> tests[conftest verify]
  static --> manifests[conftest test k8s]
  static --> fs[trivy fs: CVE dan secret]
  static --> mis[trivy config: Dockerfile dan Kubernetes]
  static --> fixture[Fixture wajib ditolak]
  image --> tar[Buildx menulis reports/image.tar]
  tar --> report[trivy image menulis JSON, exit 0]
  tar --> sbom[syft SPDX dan CycloneDX]
  sbom --> second[grype membaca SBOM]
  report --> policy[conftest namespace trivy]
  policy --> fail[Exit 1: tidak ada artifact image untuk publish]
  policy --> ok[Exit 0]
  ok --> store[Artifact laporan 14 hari dan tarball 1 hari]
  store --> publish[Job publish, hanya push branch default]
  publish --> ghcr[docker push digest yang sama]
  ghcr --> cosign[cosign sign dan attest SPDX]
  cosign --> pr[PR ke repo GitOps bila token diisi]
  pr --> argo[Argo CD sync setelah merge]
  argo --> kyverno[Kyverno cek issuer, subject, dan predicate SPDX]
```

## Batas kepercayaan

| Zona | Boleh melakukan | Tidak memegang |
| --- | --- | --- |
| Pull request | Build, scan, menolak | Token publish dan penandatanganan |
| Push branch default | Push GHCR, Cosign lewat OIDC, buka PR GitOps | Kunci penandatanganan jangka panjang |
| Repo GitOps | Menyimpan digest yang sudah lulus | Menjalankan scan ulang sebagai pengganti gate |
| Cluster | Menolak image tanpa tanda tangan workflow ini | Memperbaiki CVE |

Job `publish` meminta `id-token: write` dan `packages: write`. Job lain hanya `contents: read` dari izin workflow. Izin di GitHub Actions bersifat mengganti, bukan menambah, jadi job publish menuliskan kembali `contents: read`.

## Mengapa tarball, bukan build dua kali

Build kedua bisa menghasilkan digest berbeda karena stempel waktu layer. Job image membangun satu tarball, memindainya, lalu mengunggah tarball itu sebagai artifact berumur satu hari. Job publish memuat tarball yang sama ke daemon dan mendorongnya. Digest yang ditandatangani adalah digest yang keluar dari `docker push`, yaitu digest yang registry simpan.

## Dua SBOM

| SBOM | Perintah | Isi | Dipakai untuk |
| --- | --- | --- | --- |
| Source | `syft dir:app` | File aplikasi | Menunjukkan bahwa source hampir kosong |
| Image | `syft docker-archive:` | Paket OS di dalam layer | Attestation yang menempel pada digest |

SBOM source tidak melihat `libsqlite3-0`. Itu sebabnya attestation memakai SBOM image.

## Policy sebagai keputusan

Trivy pada image dipaksa `exit-code: 0` lewat `trivy-image.yaml`. JSON lengkap pada severity HIGH dan CRITICAL masuk ke Conftest. Aturan di `policy/trivy/gate.rego`:

- Menolak CRITICAL bila `FixedVersion` terisi dan tidak ada pengecualian aktif.
- Memperingatkan CRITICAL tanpa `FixedVersion`.
- Tidak menolak HIGH. Jumlahnya tetap masuk job summary lewat `scripts/summarize-report.py`.

Manifest memakai paket Rego `main`, yang memang namespace bawaan Conftest. Laporan Trivy memakai namespace `trivy`, jadi perintahnya wajib `--namespace trivy`. Tanpa flag itu Conftest mengevaluasi nol aturan dan image buruk lulus.

Data pengecualian hidup di `policy/exceptions/exceptions.yaml`. Conftest memuat direktori itu sebagai `data.exceptions` bila `--data policy`. Isi kuncinya `ignore`.
