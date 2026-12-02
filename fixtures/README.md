# Fixture negatif

Direktori ini **bukan** aplikasi yang boleh di-deploy. Isinya contoh yang harus ditolak pipeline:

- `vulnerable-app/` memakai base image yang sama dengan aplikasi sehat, lalu menambah PyYAML 5.3.1 (CVE-2020-14343, perbaikan di 5.4).
- `vulnerable-k8s/` memakai `privileged`, `hostPath`, `hostNetwork`, dan tag `:latest`.

`scripts/scan-repo.sh` gagal jika fixture ini tiba-tiba lolos. Dengan begitu seseorang tidak bisa "memperbaiki" contoh tanpa sengaja merusak bukti bahwa gate masih bekerja.

Jangan menambahkan fixture ini ke Dependabot.
