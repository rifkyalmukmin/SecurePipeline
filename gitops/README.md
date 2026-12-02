# Kontrak GitOps

Berkas di folder ini tidak diterapkan otomatis.

`kyverno-clusterpolicy.yaml` adalah admission untuk cluster pada proyek GitOps. Ganti `REPLACE_OWNER` dan samakan `refs/heads/main` dengan branch yang menandatangani image.

Layout yang ditulis `scripts/promote-gitops.sh` ke repo lain:

```text
apps/secure-pipeline/deployment.yaml
apps/secure-pipeline/service.yaml
apps/secure-pipeline/networkpolicy.yaml
apps/secure-pipeline/release.txt
```

`release.txt` berisi digest dan SHA sumber. Argo CD mengikuti repo itu setelah pull request promosi digabung.
