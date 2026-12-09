# Digest dikunci dari cgr.dev/chainguard/python:latest pada 2 Des 2026.
# Ini manifest list amd64 dan arm64, jadi runner GitHub dan Raspberry Pi memakai referensi yang sama.
# Debian bookworm slim sha256:44cf1793… pada hari yang sama masih memuat CVE-2025-7458
# tanpa perbaikan dan CVE-2023-45853 berstatus will_not_fix. Trivy 0.76.2 pada digest
# Wolfi ini tidak melaporkan HIGH atau CRITICAL. Image ini membawa Python 3.15,
# cukup untuk server pustaka standar. Jangan kembali ke tag mengambang.
FROM cgr.dev/chainguard/python@sha256:132d5a4bcae283946e429b5f727acd8e13188c56d8cc0dc86a9c4e4c7be50797

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="secure-pipeline-demo"

WORKDIR /app
COPY app.py /app/app.py

USER 65532:65532
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=2)"]

ENTRYPOINT ["python", "/app/app.py"]
