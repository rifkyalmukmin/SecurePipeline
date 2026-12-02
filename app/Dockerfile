# Digest dikunci dari tag python:3.12-slim-bookworm pada 25 Nov 2026.
# Ini manifest list multi-arch: runner amd64 dan Raspberry Pi arm64 memakai referensi yang sama.
# Perbarui lewat Dependabot atau PR terpisah. Jangan kembali ke tag mengambang.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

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
