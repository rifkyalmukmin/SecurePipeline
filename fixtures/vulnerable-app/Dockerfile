# Tetap Debian karena fixture ini harus menjalankan pip sebagai root.
# Aplikasi sehat memakai image Wolfi. Gate harus menolak image ini karena PyYAML 5.3.1 punya perbaikan.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

USER root
WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app.py /app/app.py
EXPOSE 8080
CMD ["python", "/app/app.py"]
