FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN pip install onnxruntime

RUN mkdir -p /tmp/fastembed_cache
COPY docker/fastembed_cache/ /tmp/fastembed_cache/

COPY app/ app/
COPY data/ data/

COPY app/fabrics/threat/models/attack_centroids.npz /app/app/fabrics/threat/models/attack_centroids.npz
COPY app/fabrics/threat/models/attack_centroids_meta.json /app/app/fabrics/threat/models/attack_centroids_meta.json

ENV HF_HUB_DISABLE_SYMLINKS_WARNING=1

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
