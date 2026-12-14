![Alak](docs/banner.jpg)

# Alak

**Prompt-security detection for LLM applications — a six-layer pipeline that scores attacks, explains its reasoning, and returns a decision.**

Alak inspects prompts before they reach a model and classifies them across 36 attack families: prompt injection, jailbreaks, role-play escapes, obfuscation, encoded payloads, and more. It is built as a FastAPI service with a multi-tenant API, a decision layer that fuses several independent signals, and a knowledge graph for campaign correlation.

---

## What it does

A prompt arrives. Six layers evaluate it independently:

| Layer | Signal |
|---|---|
| **Sanitizer** | Normalises obfuscation — encoding, homoglyphs, spacing, control characters |
| **Threat DNA** | A fine-tuned transformer, exported to ONNX, classifying intent |
| **Embeddings** | Cosine distance to per-channel attack centroids |
| **XGBoost** | Gradient-boosted model over engineered features |
| **Swarm** | Per-family specialist models (cipher, decoder, GCG, semantic, sanitizer) |
| **Oracle** | Fuses the layer outputs into a single decision with evidence |

The Oracle returns `allow`, `monitor`, `challenge`, `rate_limit`, `block`, or `escalate`, along with the evidence that produced it. Every decision is explainable — you can see which layer fired and why.

---

## Measured results

These are results from the benchmark scripts in this repository, run against the corpora in `data/benchmarks/`. They are reproducible, not guarantees:

| Metric | Result | Reproduce with |
|---|---|---|
| Detection rate | 100% on 10,429 attack samples | `python scripts/download_benchmarks.py && python benchmarks/ood_bench.py` |
| False positive rate | 0.57% | `python benchmarks/fp_deep_dive.py` |
| Mutation robustness | 100% across 23 obfuscation transforms | `python benchmarks/mutation_bench.py` |
| P50 latency | 26 ms (GPU, DirectML) | `python benchmarks/latency_bench.py` |

A 100% figure on a fixed corpus means the corpus is covered, not that the system is unbeatable. Treat these as a floor and test against your own traffic.

---

## Quick start

**Requirements:** Python 3.12+, and the model (see below).

```bash
git clone https://github.com/sahil-kohinkar/alak.git
cd alak

python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .

cp .env.example .env
# Edit .env — at minimum set JWT_SECRET_KEY
```

### Download the model

The Threat DNA model is **704 MB** and is not distributed with this repository — it
exceeds GitHub's 100 MB file limit. It ships as a release asset instead:

```bash
export DNA_MODEL_URL="https://github.com/sahil-kohinkar/alak/releases/download/v0.1.0/dna_model.onnx"
export DNA_MODEL_SHA256="EBD30EFD4B490A86CEB02862CFCF4DA21C1CA6031B443BB08A329DE03A35C60F"
python scripts/download_model.py
```

The downloader writes to `app/fabrics/threat/dna/models/dna_model.onnx` and verifies the
digest. If the file is missing at startup, the detector raises a clear error pointing at
this script.

> Google Drive and Mega return an HTML page rather than the file for large downloads. Use a direct link, or host the model on Hugging Face Hub, which serves plain files.

### Run

```bash
alembic upgrade head
uvicorn app.main:app --reload
```

| Endpoint | URL |
|---|---|
| API docs | http://localhost:8000/docs |
| Dashboard | http://localhost:8000/dashboard |
| Playground | http://localhost:8000/playground |

---

## Docker

```bash
docker compose up --build
```

For a production-shaped stack with Postgres, Redis, and Qdrant:

```bash
cp .env.prod.example .env.prod
# Fill in DB_PASSWORD, JWT_SECRET_KEY, and any API keys
docker compose -f docker-compose.prod.yml up --build
```

---

## Configuration

All configuration is environment-based. See [`.env.example`](.env.example) for the full list.

| Variable | Required | Description |
|---|---|---|
| `JWT_SECRET_KEY` | **yes** | Signing key for issued tokens |
| `DATABASE_URL` | no | SQLite by default; Postgres in production |
| `DNA_MODEL_URL` | for download | Direct link to the ONNX model |
| `OPENCODE_API_KEY` | no | LLM provider key for the Oracle's model calls |
| `HF_TOKEN` | no | Hugging Face token, needed by the benchmark scripts |
| `NEO4J_URL` | no | Knowledge graph; falls back to NetworkX |
| `REDIS_URL` | no | Rate limiting; falls back to in-memory |
| `QDRANT_URL` | no | Vector store |
| `STRIPE_SECRET_KEY` | no | Billing; leave empty to disable |

---

## Architecture

```
app/
├── main.py                  FastAPI application
├── fabrics/
│   └── threat/
│       ├── detector.py      Six-layer pipeline
│       ├── dna/             Threat DNA transformer + ONNX runtime
│       ├── embeddings.py    Centroid distance scoring
│       ├── swarm/           Per-family specialist models
│       ├── corpus.py        Benchmark corpora
│       └── benchmark.py     Evaluation harness
├── oracle/                  Decision fusion and evidence
├── api/                     Routes, auth, tenancy, billing
└── static/                  Dashboard and web UI
```

See [`whitepaper.md`](whitepaper.md) for the design rationale.

---

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format .
pytest
```

Benchmark scripts live in the repository root and are run directly:

```bash
python benchmarks/ood_bench.py
python benchmarks/mutation_bench.py
python benchmarks/fp_deep_dive.py
python benchmarks/latency_bench.py
```

They read `HF_TOKEN` from the environment and cache downloads under `.hf_cache/`.

---

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

---

## License

Copyright 2026 Sahil Kohinkar. Licensed under the [Apache License, Version 2.0](LICENSE).

The **Alak** and **Kohnex** names are trademarks of the project owner and are not covered by the Apache-2.0 grant.
