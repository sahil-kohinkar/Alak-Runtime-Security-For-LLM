# Contributing to Alak

## Development Setup

```bash
pip install -e ".[dev]"
pre-commit install
```

The Threat DNA model is not in the repository. Download it once before running the
detector or any benchmark:

```bash
export DNA_MODEL_URL="<direct-download-link>"
python scripts/download_model.py
```

Benchmark scripts also need `HF_TOKEN` in the environment.

## Code Style

- Ruff for linting and formatting (`ruff check . && ruff format .`)
- Type hints on all public functions
- Google-style docstrings on modules and public APIs

## Pull Request Process

1. Create a feature branch from `main`
2. Add or update tests for your changes
3. Run `pytest` to verify all tests pass
4. Run `ruff check .` to verify linting
5. Open a PR with a clear description of the change

## Commit Messages

Use conventional commits: `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, etc.

## Code of Conduct

All contributors must follow our [Code of Conduct](CODE_OF_CONDUCT.md).

## License

By contributing, you agree that your contributions are licensed under the
[Apache License, Version 2.0](LICENSE), and you confirm you have the right to submit them.
