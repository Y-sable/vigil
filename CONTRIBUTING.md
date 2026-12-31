# Contributing to vigil

Thanks for your interest in contributing to **vigil**!

## Development Setup

```bash
git clone https://github.com/Y-sable/vigil.git
cd vigil
python -m pip install -e ".[dev]"
pytest
```

## Ideas & Good First Issues

Check our [GitHub Issues](https://github.com/Y-sable/vigil/issues) for `good first issue` and `enhancement` tasks (new AST rules, `.vigil.toml` config, pre-commit hook support, etc.).

## Pull Request Checklist

- Add unit tests in `tests/` covering both positive detections and clean code
- Run `pytest` and `vigil scan . --strict` before opening a PR
