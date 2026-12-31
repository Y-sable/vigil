# sable-audit

**Fast, zero-API-key AST and Git diff scanner for catching fake tests, empty stubs, secret leaks, and AI-generated PR slop.**

## What It Catches
- **`assertionless-test` / `trivial-assert`:** `test_*` functions with no assertions or constant checks like `assert True`.
- **`empty-stub`:** Functions containing only `pass`, `...`, or `raise NotImplementedError`.
- **`secret-leak`:** AWS access keys, GitHub PATs (`ghp_...`, `github_pat_...`), Google API keys, and private key headers.
- **`ai-boilerplate`:** Common placeholder/disclaimer lines left in code.

## Install & Usage

```bash
pip install -e ".[dev]"

# Scan an entire repository
sable-audit scan . --strict

# Scan only files changed in a PR / commit (ideal for GitHub Actions CI)
sable-audit diff . --base origin/main --strict --format table
```

## License

MIT License. Copyright (c) 2026 Taki Al Zaki.
