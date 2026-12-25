# Contributing to `smb-ai-soc`

Thank you for helping improve `smb-ai-soc`. Contributions should preserve the project's security invariants, least-privilege boundaries, and clean repository hygiene.

Before opening a pull request or issue, please read our [Code of Conduct](CODE_OF_CONDUCT.md) and review [THREAT_MODEL.md](THREAT_MODEL.md). For security vulnerabilities, do **not** open a public issue; follow [SECURITY.md](SECURITY.md).

## Development Setup

### Prerequisites

- Python `3.11`, `3.12`, or `3.13`
- Optional for full multi-container verification: Docker with Docker Compose, `bash`, and `openssl`

### Local Python Environment

Keep your virtual environment outside any file-sync folder so per-OS environments do not collide.

**macOS / Linux:**
```bash
cd <repo-dir>
python3 -m venv ~/.smb-ai-soc-venv
~/.smb-ai-soc-venv/bin/python -m pip install --upgrade pip
~/.smb-ai-soc-venv/bin/python -m pip install -e .
```

**Windows (PowerShell):**
```powershell
cd <repo-dir>
py -3.12 -m venv "$env:USERPROFILE\.smb-ai-soc-venv"
& "$env:USERPROFILE\.smb-ai-soc-venv\Scripts\python.exe" -m pip install --upgrade pip
& "$env:USERPROFILE\.smb-ai-soc-venv\Scripts\python.exe" -m pip install -e .
```

### Dependency: `ai-security-gate` v1.2.1

`pyproject.toml` declares `ai-security-gate` pinned to release tag `v1.2.1` via its GitHub source archive URL. Running `pip install .` or `pip install -e .` installs it automatically without requiring `git` or a sibling repo checkout. Do not downgrade or remove this dependency.

### Docker Compose Environment (Optional)

```bash
cd <repo-dir>
./scripts/bootstrap_secrets.sh
docker compose up -d --build
./scripts/verify_mac_docker_rbac.sh
```

## Running Tests & Hygiene Checks

Run the unit test suite before submitting a change:

```bash
python -m unittest discover -s tests -v
```

Run the same baseline checks enforced by CI (`.github/workflows/ci.yml`):

```bash
python -m compileall -q src tests
bash -n scripts/*.sh db/*.sh Start_SMB_Dashboard.command
python -c "import pathlib, yaml; yaml.safe_load(pathlib.Path('docker-compose.yml').read_text(encoding='utf-8'))"
```

All tracked text files must pass:

- Valid UTF-8 encoding without a byte-order mark (BOM)
- Valid JSON syntax for `*.json` files
- No em-dash characters (`\u2014`); use ASCII `-` or `:` instead
- No hardcoded real or scanner-matching secret literals (construct synthetic test fixtures dynamically)
- No personal filesystem paths, host-specific usernames, or private IP addresses
- No tracked `.env` files (only `.env.example`), TLS private keys/certs, runtime SQLite databases, audit logs, or SOC tenant directories

## Pull Request Guidelines

1. Keep changes focused and explain why the change is needed in the PR template.
2. Add or update unit tests in `tests/` for behavioral changes and security fixes.
3. Update [README.md](README.md) and [THREAT_MODEL.md](THREAT_MODEL.md) whenever ports, Postgres roles, environment variables, auth contracts, egress rules, or trust boundaries change.
4. Preserve Cloud vs. Local LLM routing isolation, Postgres RBAC separation, and HITL SHA-256 verification.
5. Never commit secrets, certificates, local data dumps, or unrelated formatting changes.

## Reporting Bugs & Requesting Features

Use the GitHub issue templates for [bug reports](.github/ISSUE_TEMPLATE/bug_report.md) and [feature requests](.github/ISSUE_TEMPLATE/feature_request.md).
