# All-in-One Small Business AI & Security System

[![CI](https://github.com/glennross1381/smb-ai-soc/actions/workflows/ci.yml/badge.svg)](https://github.com/glennross1381/smb-ai-soc/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Modular, defense-in-depth multi-agent architecture combining **Cloud LLM** polish at the customer perimeter with **Local System LLM** isolation for internal inventory, read-only accounting, and host-level Mini-SOC telemetry.

## In Plain English

Small businesses want a helpful AI receptionist for customers without letting that public chatbot peek at bank ledgers, invent purchase orders, or touch internal computers. `smb-ai-soc` splits the job into isolated lanes:

- **Customer-facing receptionist (`AI-1`):** Answers FAQs, checks sanitized stock statuses (`IN_STOCK` / `LOW_STOCK` / `OUT_OF_STOCK`), and books or reschedules appointments using a Cloud LLM behind strict prompt-firewall and HTTPS egress allowlist controls. It cannot read financial files or approve purchases.
- **Air-gapped database (`airgap-db`):** Acts like a one-way mail slot between the public desk and the back office. Separate PostgreSQL roles enforce what each agent can read or write.
- **Back-office helpers (`AI-2` & `AI-3`):** Run on a **local LLM only** (no internet access). Inventory drafts purchase orders within strict dollar and unit caps; Accounting reads bank and POS exports strictly read-only.
- **Owner console & approval gate (`orchestrator`):** Runs on `127.0.0.1:8091`. Sensitive actions wait in a Human-in-the-Loop (HITL) queue protected by authentication and SHA-256 payload verification so nothing changes between review and execution.
- **Out-of-band watchdog (`mini-soc-watchdog`):** Watches host processes, sockets, and container boundaries from outside the agent containers, logs tamper-evident alerts, and prepares rollback commands for human review.

## Network & Port Segmentation Blueprint

| Zone / Service | Network(s) | Published Host Ports | LLM Access | Privilege / Storage |
|---|---|---|---|---|
| `reverse-proxy` (`nginx`) | `public_edge`, `edge_dmz` | `443:443` *(ONLY external port)* | None | Read-only config & certs; TLS termination (`http://ai1-customer-service:8001` internal hop) |
| `egress-proxy` (`squid`) | `public_edge`, `edge_dmz` | None | Allowlisted Cloud API domains only (`CONNECT` on `443`) | Scoped strictly to `edge_dmz` subnet |
| `ai1-customer-service` | `edge_dmz` *(internal)*, `handoff_airgap` *(internal)* | None | **Cloud API ONLY** (via `egress-proxy`) | `ai1_writer` INSERT-only handoffs, scoped stock queries, masked reminders; `:ro` FAQ RAG |
| `airgap-db` (`postgres`) | `handoff_airgap`, `internal_ops_net` | None | None | Split least-privilege roles (`ai1_writer`, `ai2_calendar_ro`, `internal_enqueue`, `internal_ops`) |
| `local-llm` (`ollama`) | `local_llm_net` *(internal)*, `host_loopback_edge` | `127.0.0.1:11435:11434` *(loopback only)* | Local weights (`qwen2.5:14b`) | Local model store |
| `ai2-inventory` | `internal_ops_net`, `local_llm_net` | None | **Local LLM ONLY** | `:ro` POS CSVs & Calendar `:ro` (non-PII columns); cumulative PO caps + `internal_enqueue` HITL |
| `ai3-accounting` | `internal_ops_net`, `local_llm_net` | None | **Local LLM ONLY** | Strict `:ro` Bank/POS CSVs & read-only committed PO checks; `internal_enqueue` HITL |
| `orchestrator` | `internal_ops_net`, `local_llm_net`, `host_loopback_edge` | `127.0.0.1:8091` *(loopback owner console)* | **Local LLM ONLY** | Air-gap poller, SHA-256 TOCTOU HITL execution gate, persistent audit & SOC volumes |
| `mini-soc-watchdog` | **Host OS (outside containers)** | None | **Local LLM via `127.0.0.1:11435`** | Multi-tenant `tenants/<id>/`; allowlisted `docker network disconnect` |

## Docker Compose Deployment (macOS / Linux)

```bash
cd <repo-dir>
chmod +x scripts/bootstrap_secrets.sh scripts/verify_mac_docker_rbac.sh db/sync_role_passwords.sh
./scripts/bootstrap_secrets.sh
docker compose up -d --build
./scripts/verify_mac_docker_rbac.sh
```

See [THREAT_MODEL.md](THREAT_MODEL.md) for the complete trust-boundary architecture, PostgreSQL RBAC matrix, residual risk notes, and macOS / Docker live verification checklist.

## Quick Local Prototype Run

`ai-security-gate` (`v1.2.1`) is pinned in `pyproject.toml` and installs automatically via `pip install .` or `pip install -e .` without requiring a sibling repo checkout.

**macOS / Linux:**
```bash
cd <repo-dir>
python3 -m venv ~/.smb-ai-soc-venv
~/.smb-ai-soc-venv/bin/python -m pip install -e .
~/.smb-ai-soc-venv/bin/python -m unittest discover -s tests -v
~/.smb-ai-soc-venv/bin/python -m smb_ai_soc.orchestrator --demo --fast
~/.smb-ai-soc-venv/bin/python -m smb_ai_soc.orchestrator --web
```

**Windows (PowerShell):**
Double-click `Start_SMB_Dashboard.bat` (creates `%USERPROFILE%\.smb-ai-soc-venv` outside any file sync folder so macOS and Windows virtual environments stay separate), or run:
```powershell
cd <repo-dir>
py -3.12 -m venv "$env:USERPROFILE\.smb-ai-soc-venv"
& "$env:USERPROFILE\.smb-ai-soc-venv\Scripts\python.exe" -m pip install -e .
& "$env:USERPROFILE\.smb-ai-soc-venv\Scripts\python.exe" -m smb_ai_soc.orchestrator --demo --fast
```

Open **[http://127.0.0.1:8091](http://127.0.0.1:8091)** to sign in, chat with AI-1, test sanitized stock checks, handle HITL approvals, and run Mini-SOC Watchdog simulations.

## Documentation & Policies

- [THREAT_MODEL.md](THREAT_MODEL.md) - Trust boundaries, RBAC matrix, residual risks, and live verification checklist
- [SECURITY.md](SECURITY.md) - Supported versions and private vulnerability reporting
- [CONTRIBUTING.md](CONTRIBUTING.md) - Setup instructions, tests, and hygiene checks
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) - Community standards and reporting process
- [LICENSE](LICENSE) - MIT License
