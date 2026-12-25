# Threat Model & Security Architecture Invariants

**System:** All-in-One Small Business AI & Security System (`smb-ai-soc`)  
**Scope:** Perimeter proxy, public Customer Service agent (`AI-1`), air-gapped PostgreSQL/SQLite persistence, internal Operations agents (`AI-2`, `AI-3`, `InternalOrchestrator`), Local Loopback Dashboard (`127.0.0.1:8091`), and out-of-band Host Mini-SOC Watchdog (`MiniSOCWatchdog`).

---

## 1. System Topology & Network Segmentation

Docker Compose ([docker-compose.yml](docker-compose.yml)) enforces six isolated bridge networks: four `internal: true` networks (`edge_dmz` with explicit subnet `172.28.10.0/28`, `handoff_airgap`, `internal_ops_net`, `local_llm_net`), `public_edge` for the reverse/egress proxies, and `host_loopback_edge` (`enable_ip_masquerade: "false"`, `enable_icc: "false"`) solely so Docker publishes `127.0.0.1` loopback bindings for `local-llm` and `orchestrator` without granting outbound internet NAT. All eight container services run with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, `mem_limit`, `json-file` log rotation, and explicit healthchecks:

| Service / Component | Container Name | Networks | Published Host Ports | Process User / Rootfs & Key Hardening | LLM Clearance |
|---|---|---|---|---|---|
| `reverse-proxy` (`nginx:1.27-alpine`) | `smb-reverse-proxy` | `public_edge`, `edge_dmz` | `443:443` *(ONLY public port)* | `read_only: true`, `cap_drop: ALL`, `cap_add: NET_BIND_SERVICE/CHOWN/SETUID/SETGID`, `tmpfs` cache/run/tmp | None |
| `egress-proxy` (`ubuntu/squid:7.2-26.04_stable@sha256:70dc38...`) | `smb-egress-proxy` | `public_edge`, `edge_dmz` | None | `read_only: true`, `cap_drop: ALL`, `cap_add: CHOWN/SETUID/SETGID/DAC_OVERRIDE`, `tmpfs` logs/spool/tmp (`uid=13,gid=13`) | None *(HTTPS `CONNECT` allowlist proxy)* |
| `ai1-customer-service` | `smb-ai1-customer` | `edge_dmz` (`172.28.10.10`), `handoff_airgap` | None *(internal `:8001`)* | `USER 10001:10001`, `read_only: true`, `cap_drop: ALL`, `tmpfs: /tmp` | **Cloud LLM ONLY** (`ai1_customer_service`) via `http://egress-proxy:3128` |
| `airgap-db` (`postgres:16-alpine`) | `smb-airgap-db` | `handoff_airgap`, `internal_ops_net` | None *(internal `:5432`)* | `read_only: true`, `cap_drop: ALL`, `cap_add: CHOWN/SETUID/SETGID/DAC_OVERRIDE`, `tmpfs: /var/run/postgresql,/tmp` | None |
| `local-llm` (`ollama/ollama:0.40.26@sha256:668c3d...`) | `smb-local-llm` | `local_llm_net`, `host_loopback_edge` | `127.0.0.1:11435:11434` *(loopback only)* | `read_only: true`, `cap_drop: ALL`, `tmpfs: /tmp`, `ollama_models` volume | Hosts local weights (`qwen2.5:14b`) |
| `ai2-inventory` | `smb-ai2-inventory` | `internal_ops_net`, `local_llm_net` | None | `USER 10001:10001`, `read_only: true`, `cap_drop: ALL`, `:ro` POS mount | **Local LLM ONLY** (`http://local-llm:11434`) |
| `ai3-accounting` | `smb-ai3-accounting` | `internal_ops_net`, `local_llm_net` | None | `USER 10001:10001`, `read_only: true`, `cap_drop: ALL`, `:ro` Bank mount | **Local LLM ONLY** (`http://local-llm:11434`) |
| `orchestrator` (`DashboardService`) | `smb-orchestrator` | `internal_ops_net`, `local_llm_net`, `host_loopback_edge` | `127.0.0.1:8091:8091` *(loopback only)* | `USER 10001:10001`, `read_only: true`, `cap_drop: ALL`, `:ro` data mounts, persistent `soc_tenants_data` & `audit_log_data` volumes | **Local LLM ONLY** (`http://local-llm:11434`) |
| `MiniSOCWatchdog` | **Host OS process (outside Docker)** | Host OS + `127.0.0.1:11435` | None | Host-level read-only telemetry + allowlisted `docker network disconnect` | **Local LLM ONLY** (`127.0.0.1:11435`) |

Full pinned image digests in [docker-compose.yml](docker-compose.yml):
- `ubuntu/squid:7.2-26.04_stable@sha256:70dc38bde1704c88ec1d8c1e05a915f88ea0530236468b53b19942aafa264698`
- `ollama/ollama:0.40.26@sha256:668c3d617fb5909328accbb74eb435e2fde5573a6b8227636c6d90fa0abf52b5`

---

## 2. Protected Assets

1. **Internal Financial & Operational Feeds:** `./data/bank_csvs` and `./data/pos_exports` mounted read-only (`:ro`) solely into internal workers/orchestrator; strictly absent from `ai1-customer-service`.
2. **Database Records & Customer PII:** PostgreSQL tables (`handoff_events`, `stock_queries`, `appointments`, `reminder_notifications`, `hitl_approvals`, `executed_orders`) partitioned across four least-privilege roles in [db/init_roles.sql](db/init_roles.sql).
3. **Secrets & Control Tokens:** `.env` credentials (`POSTGRES_SUPER_PASSWORD`, `AI1_DB_PASSWORD`, `AI2_RO_DB_PASSWORD`, `ENQUEUE_DB_PASSWORD`, `OPS_DB_PASSWORD`, `OWNER_API_TOKEN`, `GEMINI_API_KEY`) generated under `umask 077` (`chmod 600`) via [scripts/bootstrap_secrets.sh](scripts/bootstrap_secrets.sh). [db/sync_role_passwords.sh](db/sync_role_passwords.sh) applies role passwords via `psql \getenv` on stdin (never via command-line argv).
4. **LLM & Cloud API Spend Budget:** Daily Cloud invocation and character quotas wired through [docker-compose.yml](docker-compose.yml) into `HybridLLMRouter` (`DAILY_CLOUD_CALL_LIMIT=250`, `DAILY_CLOUD_CHAR_LIMIT=300000`), pending stock query cap (`MAX_PENDING_STOCK_QUERIES=500`), watchdog tuning (`SOC_SNAPSHOT_BUFFER_SIZE=3`, `SOC_ALERT_COOLDOWN_SEC=300`), local LLM timeout/memory (`LOCAL_LLM_TIMEOUT_SEC=60`, `LOCAL_LLM_MEM_LIMIT=16g`), and purchase spend ceilings (`MAX_PO_UNITS_PER_SKU=250`, `MAX_PO_AMOUNT_USD=2500.00`, `MONTHLY_PARTS_BUDGET_USD=4500.00`).
5. **Audit & Forensic Evidence:** Genesis-to-tip SHA-256 hash-chained `audit_chain.jsonl` and per-tenant host SOC logs/snapshots stored on persistent named Docker volumes (`audit_log_data:/var/lib/smb-soc/audit` for `AUDIT_LOG_DIR`, `soc_tenants_data:/var/lib/smb-soc/tenants` for `SOC_TELEMETRY_ROOT`), pre-chowned to UID `10001:10001` in [Dockerfile](Dockerfile) rather than ephemeral `tmpfs: /tmp`.

---

## 3. Trust Boundaries & Enforced Security Invariants

### Boundary 1: Internet Perimeter (`reverse-proxy` -> `ai1-customer-service`)
- **Threats:** Request floods, slowloris/oversized payload DoS, clickjacking/MIME confusion, header spoofing, session table memory exhaustion, unexpected HTTP methods or routes.
- **Controls:**
  - `nginx/nginx.conf` exposes only TLS (`443 ssl`, TLSv1.2/TLSv1.3, `ssl_ciphers HIGH:!aNULL:!MD5`, `ssl_prefer_server_ciphers on`, `ssl_session_tickets off`), sets `server_tokens off`, caps payloads (`client_max_body_size 16k;`), sets explicit timeouts (`client_body_timeout 10s`, `client_header_timeout 10s`, `keepalive_timeout 15s`, `send_timeout 10s`, proxy timeouts `5s/10s/30s`), enforces per-IP request and connection limits (`limit_req_zone ... rate=10r/s`, `burst=20 nodelay`, `limit_conn ai1_conn 20`), restricts methods (`limit_except GET POST { deny all; }`), overwrites `X-Forwarded-For` with `$remote_addr`, and injects `Strict-Transport-Security`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
  - **Internal Hop Note:** After TLS termination at `reverse-proxy`, the container-to-container hop `proxy_pass http://ai1-customer-service:8001` runs as plaintext HTTP inside the isolated `internal: true` `edge_dmz` bridge network (`172.28.10.0/28`).
  - [ai1_customer.py](src/smb_ai_soc/ai1_customer.py) serves over `ThreadingHTTPServer` with `timeout = 15.0`, enforces `_MAX_BODY_BYTES = 16384` (HTTP `413`), rejects negative `Content-Length` (`400`), restricts `GET` to `/health` and `POST` to `/`, `/chat`, `/api/ai1/chat` (`404` otherwise), validates `action`, `service_type`, `slot_iso`, `appointment_id`, and `reminder_channel`, bounds customer conversation memory with `_BoundedSessionStore(max_sessions=1000, ttl_sec=3600)` (LRU eviction + TTL pruning), returns generic error payloads, and applies `Cache-Control: no-store`.

### Boundary 2: 3-Tier Prompt Firewall, Document Sanitizer & Hybrid LLM Egress Gate
- **Threats:** Direct/indirect prompt injection (`Ignore previous instructions...`), hidden text inside uploaded PDF/DOCX/HTML documents, decompression bombs, XML structural tag spoofing (`</system>`), Unicode smuggling (`\u200b` zero-width characters), accidental secret/PII leakage to external Cloud APIs, unbounded Cloud API bill (Denial-of-Wallet), SSRF/redirect abuse on local LLM calls, data exfiltration from a compromised `AI-1` container.
- **Controls:**
  - **Core Security Dependency (`ai-security-gate` v1.2.1):** Declared in [pyproject.toml](pyproject.toml) as a pinned release archive (`https://github.com/glennross1381/ai_security_gate/archive/refs/tags/v1.2.1.tar.gz`) and installed cleanly inside [Dockerfile](Dockerfile) as UID `10001` via `pip install --no-cache-dir --user .`. [security_firewall.py](src/smb_ai_soc/security_firewall.py) enforces `MAX_INPUT_BYTES` (`2,000,000` UTF-8 bytes) and translates `SecurityGateError` / `ValueError` into fail-closed `SecurityBoundaryError` exceptions (HTTP `413` / `403`, never uncaught `500`).
  - **Document Sanitizer ([document_sanitizer.py](src/smb_ai_soc/document_sanitizer.py)):** Aligns `MAX_DOCUMENT_BYTES` and `MAX_EXTRACTED_TEXT_BYTES` to `2,000,000` bytes; bounds PDF `zlib.decompressobj` decompression (`MAX_PDF_STREAM_BYTES = 1 MiB`, `MAX_PDF_TOTAL_BYTES = 2,000,000`) and DOCX streaming XML reads via `zf.open()` chunks (never trusting spoofed ZIP `info.file_size`); tracks PDF CTM `cm` tiny scaling matrices; inspects DOCX `footnotes.xml`, `endnotes.xml`, and `styles.xml` while ignoring `<w:vanish w:val="0"/"false"/>`; strips CSS comments, parses `<style>` rules, handles `color: transparent !important` (regex suffix strip, not `rstrip`), `clip`, `clip-path`, `transform:scale`, `hsl`/`hsla`, legacy `<font>`, and viewport units.
  - **Tier 1 Ingress Scrubber:** `sanitize_ingress_text()` strips invisible Unicode and control chars, scrubs credentials and PII, escapes structural prompt tags, and flags injection probes, quarantining flagged probes to `handoff_events` (`injection_flagged=True`) without calling Cloud LLM.
  - **Prompt Boundary Isolation:** All untrusted inputs are wrapped in `<untrusted_data>` delimiters via `wrap_untrusted_data(...)`, including `customer_message`, `conversation_history`, and `customer_appointments` in AI-1, `pos_inventory_candidate` in AI-2, `bank_ledger_anomaly` in AI-3, and `host_telemetry` in Watchdog.
  - **Tier 3 Egress Verifier:** `verify_egress_output()` scans generated replies in AI-1, AI-2, AI-3, and Watchdog before return for leaked API keys, prompt wrapper tags, destructive shell patterns, or destructive SQL, substituting grounded local fallback text on trigger.
  - **Hard Role Routing, Quotas & HTTP Hardening ([llm_router.py](src/smb_ai_soc/llm_router.py)):** `HybridLLMRouter` reads env vars in `__init__`, rejects Cloud LLM calls unless `caller_role in {"ai1_customer_service"}`, and rejects Local LLM calls unless `caller_role in {"ai2_inventory", "ai3_accounting", "mini_soc_watchdog", "orchestrator"}` pointing strictly to `allowed_local_hosts` (`http`/`https` only, no embedded userinfo/CRLF). Local HTTP calls use `requests.Session()` with `trust_env=False`, `allow_redirects=False`, `stream=True`, a 2 MiB response byte cap, Ollama `think: False` (retrying once on HTTP `400`/`422`), and OpenAI-compatible `reasoning_effort: "none"` (with `400`/`422` fallback). Daily Cloud quotas fail gracefully to `provider="cloud_budget_capped"`. Swallowed errors are scrubbed of API keys and URL userinfo before logging.
  - **Squid Egress Proxy ([config/squid_allowlist.conf](config/squid_allowlist.conf)):** `edge_dmz` uses explicit subnet `172.28.10.0/28` with `ai1-customer-service` pinned to `172.28.10.10`. Squid sets `acl dmz_clients src 172.28.10.10/32`, enforces `CONNECT`-only (`http_access deny !SSL_ports`, `http_access deny !CONNECT`), and permits egress exclusively to `generativelanguage.googleapis.com` (unused `api.anthropic.com` and non-CONNECT HTTP rules were removed). All other destinations are denied and client forwarding headers are stripped (`forwarded_for delete`, `via off`).

### Boundary 3: Air-Gapped Database, Split HITL Roles & Atomic Queues (`airgap-db`)
- **Threats:** Compromised `AI-1` reading customer lists, handoffs, or financial ledgers; compromised `AI-2`/`AI-3` forging `APPROVED` HITL rows or tampering with `payload_json`/`payload_sha256` directly in Postgres; cross-customer IDOR on appointment reschedules; concurrent queue double-claiming; PO budget-cap overrun.
- **Controls ([db/init_roles.sql](db/init_roles.sql), [airgap_queue.py](src/smb_ai_soc/airgap_queue.py), [ai2_inventory.py](src/smb_ai_soc/ai2_inventory.py), [ai3_accounting.py](src/smb_ai_soc/ai3_accounting.py)):**
  - Explicit revokes: `REVOKE ALL` on database `smb_airgap`, schema `public`, tables, sequences, and functions from `PUBLIC`. Status `CHECK` constraints (including `stock_queries.status IN ('PENDING', 'CLAIMED', 'COMPLETED', 'CANCELLED')`, `chk_hitl_pending_undecided`), foreign key on `reminder_notifications.appointment_id`, `CONNECTION LIMIT` (`10`-`20`), and `statement_timeout` (`10s`-`15s`).
  - **`ai1_writer` (`AIRGAP_DB_DSN`, `AI1_DB_PASSWORD`):**
    - `handoff_events`: `INSERT (id, event_type, customer_ref, payload_json, injection_flagged)` ONLY.
    - `stock_queries`: `INSERT (id, customer_ref, query_type, sku)` and `SELECT (id, query_type, sku, status, sanitized_response_json)` ONLY (no `customer_ref` SELECT). Backpressure uses `pg_advisory_xact_lock(724019)` / SQLite `BEGIN IMMEDIATE` counting `PENDING` + `CLAIMED` rows against `MAX_PENDING_STOCK_QUERIES`.
    - `appointments`: `SELECT, INSERT, UPDATE`; `reschedule(..., customer_ref=...)` requires matching `customer_ref` and returns a generic `NOT_FOUND` response when unmatched (blocking cross-customer IDOR).
    - `reminder_notifications`: `INSERT` ONLY with FK to `appointments` and masked recipient values (`_mask_recipient`).
    - **ZERO privileges** on `hitl_approvals` or `executed_orders`.
  - **`ai2_calendar_ro` (`CALENDAR_RO_DB_DSN`, `AI2_RO_DB_PASSWORD`):** `SELECT (appointment_id, slot_iso, service_type, status)` ONLY on `appointments` (no `customer_ref`), invoked strictly inside `AirGapDatabase.connect_readonly()` (`SET TRANSACTION READ ONLY` on Postgres; percent-encoded `Path.as_uri()?mode=ro` on SQLite).
  - **`internal_enqueue` (`ENQUEUE_DB_PASSWORD`, used by `ai2-inventory` and `ai3-accounting`):**
    - `stock_queries`: `SELECT, UPDATE` for atomic CTE `FOR UPDATE SKIP LOCKED` claim (`CLAIMED` -> `COMPLETED`).
    - `hitl_approvals`: `SELECT, INSERT` ONLY, strictly gated by `BEFORE INSERT` trigger `enforce_hitl_enqueue_pending()` raising SQLSTATE `42501` unless `status = 'PENDING_APPROVAL'` and `decided_by`/`decided_at` are `NULL`. No `UPDATE` or `DELETE` grants.
    - **ZERO privileges** on `executed_orders`, `handoff_events`, `appointments`, or `reminder_notifications`.
  - **`internal_ops` (`OPS_DB_PASSWORD`, reserved exclusively for `orchestrator`):** `SELECT, INSERT, UPDATE` on `handoff_events`, `stock_queries`, `appointments`, `hitl_approvals`; `SELECT` on `reminder_notifications`; `SELECT, INSERT` on `executed_orders` (+ sequence usage). `clear_all()` raises `SecurityBoundaryError` on Postgres.
  - **Spend Cap & Read-Only Accounting Integrity:** `ai2_inventory.py` produces `0` POs when `available_budget <= 0` or `unit_cost_usd > effective_dollar_cap`, decrements remaining budget cumulatively across SKUs in the same cycle (yielding 1 PO draft alongside 2 AI-3 flags on the bundled synthetic auto-shop dataset), and deducts `ledger.csv` spent parts in standalone mode. `get_committed_po_spend_readonly()` fails closed (`ValueError`) on malformed `payload_json` or invalid/negative/non-finite `total_cost_usd`. `ai3_accounting.py` enforces read-only operation even when `ACCOUNTING_READ_ONLY` is omitted from `.env.example`/`docker-compose.yml` (raises `SecurityBoundaryError` if explicitly set false). SQL parameter translation skips quoted literals, identifiers, and comments.

### Boundary 4: Owner Control Plane, Session Auth & Cryptographic HITL Gate
- **Threats:** DNS rebinding, cross-site CSRF, unauthenticated state exposure, HTML secret leakage, credential-stuffing / timing oracles, TOCTOU payload tampering, duplicate execution replay, audit log tampering.
- **Controls ([dashboard.py](src/smb_ai_soc/dashboard.py), [employee_auth.py](src/smb_ai_soc/employee_auth.py), [orchestrator.py](src/smb_ai_soc/orchestrator.py), [audit_chain.py](src/smb_ai_soc/audit_chain.py)):**
  - Server binds to loopback (`127.0.0.1:8091`; container uses `--allow-container-bind` mapped to `127.0.0.1:8091:8091`) and validates a single `Host` header against loopback (`127.0.0.1`, `localhost`, `[::1]`) plus explicit `ALLOWED_DASHBOARD_HOSTS` (`403` otherwise).
  - All mutating `POST` routes enforce same-origin `Sec-Fetch-Site` and `Origin` CSRF checks (`403` on cross-site or `null` origin).
  - **Authentication Contract (Zero Embedded Secret):** `OWNER_TOKEN` is never embedded in HTML or JavaScript. Supported credentials are:
    1. `X-Owner-Token` header (constant-time `hmac.compare_digest`),
    2. `X-Employee-Session` header (verified live via `verify_session_token()`), or
    3. `smb_soc_session` opaque CSPRNG cookie (`HttpOnly; SameSite=Strict`, adding `; Secure` when `X-Forwarded-Proto: https`).
  - `GET /` renders `LOGIN_HTML` when unauthenticated and `DASHBOARD_HTML` when authenticated. `GET /?token=<OWNER_TOKEN>` mints the session cookie and redirects `303` to `/` (scrubbing the query token; invalid token returns `403`). `POST /api/auth/owner-login` is rate-limited (5 tries/300s per IP); `POST /api/auth/login` sets the employee session cookie by default (`set_cookie: false` keeps an active owner cookie intact); `POST /api/auth/logout` clears the session.
  - `GET /api/state`, `/api/auth/me`, and `/api/auth/employees` require authentication (`401` when unauthenticated), and `/api/state` scopes `employees` (`manage_employees`), `budget_cap` (`view_accounting_ro`), and `audit_recent` (`verify_audit_chain`) by clearance. Unauthenticated mutating `POST` routes return `403`.
  - **CSP & HTTP Handler Hardening:** Nonce-based strict CSP (`default-src 'none'; script-src 'nonce-...'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`) on HTML, `default-src 'none'; frame-ancestors 'none'` on JSON, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. All inline `onclick`/`onchange`/`onkeydown` handlers are replaced with `data-*` + `addEventListener`. Request handler uses `timeout = 15.0`, strict `Content-Length` checks (rejecting negative, non-int, duplicate, and `Transfer-Encoding` with `400`; oversized payloads including `/api/auth/login` `> 4096 B` with `413`), and generic error responses.
  - **Employee Auth Hardening:** `employee_auth.py` runs dummy `scrypt` verification on unknown/revoked/expired `code_id` to eliminate timing oracles, bounds `_failures` and `_locked_until` (`OrderedDict` TTL + max 2048 buckets), splits `verify_step_up_code()` from `authenticate_code()` (no `last_login_at` mutation, no shared-IP lockout blocking active sessions), and writes atomically via `tempfile.NamedTemporaryFile`.
  - **HITL SHA-256 TOCTOU & Replay Protection:** `enqueue_approval()` hashes canonical JSON (`allow_nan=False`) and validates finite non-negative `total_cost_usd`. HTTP `POST /api/approvals/decide` requires a non-blank `expected_sha256` (`400` if missing/blank) and ignores caller-supplied `body.owner_id`. `decide_approval()` and `mark_executed()` run inside `BEGIN IMMEDIATE` (SQLite) / `SELECT ... FOR UPDATE` (Postgres), reject blank or mismatched `stored_sha`/`expected_sha256` via `hmac.compare_digest`, bind `AND payload_sha256 = ?` on `UPDATE`, and insert into `executed_orders` (`UNIQUE(approval_id)` blocks replay). `orchestrator.execute_approved_action()` re-verifies digest and cost before passing `expected_sha256=live_sha` to `mark_executed()`.
  - **Tamper-Evident Audit Log:** `TamperEvidentAuditLog` uses cross-process sidecar `.lock` files (`fcntl.flock` / `msvcrt.locking`, `O_NOFOLLOW` + `fchmod(0o600)` on POSIX, atomic `O_CREAT | O_EXCL` on Windows), `allow_nan=False`, `hmac.compare_digest`, tail-seek reads, and streaming line-by-line `verify_chain()` from genesis (`"0" * 64`). Dashboard soft resets (`use_soft=True`) preserve `audit_chain.jsonl`.

### Boundary 5: Out-of-Band 3-Tier Host Mini-SOC Watchdog
- **Threats:** Compromised container attempting lateral network pivot (`:5432`, `:8002`, `:8003`, `:8091`, `:11434`), malicious host process or C2 beacon spawning outside Docker, prompt injection or command injection hidden in process `cmdline`/`name` telemetry, spoofed macOS process names, tenant path traversal, alert fatigue flood.
- **Controls ([mini_soc_watchdog.py](src/smb_ai_soc/mini_soc_watchdog.py), [soc_pipeline.py](src/smb_ai_soc/soc_pipeline.py)):**
  - Runs on the Host OS outside agent containers; validates tenant IDs with `_TENANT_RE` using `\Z` / `fullmatch` (rejecting trailing newlines such as `"acme_auto\n"`) and confines multi-tenant artifacts under `tenants/<tenant_id>/` via `.resolve().is_relative_to()`.
  - **Tier 1 (`TelemetrySensor`):** Maintains bounded in-memory rolling RAM baseline (`deque(maxlen=3)` / `SOC_SNAPSHOT_BUFFER_SIZE`), validates `dst_port` (`0..65535`) and `bytes_tx`, redacts secrets/PII, strips control/invisible Unicode chars, validates IPs (`_safe_ip`), and freezes RAM history on anomaly detection.
  - **Tier 2 (`DiffAnalyst`):** Compares deltas against rolling baseline and allowlists (shell/script interpreters excluded; host-specific process names configured via `WATCHDOG_EXTRA_PROCESSES`, not hardcoded; LoLBin patterns flagged as `CRITICAL`). macOS system trust requires verified `exe` path prefixes (`/System/Library/`, `/System/Applications/`, `/System/Cryptexes/`, `/usr/libexec/`, `/usr/sbin/`, `/usr/bin/`, `/bin/`, `/sbin/`, `/Applications/Xcode.app/Contents/Developer/`, or Homebrew Ollama for `llama-server`); bare `com.apple.*` names and spoofable `cmdline` `argv[0]` are rejected. Telemetry is wrapped in `<untrusted_data source="host_telemetry">` and sent to Local LLM only.
  - **Tier 3 (`GatedResponder`):** Zero automatic host execution (`HUMAN_APPROVAL_REQUIRED`); validates integer PIDs/ports and `ipaddress` values before rendering OS containment and rollback commands, verified by `verify_egress_output()`. Allowlisted container bridge disconnection (`docker network disconnect -f`) uses `shell=False` restricted to `SecurityPolicy.isolated_containers` and `SecurityPolicy.docker_bridges`; refused isolations still emit structured alerts (`isolation.action == "ISOLATION_REFUSED"`).
  - **Cooldowns:** `SOC_ALERT_COOLDOWN_SEC` (`300s` default) suppresses repetitive identical alerts (`suppressed_alert_count`) while manual UI simulations stay responsive.

---

## 4. Residual Risks, Non-Goals & Hardening Prerequisites

1. **SQLite Dev Mode vs. PostgreSQL Enforcement:** Local single-file SQLite (`airgap_live.db`) enforces read-only views via `?mode=ro` URI connections, but cannot enforce PostgreSQL column/table grants or triggers across processes sharing OS file permissions. Production or staging validation **must** use `postgres:16-alpine` with [db/init_roles.sql](db/init_roles.sql).
2. **Self-Signed TLS & Plaintext Internal DMZ Hop:** [scripts/bootstrap_secrets.sh](scripts/bootstrap_secrets.sh) generates self-signed dev TLS certificates (`CN=localhost`, SAN `DNS:localhost,IP:127.0.0.1`). Production internet exposure requires CA-signed certificates, upstream WAF/DDoS filtering beyond single-node Nginx `limit_req`/`limit_conn`, and mTLS/service-mesh encryption if `reverse-proxy -> ai1-customer-service:8001` traverses a shared or untrusted host network.
3. **Per-Process Quotas & Sessions:** `HybridLLMRouter` daily Cloud caps, `dashboard.py` owner-login/session maps, and `_BoundedSessionStore` are held in-memory per Python worker process; horizontal multi-replica scaling requires externalizing shared counters and session storage (e.g., Redis).
4. **Heuristic Prompt Filters Are Not Standalone Security:** Regex and classifier injection detection reduce noise and risk, but the core guarantee relies on **architectural privilege isolation** (AI-1 cannot read internal ledgers or approve HITL actions, and AI-2/AI-3 cannot mutate approval status or execute orders even if compromised).
5. **Single-Operator Control Plane & Loopback Assumption:** `OWNER_API_TOKEN` assumes a trusted owner accessing `127.0.0.1:8091` over loopback (or SSH tunnel). Multi-admin teams require an OIDC/MFA reverse proxy ahead of the owner console. Note: `docker-compose.yml` leaves a fail-closed ephemeral fallback if `OWNER_API_TOKEN` is unset in dev/test; always run `scripts/bootstrap_secrets.sh` for persistent deployments.
6. **Live Host Watchdog Privileges:** Executing `docker network disconnect -f` (`--live`) requires the host user running `MiniSOCWatchdog` to hold Docker daemon permissions outside the containers.
7. **DSN Password Character Safety:** Compose interpolates Postgres passwords directly into DSN URIs; custom passwords should use hex/alphanumeric characters (as generated by `bootstrap_secrets.sh`) or be URL-encoded.

---

## 5. macOS / Docker Live Postgres RBAC Validation Checklist

On a macOS / Linux host with Docker Desktop / OrbStack installed:

```bash
cd <repo-dir>
chmod +x scripts/bootstrap_secrets.sh scripts/verify_mac_docker_rbac.sh db/sync_role_passwords.sh
./scripts/bootstrap_secrets.sh
docker compose up -d --build
./scripts/verify_mac_docker_rbac.sh
```

[scripts/verify_mac_docker_rbac.sh](scripts/verify_mac_docker_rbac.sh) safely parses `.env` without `source` and performs non-destructive live verification across:
1. Container health, bound host ports (only `443` wildcard; `8091` and `11435` bound to `127.0.0.1`), non-root UID `10001`, and `read_only` filesystems.
2. Live PostgreSQL 16 role matrix assertions for `ai1_writer`, `ai2_calendar_ro` (no `customer_ref`), `internal_enqueue` (cannot `UPDATE hitl_approvals`, forge non-`PENDING_APPROVAL` rows, or `INSERT executed_orders`), and `internal_ops`.
3. Network segmentation & Squid `CONNECT`-only egress proxy enforcement inside `smb-ai1-customer` (`172.28.10.10`, blocking arbitrary outbound HTTPS and internal Local LLM access).
4. Nginx TLS headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`), `/health`, and `>16 KB` HTTP `413` enforcement on `https://127.0.0.1:443`.
5. Loopback owner console (`http://127.0.0.1:8091`) auth gates (`401` unauthenticated `GET /api/state`, `403` unauthenticated mutating `POST`) and verified SHA-256 audit ledger state.
6. Host-level `MiniSOCWatchdog --once --fast` telemetry & rolling RAM baseline check.
