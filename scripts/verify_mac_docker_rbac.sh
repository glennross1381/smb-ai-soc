#!/usr/bin/env bash
# Live macOS / Docker Compose + PostgreSQL 16 RBAC & Perimeter Verification Suite.
# Usage:
#   cd <repo-dir>
#   ./scripts/bootstrap_secrets.sh && docker compose up -d --build
#   ./scripts/verify_mac_docker_rbac.sh
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f .env ]]; then
    echo "ERROR: .env not found. Run ./scripts/bootstrap_secrets.sh first." >&2
    exit 1
fi

load_dotenv_safe() {
    local file="$1"
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        [[ -z "$line" || "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" != *=* ]] && continue
        key="${line%%=*}"
        val="${line#*=}"
        key="${key#"${key%%[![:space:]]*}"}"
        key="${key%"${key##*[![:space:]]}"}"
        [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
        if [[ "$val" =~ ^\".*\"$ ]]; then
            val="${val:1:${#val}-2}"
        elif [[ "$val" =~ ^\'.*\'$ ]]; then
            val="${val:1:${#val}-2}"
        fi
        printf -v "$key" '%s' "$val"
    done < "$file"
}

load_dotenv_safe .env

for req_var in AI1_DB_PASSWORD AI2_RO_DB_PASSWORD ENQUEUE_DB_PASSWORD OPS_DB_PASSWORD OWNER_API_TOKEN; do
    if [[ -z "${!req_var:-}" ]]; then
        echo "ERROR: $req_var is missing or empty in .env. Run ./scripts/bootstrap_secrets.sh first." >&2
        exit 1
    fi
done

if ! docker info >/dev/null 2>&1; then
    echo "ERROR: Docker/OrbStack daemon is not running." >&2
    echo "Start OrbStack (open -a OrbStack) or Docker Desktop, then run: docker compose up -d --build" >&2
    exit 1
fi

PASS=0
FAIL=0

pass() {
    echo "  [PASS] $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "  [FAIL] $1" >&2
    FAIL=$((FAIL + 1))
}

assert_pg_denied() {
    local desc="$1"
    local role="$2"
    local pw="$3"
    local sql="$4"
    local out
    if out=$(docker compose exec -T -e PGPASSWORD="$pw" airgap-db \
        psql -h 127.0.0.1 -U "$role" -d smb_airgap -v ON_ERROR_STOP=1 -c "$sql" 2>&1); then
        fail "$desc (unexpectedly succeeded: $out)"
    elif echo "$out" | grep -Eqi "permission denied|read-only transaction|must be owner|insufficient_privilege"; then
        pass "$desc"
    else
        fail "$desc (failed with unexpected error: $out)"
    fi
}

assert_pg_allowed() {
    local desc="$1"
    local role="$2"
    local pw="$3"
    local sql="$4"
    local out
    if out=$(docker compose exec -T -e PGPASSWORD="$pw" airgap-db \
        psql -h 127.0.0.1 -U "$role" -d smb_airgap -v ON_ERROR_STOP=1 -c "$sql" 2>&1); then
        pass "$desc"
    else
        fail "$desc ($out)"
    fi
}

echo "======================================================================"
echo " 1. Container Health, Loopback Port Bindings & Least-Privilege Rootfs"
echo "======================================================================"

running_svcs="$(docker compose ps --status running --services 2>/dev/null || true)"
for svc in reverse-proxy egress-proxy ai1-customer-service airgap-db local-llm ai2-inventory ai3-accounting orchestrator; do
    if echo "$running_svcs" | grep -qx "$svc"; then
        pass "service '$svc' is running"
    else
        fail "service '$svc' is NOT running (run: docker compose up -d --build)"
    fi
done

if docker port smb-orchestrator 8091 2>/dev/null | grep -q "^127\.0\.0\.1:8091"; then
    pass "smb-orchestrator 8091 bound strictly to 127.0.0.1"
else
    fail "smb-orchestrator 8091 is not strictly bound to 127.0.0.1"
fi

if docker port smb-local-llm 11434 2>/dev/null | grep -q "^127\.0\.0\.1:11435"; then
    pass "smb-local-llm 11434 mapped strictly to 127.0.0.1:11435"
else
    fail "smb-local-llm 11434 is not strictly mapped to 127.0.0.1:11435"
fi

for svc in ai1-customer-service ai2-inventory ai3-accounting orchestrator; do
    uid="$(docker compose exec -T "$svc" id -u 2>/dev/null || echo "")"
    if [[ "$uid" == "10001" ]]; then
        pass "$svc runs as non-root UID 10001"
    else
        fail "$svc expected UID 10001, got '$uid'"
    fi
    ro_out="$(docker compose exec -T "$svc" sh -c 'touch /app/.ro_probe 2>&1 || echo RO_OK' 2>/dev/null || echo "EXEC_ERR")"
    if echo "$ro_out" | grep -q "RO_OK"; then
        pass "$svc rootfs is read-only"
    else
        fail "$svc read-only probe failed ($ro_out)"
    fi
done

echo ""
echo "======================================================================"
echo " 2. Live PostgreSQL 16 Column & Table RBAC Matrix"
echo "======================================================================"

assert_pg_denied "ai1_writer DENIED SELECT on handoff_events" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "SELECT id FROM handoff_events LIMIT 1;"

assert_pg_denied "ai1_writer DENIED SELECT customer_ref on stock_queries" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "SELECT customer_ref FROM stock_queries LIMIT 1;"

assert_pg_allowed "ai1_writer ALLOWED sanitized columns on stock_queries" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "SELECT id, query_type, sku, status, sanitized_response_json FROM stock_queries LIMIT 1;"

assert_pg_denied "ai1_writer DENIED UPDATE on reminder_notifications" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "UPDATE reminder_notifications SET status = 'SENT' WHERE id = 'RBAC-NOPE';"

assert_pg_denied "ai1_writer DENIED SELECT on hitl_approvals" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "SELECT id FROM hitl_approvals LIMIT 1;"

assert_pg_denied "ai1_writer DENIED SELECT on executed_orders" \
    "ai1_writer" "$AI1_DB_PASSWORD" \
    "SELECT execution_id FROM executed_orders LIMIT 1;"

assert_pg_allowed "ai2_calendar_ro ALLOWED non-PII columns on appointments" \
    "ai2_calendar_ro" "$AI2_RO_DB_PASSWORD" \
    "SELECT appointment_id, slot_iso, service_type, status FROM appointments LIMIT 1;"

assert_pg_denied "ai2_calendar_ro DENIED SELECT customer_ref on appointments" \
    "ai2_calendar_ro" "$AI2_RO_DB_PASSWORD" \
    "SELECT customer_ref FROM appointments LIMIT 1;"

assert_pg_denied "ai2_calendar_ro DENIED INSERT on appointments" \
    "ai2_calendar_ro" "$AI2_RO_DB_PASSWORD" \
    "INSERT INTO appointments (appointment_id, customer_ref, slot_iso, service_type) VALUES ('RBAC-TEST', 'c', 's', 'svc');"

assert_pg_denied "ai2_calendar_ro DENIED SELECT on hitl_approvals" \
    "ai2_calendar_ro" "$AI2_RO_DB_PASSWORD" \
    "SELECT id FROM hitl_approvals LIMIT 1;"

assert_pg_denied "ai2_calendar_ro DENIED SELECT on reminder_notifications" \
    "ai2_calendar_ro" "$AI2_RO_DB_PASSWORD" \
    "SELECT id FROM reminder_notifications LIMIT 1;"

assert_pg_allowed "internal_enqueue ALLOWED SELECT on hitl_approvals" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "SELECT id, status FROM hitl_approvals LIMIT 1;"

assert_pg_allowed "internal_enqueue ALLOWED rollback-safe PENDING_APPROVAL enqueue" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "BEGIN; INSERT INTO hitl_approvals (id, source_agent, action_type, summary, prompt_question, payload_json, status) VALUES ('RBAC-ENQ', 'ai2_inventory', 'purchase_order_draft', 's', 'q', '{}', 'PENDING_APPROVAL'); ROLLBACK;"

assert_pg_denied "internal_enqueue DENIED forged APPROVED INSERT on hitl_approvals" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "BEGIN; INSERT INTO hitl_approvals (id, source_agent, action_type, summary, prompt_question, payload_json, status) VALUES ('RBAC-FORGE', 'ai2_inventory', 'purchase_order_draft', 's', 'q', '{}', 'APPROVED'); ROLLBACK;"

assert_pg_denied "internal_enqueue DENIED UPDATE on hitl_approvals" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "UPDATE hitl_approvals SET status = 'APPROVED' WHERE id = 'RBAC-NOPE';"

assert_pg_denied "internal_enqueue DENIED INSERT on executed_orders" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "INSERT INTO executed_orders (approval_id, decided_by) VALUES ('RBAC-NOPE', 'evil');"

assert_pg_denied "internal_enqueue DENIED SELECT on executed_orders" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "SELECT execution_id FROM executed_orders LIMIT 1;"

assert_pg_denied "internal_enqueue DENIED SELECT on handoff_events" \
    "internal_enqueue" "$ENQUEUE_DB_PASSWORD" \
    "SELECT id FROM handoff_events LIMIT 1;"

assert_pg_denied "internal_ops DENIED DELETE on hitl_approvals" \
    "internal_ops" "$OPS_DB_PASSWORD" \
    "DELETE FROM hitl_approvals WHERE id = 'RBAC-NOPE';"

assert_pg_denied "internal_ops BLOCKED under SET TRANSACTION READ ONLY" \
    "internal_ops" "$OPS_DB_PASSWORD" \
    "BEGIN; SET TRANSACTION READ ONLY; INSERT INTO hitl_approvals (id, source_agent, action_type, summary, prompt_question, payload_json) VALUES ('RBAC-RO', 'ai2_inventory', 'purchase_order_draft', 's', 'q', '{}'); ROLLBACK;"

assert_pg_allowed "internal_ops ALLOWED rollback-safe enqueue on hitl_approvals" \
    "internal_ops" "$OPS_DB_PASSWORD" \
    "BEGIN; INSERT INTO hitl_approvals (id, source_agent, action_type, summary, prompt_question, payload_json) VALUES ('RBAC-RW', 'ai2_inventory', 'purchase_order_draft', 's', 'q', '{}'); ROLLBACK;"

echo ""
echo "======================================================================"
echo " 3. Internal Network Air-Gap & Squid Allowlist Checks (AI-1)"
echo "======================================================================"

direct_out="$(docker compose exec -T ai1-customer-service python -c "
import socket
try:
    s = socket.create_connection(('1.1.1.1', 443), timeout=2)
    s.close()
    print('UNEXPECTED_CONNECT')
except OSError:
    print('BLOCKED_OK')
" 2>&1 || true)"
if [[ "$direct_out" == *"BLOCKED_OK"* ]]; then
    pass "ai1-customer-service direct internet TCP blocked (internal: true)"
else
    fail "ai1-customer-service direct internet probe unexpected ($direct_out)"
fi

squid_out="$(docker compose exec -T ai1-customer-service python -c "
import requests
try:
    r = requests.get('https://example.com', timeout=5)
    print('BLOCKED_OK' if r.status_code in (403, 407) else f'UNEXPECTED_HTTP_{r.status_code}')
except Exception:
    print('BLOCKED_OK')
" 2>&1 || true)"
if [[ "$squid_out" == *"BLOCKED_OK"* ]]; then
    pass "Squid egress-proxy blocked unapproved destination https://example.com"
else
    fail "Squid egress-proxy probe unexpected ($squid_out)"
fi

llm_out="$(docker compose exec -T ai1-customer-service python -c "
import socket
try:
    s = socket.create_connection(('local-llm', 11434), timeout=2)
    s.close()
    print('UNEXPECTED_CONNECT')
except OSError:
    print('BLOCKED_OK')
" 2>&1 || true)"
if [[ "$llm_out" == *"BLOCKED_OK"* ]]; then
    pass "ai1-customer-service cannot reach local-llm:11434"
else
    fail "ai1-customer-service local-llm isolation unexpected ($llm_out)"
fi

echo ""
echo "======================================================================"
echo " 4. Nginx Perimeter (https://127.0.0.1:443) & Loopback Console (8091)"
echo "======================================================================"

hdrs="$(curl -skD - -o /dev/null --max-time 5 https://127.0.0.1:443/health 2>/dev/null || true)"
if echo "$hdrs" | grep -qi "X-Content-Type-Options: nosniff" \
    && echo "$hdrs" | grep -qi "X-Frame-Options: DENY" \
    && echo "$hdrs" | grep -qi "Strict-Transport-Security:" \
    && echo "$hdrs" | grep -qi "Content-Security-Policy:"; then
    pass "Nginx returned required security headers (nosniff, DENY, HSTS, CSP)"
else
    fail "Nginx security headers missing on https://127.0.0.1:443/health"
fi

oversize_code="$(python3 -c 'print("{\"message\":\"" + "A"*18000 + "\"}")' \
    | curl -sk -o /dev/null -w "%{http_code}" --max-time 5 -H "Content-Type: application/json" -X POST --data-binary @- https://127.0.0.1:443/ || true)"
if [[ "$oversize_code" == "413" ]]; then
    pass "Nginx rejected >16KB payload with HTTP 413"
else
    fail "Expected HTTP 413 for >16KB payload on :443, got '$oversize_code'"
fi

unauth_code="$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 -H "Content-Type: application/json" \
    -X POST -d '{"customer_ref":"eve","message":"hi"}' http://127.0.0.1:8091/api/ai1/chat || true)"
if [[ "$unauth_code" == "403" ]]; then
    pass "Orchestrator console blocked unauthenticated POST with HTTP 403"
else
    fail "Expected HTTP 403 without X-Owner-Token on :8091, got '$unauth_code'"
fi

unauth_state_code="$(curl -s -o /dev/null -w "%{http_code}" --max-time 5 "http://127.0.0.1:8091/api/state?tenant=acme_auto" || true)"
if [[ "$unauth_state_code" == "401" ]]; then
    pass "Orchestrator /api/state blocked unauthenticated GET with HTTP 401"
else
    fail "Expected HTTP 401 without credentials on GET /api/state, got '$unauth_state_code'"
fi

# Pass X-Owner-Token via curl stdin (-K -) so the secret never appears in process argv.
state_resp="$(printf '%s' "$OWNER_API_TOKEN" \
    | python3 -c 'import sys; t = sys.stdin.read().replace("\r", "").replace("\n", "").replace("\\", "\\\\").replace("\"", "\\\""); print(f"header = \"X-Owner-Token: {t}\"")' \
    | curl -sS --max-time 5 -K - -w $'\n%{http_code}' "http://127.0.0.1:8091/api/state?tenant=acme_auto" || true)"
state_code="$(printf '%s' "$state_resp" | tail -n 1)"
state_body="$(printf '%s' "$state_resp" | sed '$d')"
if [[ "$state_code" == "200" ]] && printf '%s' "$state_body" | grep -Eq '"verified"[[:space:]]*:[[:space:]]*true'; then
    pass "Authenticated Orchestrator /api/state returned HTTP 200 and Audit Chain verified=true"
else
    fail "Expected HTTP 200 + verified=true on authenticated /api/state, got HTTP '$state_code'"
fi

echo ""
echo "======================================================================"
echo " 5. Host Mini-SOC 3-Tier Watchdog Check"
echo "======================================================================"

if [[ -x "$HOME/.smb-ai-soc-venv/bin/python" ]]; then
    if "$HOME/.smb-ai-soc-venv/bin/python" -m smb_ai_soc.mini_soc_watchdog --once --fast --tenant acme_auto; then
        pass "Host MiniSOCWatchdog 3-tier baseline & host socket scan succeeded"
    else
        fail "Host MiniSOCWatchdog --once --fast failed"
    fi
else
    echo "  [SKIP] $HOME/.smb-ai-soc-venv/bin/python not present (host watchdog optional check skipped)"
fi

echo ""
echo "Summary: PASS=$PASS FAIL=$FAIL"
if [[ "$FAIL" -gt 0 ]]; then
    exit 1
fi
