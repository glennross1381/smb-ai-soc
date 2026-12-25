#!/usr/bin/env bash
# Generate .env random DB passwords + self-signed dev TLS certs and validate Compose config.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$ROOT_DIR/.env"
CERTS_DIR="$ROOT_DIR/nginx/certs"

umask 077

gen_pw() {
    python3 -c "import secrets; print(secrets.token_hex(20))"
}

ensure_env_secret() {
    local key="$1"
    if ! grep -Eq "^${key}=.+" "$ENV_FILE"; then
        if grep -Eq "^${key}=" "$ENV_FILE"; then
            python3 - "$ENV_FILE" "$key" "$(gen_pw)" <<'PYEOF'
import sys
from pathlib import Path

env_path = Path(sys.argv[1])
key, token = sys.argv[2], sys.argv[3]
lines = [line for line in env_path.read_text(encoding="utf-8").splitlines() if not line.startswith(f"{key}=")]
lines.append(f"{key}={token}")
env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PYEOF
        else
            printf '\n%s=%s\n' "$key" "$(gen_pw)" >> "$ENV_FILE"
        fi
        chmod 600 "$ENV_FILE"
        echo "Updated $ENV_FILE with missing ${key} (chmod 600)."
    fi
}

chmod +x "$ROOT_DIR/db/sync_role_passwords.sh" "$ROOT_DIR/Start_SMB_Dashboard.command"

if [[ ! -f "$ENV_FILE" ]]; then
    cat > "$ENV_FILE" <<EOF
GEMINI_API_KEY=
CLOUD_LLM_MODEL=gemini-3.1-flash-lite
LOCAL_LLM_URL=http://127.0.0.1:11435
LOCAL_LLM_MODEL=qwen2.5:14b
POSTGRES_SUPER_PASSWORD=$(gen_pw)
AI1_DB_PASSWORD=$(gen_pw)
AI2_RO_DB_PASSWORD=$(gen_pw)
ENQUEUE_DB_PASSWORD=$(gen_pw)
OPS_DB_PASSWORD=$(gen_pw)
OWNER_API_TOKEN=$(gen_pw)
MAX_PO_UNITS_PER_SKU=250
MAX_PO_AMOUNT_USD=2500.00
MONTHLY_PARTS_BUDGET_USD=4500.00
DAILY_CLOUD_CALL_LIMIT=250
DAILY_CLOUD_CHAR_LIMIT=300000
MAX_PENDING_STOCK_QUERIES=500
SOC_SNAPSHOT_BUFFER_SIZE=3
SOC_ALERT_COOLDOWN_SEC=300
EOF
    chmod 600 "$ENV_FILE"
    echo "Created $ENV_FILE with randomized DB credentials (chmod 600)."
else
    ensure_env_secret "ENQUEUE_DB_PASSWORD"
    ensure_env_secret "OWNER_API_TOKEN"
fi

mkdir -p "$CERTS_DIR"
if [[ ! -f "$CERTS_DIR/server.crt" || ! -f "$CERTS_DIR/server.key" ]]; then
    openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
        -keyout "$CERTS_DIR/server.key" \
        -out "$CERTS_DIR/server.crt" \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
    chmod 600 "$CERTS_DIR/server.key"
    echo "Generated local self-signed TLS certs in $CERTS_DIR."
fi

if command -v docker >/dev/null 2>&1; then
    cd "$ROOT_DIR"
    docker compose config >/dev/null
    echo "docker compose config OK."
    echo "Start stack with: docker compose up -d --build"
else
    echo "docker CLI not found; skipped docker compose config check."
fi
