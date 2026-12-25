#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")" || exit 1
PORT=8091
URL="http://127.0.0.1:${PORT}"

if command -v docker >/dev/null 2>&1 && docker compose ps --status running --services 2>/dev/null | grep -qx "orchestrator"; then
    open "$URL"
    exit 0
fi

CACHE_DIR="${HOME}/.cache/smb-ai-soc"
LOG_FILE="${CACHE_DIR}/dashboard.log"
PID_FILE="${CACHE_DIR}/dashboard.pid"
mkdir -p "$CACHE_DIR"
chmod 700 "$CACHE_DIR"

if [ -f "$PID_FILE" ]; then
    OLD_PID="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then
        if ps -p "$OLD_PID" -o command= 2>/dev/null | grep -q "smb_ai_soc\.orchestrator"; then
            kill "$OLD_PID" 2>/dev/null || true
            sleep 0.5
        fi
    fi
    rm -f "$PID_FILE"
fi

nohup "$HOME/.smb-ai-soc-venv/bin/python" -m smb_ai_soc.orchestrator --web --host 127.0.0.1 --port "$PORT" >"$LOG_FILE" 2>&1 &
NEW_PID=$!
echo "$NEW_PID" > "$PID_FILE"

for _ in $(seq 1 20); do
    if curl -fsS --max-time 1 "${URL}/" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

open "$URL"
exit 0
