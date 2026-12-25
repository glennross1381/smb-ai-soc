#!/bin/sh
# Sync PostgreSQL role passwords from container environment variables.
# Runs automatically only on first empty volume init via /docker-entrypoint-initdb.d/.
# To rotate passwords on an existing volume after updating .env and recreating airgap-db:
#   docker compose exec -T airgap-db sh /docker-entrypoint-initdb.d/02_sync_role_passwords.sh
set -eu

sync_pw() {
    role_name="$1"
    env_var="$2"
    eval "pw_val=\${${env_var}:-}"
    if [ -n "$pw_val" ]; then
        # Read password via psql \getenv so it never appears in /proc/<pid>/cmdline.
        psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
\getenv pw ${env_var}
ALTER ROLE "${role_name}" WITH PASSWORD :'pw';
SQL
    fi
}

sync_pw "ai1_writer" "AI1_DB_PASSWORD"
sync_pw "ai2_calendar_ro" "AI2_RO_DB_PASSWORD"
sync_pw "internal_enqueue" "ENQUEUE_DB_PASSWORD"
sync_pw "internal_ops" "OPS_DB_PASSWORD"
