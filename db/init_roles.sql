-- Air-Gap Role & Table Isolation for SMB AI & Security System
-- Roles:
--   - `ai1_writer` (AI-1 Customer Service):
--       * INSERT-only on `handoff_events`
--       * INSERT + SELECT (sanitized columns only; no customer_ref) on `stock_queries`
--       * SELECT/INSERT/UPDATE on `appointments`
--       * INSERT-only on `reminder_notifications` (no SELECT/UPDATE/DELETE)
--       * ZERO privileges on `hitl_approvals` or `executed_orders`.
--   - `ai2_calendar_ro` (AI-2 Inventory calendar reader):
--       * SELECT (appointment_id, slot_iso, service_type, status) ONLY on `appointments` (no customer_ref).
--   - `internal_enqueue` (AI-2 Inventory + AI-3 Accounting):
--       * SELECT/UPDATE on `stock_queries` (atomic claim -> COMPLETED)
--       * SELECT/INSERT on `hitl_approvals`, strictly restricted by BEFORE INSERT trigger
--         to status = 'PENDING_APPROVAL' with NULL decision fields (no UPDATE/DELETE).
--       * ZERO privileges on `executed_orders`, `handoff_events`, `appointments`, `reminder_notifications`.
--   - `internal_ops` (Orchestrator HITL gateway ONLY):
--       * SELECT/INSERT/UPDATE on `handoff_events`, `stock_queries`, `appointments`, `hitl_approvals`
--       * SELECT on `reminder_notifications`
--       * SELECT/INSERT on `executed_orders` (+ sequence usage).

CREATE TABLE IF NOT EXISTS handoff_events (
    id UUID PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_type VARCHAR(64) NOT NULL,
    customer_ref VARCHAR(64) NOT NULL,
    payload_json JSONB NOT NULL,
    injection_flagged BOOLEAN NOT NULL DEFAULT FALSE,
    processed BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS stock_queries (
    id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    customer_ref VARCHAR(64) NOT NULL,
    query_type VARCHAR(32) NOT NULL,
    sku VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'CLAIMED', 'COMPLETED', 'CANCELLED')),
    sanitized_response_json JSONB,
    responded_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS appointments (
    appointment_id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    customer_ref VARCHAR(64) NOT NULL,
    slot_iso VARCHAR(64) NOT NULL,
    service_type VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'CONFIRMED'
        CHECK (status IN ('CONFIRMED', 'RESCHEDULED', 'RESCHEDULE_REQUESTED', 'CANCELLED', 'ARCHIVED'))
);

CREATE TABLE IF NOT EXISTS reminder_notifications (
    id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    appointment_id VARCHAR(64) NOT NULL REFERENCES appointments(appointment_id),
    customer_ref VARCHAR(64) NOT NULL,
    channel VARCHAR(16) NOT NULL,
    recipient VARCHAR(128) NOT NULL,
    message TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'SENT'
        CHECK (status IN ('SENT', 'PENDING', 'FAILED'))
);

CREATE TABLE IF NOT EXISTS hitl_approvals (
    id VARCHAR(64) PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    source_agent VARCHAR(32) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    summary TEXT NOT NULL,
    prompt_question TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    payload_sha256 VARCHAR(64) NOT NULL DEFAULT '',
    threshold_exceeded BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING_APPROVAL'
        CHECK (status IN ('PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'EXECUTED')),
    decided_by VARCHAR(64),
    decided_at TIMESTAMPTZ,
    CONSTRAINT chk_hitl_pending_undecided
        CHECK (status <> 'PENDING_APPROVAL' OR (decided_by IS NULL AND decided_at IS NULL))
);

CREATE TABLE IF NOT EXISTS executed_orders (
    execution_id BIGSERIAL PRIMARY KEY,
    approval_id VARCHAR(64) NOT NULL UNIQUE REFERENCES hitl_approvals(id),
    decided_by VARCHAR(64) NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enforce that enqueue-only workers cannot forge APPROVED/REJECTED/EXECUTED rows on INSERT.
CREATE OR REPLACE FUNCTION enforce_hitl_enqueue_pending()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF session_user = 'internal_enqueue' OR current_user = 'internal_enqueue' THEN
        IF NEW.status IS DISTINCT FROM 'PENDING_APPROVAL'
           OR NEW.decided_by IS NOT NULL
           OR NEW.decided_at IS NOT NULL THEN
            RAISE EXCEPTION 'permission denied: internal_enqueue may only insert PENDING_APPROVAL rows with no decision metadata'
                USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_hitl_enqueue_pending ON hitl_approvals;
CREATE TRIGGER trg_hitl_enqueue_pending
    BEFORE INSERT ON hitl_approvals
    FOR EACH ROW
    EXECUTE FUNCTION enforce_hitl_enqueue_pending();

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ai1_writer') THEN
        CREATE ROLE ai1_writer LOGIN CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'ai2_calendar_ro') THEN
        CREATE ROLE ai2_calendar_ro LOGIN CONNECTION LIMIT 10;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'internal_enqueue') THEN
        CREATE ROLE internal_enqueue LOGIN CONNECTION LIMIT 20;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'internal_ops') THEN
        CREATE ROLE internal_ops LOGIN CONNECTION LIMIT 20;
    END IF;
END
$$;

ALTER ROLE ai1_writer CONNECTION LIMIT 20;
ALTER ROLE ai1_writer SET statement_timeout = '10s';
ALTER ROLE ai2_calendar_ro CONNECTION LIMIT 10;
ALTER ROLE ai2_calendar_ro SET statement_timeout = '10s';
ALTER ROLE internal_enqueue CONNECTION LIMIT 20;
ALTER ROLE internal_enqueue SET statement_timeout = '10s';
ALTER ROLE internal_ops CONNECTION LIMIT 20;
ALTER ROLE internal_ops SET statement_timeout = '15s';

REVOKE ALL ON DATABASE smb_airgap FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE smb_airgap TO ai1_writer, ai2_calendar_ro, internal_enqueue, internal_ops;
GRANT USAGE ON SCHEMA public TO ai1_writer, ai2_calendar_ro, internal_enqueue, internal_ops;

GRANT INSERT (id, event_type, customer_ref, payload_json, injection_flagged) ON handoff_events TO ai1_writer;
GRANT INSERT (id, customer_ref, query_type, sku),
      SELECT (id, query_type, sku, status, sanitized_response_json)
    ON stock_queries TO ai1_writer;
GRANT SELECT, INSERT, UPDATE ON appointments TO ai1_writer;
GRANT INSERT ON reminder_notifications TO ai1_writer;

GRANT SELECT (appointment_id, slot_iso, service_type, status) ON appointments TO ai2_calendar_ro;

GRANT SELECT, UPDATE ON stock_queries TO internal_enqueue;
GRANT SELECT, INSERT ON hitl_approvals TO internal_enqueue;

GRANT SELECT, INSERT, UPDATE ON handoff_events, stock_queries, appointments, hitl_approvals TO internal_ops;
GRANT SELECT ON reminder_notifications TO internal_ops;
GRANT SELECT, INSERT ON executed_orders TO internal_ops;
GRANT USAGE, SELECT ON SEQUENCE executed_orders_execution_id_seq TO internal_ops;
