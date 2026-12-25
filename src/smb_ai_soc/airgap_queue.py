"""Air-gapped database/queue handoffs, role-scoped Calendar views, and HITL approval store.

Supports both:
  - PostgreSQL (`postgresql://...`) enforcing native DB role isolation
    (`ai1_writer`, `ai2_calendar_ro`, `internal_ops`) defined in `db/init_roles.sql`.
  - Local SQLite file fallback with `?mode=ro` URI read-only enforcement for
    zero-infrastructure local runs and unit tests.
"""

import hashlib
import hmac
import json
import math
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional, Sequence

from pydantic import BaseModel, Field

from .config import DEFAULT_POLICY, SecurityBoundaryError


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_postgres_dsn(target: str) -> bool:
    """Return True when `target` is a PostgreSQL connection DSN/URI."""
    return target.strip().lower().startswith(("postgres://", "postgresql://"))


def resolve_airgap_target(default_db_path: str, env_vars: Sequence[str]) -> str:
    """Resolve the first configured DSN/path environment variable, or fall back."""
    for name in env_vars:
        val = (os.getenv(name) or "").strip()
        if val:
            return val
    return default_db_path


def _normalize_value(val: Any) -> Any:
    if isinstance(val, uuid.UUID):
        return str(val)
    if isinstance(val, datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return val


def _normalize_row(row: Any) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    raw = dict(row)
    return {k: _normalize_value(v) for k, v in raw.items()}


def _decode_json(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, (dict, list)):
        return val
    return json.loads(val)


def compute_payload_sha256(action_type: str, payload: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a HITL approval payload for TOCTOU defense."""
    canonical = json.dumps({"action_type": action_type, "payload": payload}, sort_keys=True, allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_approval_cost(action_type: str, payload: Any) -> None:
    """Ensure approval payload is a dict and any PO/cost value is finite and non-negative."""
    if not isinstance(payload, dict):
        raise SecurityBoundaryError("Approval payload must be a JSON object.")
    if action_type == "purchase_order_draft" or "total_cost_usd" in payload:
        if "total_cost_usd" not in payload:
            raise SecurityBoundaryError("Purchase order approval payload missing total_cost_usd.")
        raw_cost = payload.get("total_cost_usd")
        if isinstance(raw_cost, bool):
            raise SecurityBoundaryError("Approval total_cost_usd must be a numeric value.")
        try:
            cost = float(raw_cost)
        except (TypeError, ValueError) as exc:
            raise SecurityBoundaryError("Approval total_cost_usd must be numeric.") from exc
        if not math.isfinite(cost) or cost < 0.0:
            raise SecurityBoundaryError("Approval total_cost_usd must be finite and non-negative.")


def _convert_qmarks_to_pg(sql: str) -> str:
    """Replace unquoted SQL `?` placeholders with PostgreSQL `%s`, skipping literals and comments."""
    out: List[str] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
        elif ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                out.append(sql[i])
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        out.append(sql[i + 1])
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            end = sql.find("\n", i)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 1])
            i = end + 1
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                out.append(sql[i:])
                break
            out.append(sql[i : end + 2])
            i = end + 2
        elif ch == "?":
            out.append("%s")
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class HandoffEvent(BaseModel):
    event_type: Literal[
        "appointment_booked",
        "appointment_rescheduled",
        "support_escalation",
        "stock_query_submitted",
    ]
    customer_ref: str = Field(..., min_length=1, max_length=64)
    summary: str = Field(..., min_length=1, max_length=400)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    injection_flagged: bool = False


class StockQueryRequest(BaseModel):
    query_type: Literal["stock_check"] = "stock_check"
    sku: str = Field(..., pattern=r"^[A-Z0-9\-]{3,32}$")


class StockQueryResponse(BaseModel):
    query_id: str
    sku: str
    item_name: str
    availability: Literal["IN_STOCK", "LOW_STOCK", "OUT_OF_STOCK"]


class PendingApproval(BaseModel):
    id: str
    created_at: str
    source_agent: Literal["ai2_inventory", "ai3_accounting"]
    action_type: Literal["purchase_order_draft", "accounting_anomaly_review"]
    summary: str
    prompt_question: str
    payload: Dict[str, Any]
    payload_sha256: str = ""
    threshold_exceeded: bool = False
    status: Literal["PENDING_APPROVAL", "APPROVED", "REJECTED", "EXECUTED"] = "PENDING_APPROVAL"
    decided_by: Optional[str] = None
    decided_at: Optional[str] = None


class _DBCursor:
    """Normalized cursor interface over sqlite3 and psycopg cursors."""

    def __init__(self, raw_cursor: Any):
        self._cur = raw_cursor

    @property
    def rowcount(self) -> int:
        return int(getattr(self._cur, "rowcount", -1))

    @property
    def lastrowid(self) -> int:
        return int(getattr(self._cur, "lastrowid", 0) or 0)

    def fetchone(self) -> Optional[Dict[str, Any]]:
        return _normalize_row(self._cur.fetchone())

    def fetchall(self) -> List[Dict[str, Any]]:
        rows = self._cur.fetchall()
        out: List[Dict[str, Any]] = []
        for row in rows:
            norm = _normalize_row(row)
            if norm is not None:
                out.append(norm)
        return out


class _DBConnection:
    """Thin connection adapter normalizing `?` -> `%s` for PostgreSQL."""

    def __init__(self, raw_conn: Any, is_postgres: bool):
        self._conn = raw_conn
        self.is_postgres = is_postgres

    def execute(self, sql: str, params: Sequence[Any] = ()) -> _DBCursor:
        stmt = _convert_qmarks_to_pg(sql) if self.is_postgres else sql
        cur = self._conn.execute(stmt, tuple(params))
        return _DBCursor(cur)

    def executescript(self, sql: str) -> None:
        self._conn.executescript(sql)


def _import_psycopg():
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL DSN configured, but 'psycopg' is not installed. "
            "Install `psycopg[binary]>=3.2.0`."
        ) from exc
    return psycopg, dict_row


class AirGapDatabase:
    """Shared persistence backing role-isolated access portals (PostgreSQL or SQLite)."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self.is_postgres = is_postgres_dsn(db_path)
        if not self.is_postgres:
            os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
            self._init_schema()

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[_DBConnection]:
        if self.is_postgres:
            psycopg, dict_row = _import_psycopg()
            conn = psycopg.connect(self.db_path, connect_timeout=10, row_factory=dict_row)
            try:
                yield _DBConnection(conn, is_postgres=True)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
            return

        if immediate:
            conn = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield _DBConnection(conn, is_postgres=False)
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            return

        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield _DBConnection(conn, is_postgres=False)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def connect_readonly(self) -> Iterator[_DBConnection]:
        """Open strict engine-enforced read-only connection (`?mode=ro` or `READ ONLY`)."""
        if self.is_postgres:
            psycopg, dict_row = _import_psycopg()
            conn = psycopg.connect(self.db_path, connect_timeout=10, row_factory=dict_row)
            try:
                conn.execute("SET TRANSACTION READ ONLY")
                yield _DBConnection(conn, is_postgres=True)
            finally:
                conn.rollback()
                conn.close()
            return

        resolved = Path(self.db_path).resolve()
        conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield _DBConnection(conn, is_postgres=False)
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS handoff_events (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    customer_ref TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    injection_flagged INTEGER NOT NULL DEFAULT 0,
                    processed INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS stock_queries (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    customer_ref TEXT NOT NULL,
                    query_type TEXT NOT NULL,
                    sku TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    sanitized_response_json TEXT,
                    responded_at TEXT
                );

                CREATE TABLE IF NOT EXISTS appointments (
                    appointment_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    customer_ref TEXT NOT NULL,
                    slot_iso TEXT NOT NULL,
                    service_type TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'CONFIRMED'
                );

                CREATE TABLE IF NOT EXISTS reminder_notifications (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    appointment_id TEXT NOT NULL,
                    customer_ref TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'SENT'
                );

                CREATE TABLE IF NOT EXISTS hitl_approvals (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    source_agent TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    prompt_question TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL DEFAULT '',
                    threshold_exceeded INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL DEFAULT 'PENDING_APPROVAL',
                    decided_by TEXT,
                    decided_at TEXT
                );

                CREATE TABLE IF NOT EXISTS executed_orders (
                    execution_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL UNIQUE,
                    decided_by TEXT NOT NULL,
                    executed_at TEXT NOT NULL
                );
                """
            )
            cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(hitl_approvals)").fetchall()
            }
            if "payload_sha256" not in cols:
                conn.execute(
                    "ALTER TABLE hitl_approvals ADD COLUMN payload_sha256 TEXT NOT NULL DEFAULT ''"
                )


class CalendarReadWritePortal:
    """Calendar Read/Write + Reminder Notification portal granted to AI-1."""

    def __init__(self, db: AirGapDatabase):
        self._db = db

    def list_appointments(self, customer_ref: Optional[str] = None) -> List[Dict[str, Any]]:
        query = "SELECT * FROM appointments"
        params: List[Any] = []
        if customer_ref:
            query += " WHERE customer_ref = ?"
            params.append(customer_ref)
        query += " ORDER BY slot_iso ASC"
        with self._db._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def book(self, customer_ref: str, slot_iso: str, service_type: str) -> Dict[str, str]:
        with self._db._connect() as conn:
            appt_id = f"APT-{uuid.uuid4().hex[:8].upper()}"
            created_at = _utc_now()
            conn.execute(
                """
                INSERT INTO appointments (appointment_id, created_at, customer_ref, slot_iso, service_type, status)
                VALUES (?, ?, ?, ?, ?, 'CONFIRMED')
                """,
                (appt_id, created_at, customer_ref, slot_iso, service_type),
            )
        return {
            "appointment_id": appt_id,
            "customer_ref": customer_ref,
            "slot_iso": slot_iso,
            "service_type": service_type,
            "status": "CONFIRMED",
        }

    def reschedule(
        self,
        appointment_id: str,
        new_slot_iso: str,
        customer_ref: Optional[str] = None,
    ) -> Dict[str, str]:
        clean_appt = (appointment_id or "").strip()
        clean_ref = (customer_ref or "").strip()
        if not clean_appt or not clean_ref:
            return {
                "status": "NOT_FOUND",
                "error": "Appointment not found or not authorized.",
            }
        with self._db._connect(immediate=True) as conn:
            if conn.is_postgres:
                row = conn.execute(
                    """
                    UPDATE appointments
                    SET slot_iso = ?, status = 'RESCHEDULED'
                    WHERE appointment_id = ? AND customer_ref = ?
                      AND status IN ('CONFIRMED', 'RESCHEDULED')
                    RETURNING appointment_id, customer_ref, slot_iso, service_type, status
                    """,
                    (new_slot_iso, clean_appt, clean_ref),
                ).fetchone()
                if not row:
                    return {
                        "status": "NOT_FOUND",
                        "error": "Appointment not found or not authorized.",
                    }
                return {
                    "appointment_id": row["appointment_id"],
                    "customer_ref": row["customer_ref"],
                    "slot_iso": row["slot_iso"],
                    "service_type": row["service_type"],
                    "status": "RESCHEDULED",
                }
            cur = conn.execute(
                """
                UPDATE appointments
                SET slot_iso = ?, status = 'RESCHEDULED'
                WHERE appointment_id = ? AND customer_ref = ?
                  AND status IN ('CONFIRMED', 'RESCHEDULED')
                """,
                (new_slot_iso, clean_appt, clean_ref),
            )
            if cur.rowcount == 0:
                return {
                    "status": "NOT_FOUND",
                    "error": "Appointment not found or not authorized.",
                }
            row = conn.execute(
                """
                SELECT appointment_id, customer_ref, slot_iso, service_type, status
                FROM appointments
                WHERE appointment_id = ? AND customer_ref = ?
                """,
                (clean_appt, clean_ref),
            ).fetchone()
            if row:
                return {
                    "appointment_id": row["appointment_id"],
                    "customer_ref": row["customer_ref"],
                    "slot_iso": row["slot_iso"],
                    "service_type": row["service_type"],
                    "status": "RESCHEDULED",
                }
        return {
            "status": "NOT_FOUND",
            "error": "Appointment not found or not authorized.",
        }

    def record_reminder(
        self,
        appointment_id: str,
        customer_ref: str,
        channel: str,
        recipient: str,
        message: str,
    ) -> Dict[str, Any]:
        rem_id = f"REM-{uuid.uuid4().hex[:8].upper()}"
        created_at = _utc_now()
        with self._db._connect() as conn:
            conn.execute(
                """
                INSERT INTO reminder_notifications
                    (id, created_at, appointment_id, customer_ref, channel, recipient, message, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'SENT')
                """,
                (rem_id, created_at, appointment_id, customer_ref, channel, recipient, message),
            )
        return {
            "id": rem_id,
            "created_at": created_at,
            "appointment_id": appointment_id,
            "customer_ref": customer_ref,
            "channel": channel,
            "recipient": recipient,
            "message": message,
            "status": "SENT",
        }

    def list_reminders(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._db._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM reminder_notifications ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]


class CalendarReadOnlyView:
    """Strictly Read-Only Calendar View granted to AI-2 Inventory for demand forecasting."""

    def __init__(self, db: AirGapDatabase):
        self._db = db

    def list_upcoming_appointments(self) -> List[Dict[str, Any]]:
        with self._db.connect_readonly() as conn:
            rows = conn.execute(
                """
                SELECT appointment_id, slot_iso, service_type, status
                FROM appointments
                WHERE status IN ('CONFIRMED', 'RESCHEDULED')
                ORDER BY slot_iso ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]


class AI1WriteOnlyPortal:
    """Narrow air-gapped handoff portal exposed to public AI-1.

    AI-1 holds NO reference to InternalOpsQueue and has NO read methods
    for handoff_events, POS inventory tables, accounting CSVs, or HITL approvals.
    """

    def __init__(self, db: AirGapDatabase, max_pending_stock_queries: int | None = None):
        self._db = db
        self._max_pending_stock = (
            DEFAULT_POLICY.max_pending_stock_queries
            if max_pending_stock_queries is None
            else max_pending_stock_queries
        )

    def submit_handoff(self, event: HandoffEvent) -> str:
        event_id = str(uuid.uuid4())
        payload = {"summary": event.summary, "metadata": event.metadata}
        with self._db._connect() as conn:
            if conn.is_postgres:
                # Respect column-level GRANT on ai1_writer (`created_at`/`processed` use DB defaults)
                conn.execute(
                    """
                    INSERT INTO handoff_events
                        (id, event_type, customer_ref, payload_json, injection_flagged)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        event.event_type,
                        event.customer_ref,
                        json.dumps(payload),
                        bool(event.injection_flagged),
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO handoff_events
                        (id, created_at, event_type, customer_ref, payload_json, injection_flagged, processed)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event_id,
                        _utc_now(),
                        event.event_type,
                        event.customer_ref,
                        json.dumps(payload),
                        bool(event.injection_flagged),
                        False,
                    ),
                )
        return event_id

    def submit_stock_query(self, customer_ref: str, query: StockQueryRequest) -> str:
        query_id = f"SQ-{uuid.uuid4().hex[:8].upper()}"
        with self._db._connect(immediate=True) as conn:
            if conn.is_postgres:
                conn.execute("SELECT pg_advisory_xact_lock(724019)")
            pending_cnt = int(
                conn.execute(
                    "SELECT COUNT(id) AS cnt FROM stock_queries WHERE status IN ('PENDING', 'CLAIMED')"
                ).fetchone()["cnt"]
            )
            if pending_cnt >= self._max_pending_stock:
                raise SecurityBoundaryError(
                    f"Stock query queue backpressure limit ({self._max_pending_stock}) exceeded."
                )
            if conn.is_postgres:
                conn.execute(
                    """
                    INSERT INTO stock_queries (id, customer_ref, query_type, sku)
                    VALUES (?, ?, ?, ?)
                    """,
                    (query_id, customer_ref, query.query_type, query.sku),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO stock_queries (id, created_at, customer_ref, query_type, sku, status)
                    VALUES (?, ?, ?, ?, ?, 'PENDING')
                    """,
                    (query_id, _utc_now(), customer_ref, query.query_type, query.sku),
                )
        return query_id

    def get_stock_query_response(self, query_id: str) -> Optional[StockQueryResponse]:
        with self._db._connect() as conn:
            row = conn.execute(
                "SELECT status, sanitized_response_json FROM stock_queries WHERE id = ?",
                (query_id,),
            ).fetchone()
        if not row or row["status"] != "COMPLETED" or not row["sanitized_response_json"]:
            return None
        return StockQueryResponse(**_decode_json(row["sanitized_response_json"]))


class InternalOpsQueue:
    """Internal queue & HITL approval gate accessible ONLY to back-end agents and owner."""

    def __init__(self, db: AirGapDatabase):
        self._db = db

    def claim_pending_handoffs(self, limit: int = 20) -> List[Dict[str, Any]]:
        safe_limit = max(1, int(limit))
        with self._db._connect(immediate=True) as conn:
            if conn.is_postgres:
                rows = conn.execute(
                    """
                    WITH cte AS (
                        SELECT id FROM handoff_events
                        WHERE processed = ?
                        ORDER BY created_at ASC
                        LIMIT ?
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE handoff_events h
                    SET processed = ?
                    FROM cte
                    WHERE h.id = cte.id
                    RETURNING h.id, h.created_at, h.event_type, h.customer_ref, h.payload_json, h.injection_flagged
                    """,
                    (False, safe_limit, True),
                ).fetchall()
                rows.sort(key=lambda r: str(r.get("created_at") or ""))
            else:
                rows = conn.execute(
                    """
                    SELECT id, created_at, event_type, customer_ref, payload_json, injection_flagged
                    FROM handoff_events
                    WHERE processed = ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (False, safe_limit),
                ).fetchall()
                ids = [r["id"] for r in rows]
                if ids:
                    placeholders = ",".join("?" for _ in ids)
                    conn.execute(
                        f"UPDATE handoff_events SET processed = ? WHERE processed = ? AND id IN ({placeholders})",
                        [True, False, *ids],
                    )
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "event_type": r["event_type"],
                "customer_ref": r["customer_ref"],
                "payload": _decode_json(r["payload_json"]),
                "injection_flagged": bool(r["injection_flagged"]),
            }
            for r in rows
        ]

    def list_handoffs(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._db._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, created_at, event_type, customer_ref, payload_json, injection_flagged, processed
                FROM handoff_events
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "created_at": r["created_at"],
                "event_type": r["event_type"],
                "customer_ref": r["customer_ref"],
                "payload": _decode_json(r["payload_json"]),
                "injection_flagged": bool(r["injection_flagged"]),
                "processed": bool(r["processed"]),
            }
            for r in rows
        ]

    def claim_pending_stock_queries(self, limit: int = 20) -> List[Dict[str, Any]]:
        safe_limit = max(1, int(limit))
        with self._db._connect(immediate=True) as conn:
            if conn.is_postgres:
                rows = conn.execute(
                    """
                    WITH cte AS (
                        SELECT id FROM stock_queries
                        WHERE status = 'PENDING'
                        ORDER BY created_at ASC
                        LIMIT ?
                        FOR UPDATE SKIP LOCKED
                    )
                    UPDATE stock_queries sq
                    SET status = 'CLAIMED'
                    FROM cte
                    WHERE sq.id = cte.id
                    RETURNING sq.id, sq.created_at, sq.customer_ref, sq.query_type, sq.sku
                    """,
                    (safe_limit,),
                ).fetchall()
                rows.sort(key=lambda r: str(r.get("created_at") or ""))
                return [dict(r) for r in rows]

            rows = conn.execute(
                """
                SELECT id, created_at, customer_ref, query_type, sku
                FROM stock_queries
                WHERE status = 'PENDING'
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            ids = [r["id"] for r in rows]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"UPDATE stock_queries SET status = 'CLAIMED' WHERE status = 'PENDING' AND id IN ({placeholders})",
                    ids,
                )
        return [dict(r) for r in rows]

    def respond_stock_query(self, query_id: str, response: StockQueryResponse) -> None:
        with self._db._connect() as conn:
            conn.execute(
                """
                UPDATE stock_queries
                SET status = 'COMPLETED', sanitized_response_json = ?, responded_at = ?
                WHERE id = ? AND status IN ('PENDING', 'CLAIMED')
                """,
                (response.model_dump_json(), _utc_now(), query_id),
            )

    def list_stock_queries(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._db._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM stock_queries ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        results = []
        for r in rows:
            d = dict(r)
            d["sanitized_response"] = _decode_json(d.get("sanitized_response_json"))
            results.append(d)
        return results

    def archive_pending_queue(self) -> None:
        """Close active queue/calendar items using least-privilege UPDATEs (zero DELETE)."""
        with self._db._connect() as conn:
            conn.execute("UPDATE handoff_events SET processed = ? WHERE processed = ?", (True, False))
            conn.execute("UPDATE stock_queries SET status = 'CANCELLED' WHERE status IN ('PENDING', 'CLAIMED')")
            conn.execute(
                "UPDATE appointments SET status = 'ARCHIVED' WHERE status IN ('CONFIRMED', 'RESCHEDULED')"
            )

    def clear_all(self) -> None:
        if self._db.is_postgres:
            raise SecurityBoundaryError(
                "Queue clear/reset is restricted under production PostgreSQL least-privilege roles."
            )
        with self._db._connect() as conn:
            conn.execute("DELETE FROM handoff_events")
            conn.execute("DELETE FROM stock_queries")
            conn.execute("DELETE FROM appointments")
            conn.execute("DELETE FROM reminder_notifications")
            conn.execute("DELETE FROM executed_orders")
            conn.execute("DELETE FROM hitl_approvals")

    @staticmethod
    def _row_to_approval(r: Dict[str, Any]) -> PendingApproval:
        payload = _decode_json(r["payload_json"])
        stored_sha = str(r["payload_sha256"] or "")
        return PendingApproval(
            id=r["id"],
            created_at=r["created_at"],
            source_agent=r["source_agent"],
            action_type=r["action_type"],
            summary=r["summary"],
            prompt_question=r["prompt_question"],
            payload=payload,
            payload_sha256=stored_sha,
            threshold_exceeded=bool(r["threshold_exceeded"]),
            status=r["status"],
            decided_by=r["decided_by"],
            decided_at=r["decided_at"],
        )

    def enqueue_approval(
        self,
        source_agent: str,
        action_type: str,
        summary: str,
        prompt_question: str,
        payload: Dict[str, Any],
        threshold_exceeded: bool = False,
    ) -> PendingApproval:
        _validate_approval_cost(action_type, payload)
        digest = compute_payload_sha256(action_type, payload)
        approval = PendingApproval(
            id=f"HITL-{uuid.uuid4().hex[:8].upper()}",
            created_at=_utc_now(),
            source_agent=source_agent,  # type: ignore[arg-type]
            action_type=action_type,  # type: ignore[arg-type]
            summary=summary,
            prompt_question=prompt_question,
            payload=payload,
            payload_sha256=digest,
            threshold_exceeded=threshold_exceeded,
            status="PENDING_APPROVAL",
        )
        with self._db._connect() as conn:
            conn.execute(
                """
                INSERT INTO hitl_approvals
                    (id, created_at, source_agent, action_type, summary, prompt_question,
                     payload_json, payload_sha256, threshold_exceeded, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_APPROVAL')
                """,
                (
                    approval.id,
                    approval.created_at,
                    approval.source_agent,
                    approval.action_type,
                    approval.summary,
                    approval.prompt_question,
                    json.dumps(approval.payload, sort_keys=True, allow_nan=False),
                    approval.payload_sha256,
                    bool(approval.threshold_exceeded),
                ),
            )
        return approval

    def list_approvals(self, status: Optional[str] = None) -> List[PendingApproval]:
        query = "SELECT * FROM hitl_approvals"
        params: List[Any] = []
        if status:
            query += " WHERE status = ?"
            params.append(status)
        query += " ORDER BY created_at DESC"
        with self._db._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_approval(r) for r in rows]

    def get_approval(self, approval_id: str) -> Optional[PendingApproval]:
        with self._db._connect() as conn:
            r = conn.execute("SELECT * FROM hitl_approvals WHERE id = ?", (approval_id,)).fetchone()
        return self._row_to_approval(r) if r else None

    def decide_approval(
        self,
        approval_id: str,
        owner_id: str,
        approved: bool,
        expected_sha256: Optional[str] = None,
    ) -> Optional[PendingApproval]:
        new_status = "APPROVED" if approved else "REJECTED"
        decided_at = _utc_now()
        with self._db._connect(immediate=True) as conn:
            select_sql = "SELECT * FROM hitl_approvals WHERE id = ?"
            if conn.is_postgres:
                select_sql += " FOR UPDATE"
            row = conn.execute(select_sql, (approval_id,)).fetchone()
            if not row or row["status"] != "PENDING_APPROVAL":
                return None

            try:
                payload = _decode_json(row["payload_json"])
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': malformed payload JSON."
                ) from exc
            _validate_approval_cost(row["action_type"], payload)
            try:
                live_sha = compute_payload_sha256(row["action_type"], payload)
            except (TypeError, ValueError) as exc:
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': non-canonical payload."
                ) from exc

            stored_sha = str(row["payload_sha256"] or "")
            if not stored_sha or not hmac.compare_digest(stored_sha, live_sha):
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': stored digest missing or does not match payload."
                )
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not expected_sha256 or not hmac.compare_digest(expected_sha256, live_sha):
                    raise SecurityBoundaryError(
                        f"TOCTOU integrity failure on '{approval_id}': expected digest mismatch."
                    )

            cur = conn.execute(
                """
                UPDATE hitl_approvals
                SET status = ?, decided_by = ?, decided_at = ?
                WHERE id = ? AND status = 'PENDING_APPROVAL' AND payload_sha256 = ?
                """,
                (new_status, owner_id, decided_at, approval_id, stored_sha),
            )
            if cur.rowcount == 0:
                return None
            updated = conn.execute("SELECT * FROM hitl_approvals WHERE id = ?", (approval_id,)).fetchone()
            return self._row_to_approval(updated) if updated else None

    def mark_executed(
        self,
        approval_id: str,
        decided_by: str,
        expected_sha256: Optional[str] = None,
    ) -> int:
        """Atomically verify digest and transition an APPROVED item to EXECUTED once."""
        with self._db._connect(immediate=True) as conn:
            select_sql = (
                "SELECT id, action_type, payload_json, payload_sha256, status "
                "FROM hitl_approvals WHERE id = ?"
            )
            if conn.is_postgres:
                select_sql += " FOR UPDATE"
            row = conn.execute(select_sql, (approval_id,)).fetchone()
            if not row or row["status"] != "APPROVED":
                raise SecurityBoundaryError(
                    f"HITL execution refused for '{approval_id}': must be APPROVED and unexecuted."
                )

            try:
                payload = _decode_json(row["payload_json"])
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': malformed payload JSON."
                ) from exc
            _validate_approval_cost(row["action_type"], payload)
            try:
                live_sha = compute_payload_sha256(row["action_type"], payload)
            except (TypeError, ValueError) as exc:
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': non-canonical payload."
                ) from exc

            stored_sha = str(row["payload_sha256"] or "")
            if not stored_sha or not hmac.compare_digest(stored_sha, live_sha):
                raise SecurityBoundaryError(
                    f"TOCTOU integrity failure on '{approval_id}': stored digest missing or does not match payload."
                )
            if expected_sha256 is not None:
                if not isinstance(expected_sha256, str) or not expected_sha256 or not hmac.compare_digest(expected_sha256, live_sha):
                    raise SecurityBoundaryError(
                        f"TOCTOU integrity failure on '{approval_id}': expected digest mismatch."
                    )

            cur = conn.execute(
                """
                UPDATE hitl_approvals
                SET status = 'EXECUTED'
                WHERE id = ? AND status = 'APPROVED' AND payload_sha256 = ?
                """,
                (approval_id, stored_sha),
            )
            if cur.rowcount == 0:
                raise SecurityBoundaryError(
                    f"HITL execution refused for '{approval_id}': must be APPROVED and unexecuted."
                )
            if conn.is_postgres:
                exec_row = conn.execute(
                    "INSERT INTO executed_orders (approval_id, decided_by, executed_at) VALUES (?, ?, ?) RETURNING execution_id",
                    (approval_id, decided_by, _utc_now()),
                ).fetchone()
                return int(exec_row["execution_id"])
            exec_cur = conn.execute(
                "INSERT INTO executed_orders (approval_id, decided_by, executed_at) VALUES (?, ?, ?)",
                (approval_id, decided_by, _utc_now()),
            )
            return int(exec_cur.lastrowid)

    def get_committed_po_spend_readonly(self) -> float:
        """Read committed APPROVED/EXECUTED PO spend via strict read-only connection (fail-closed)."""
        with self._db.connect_readonly() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM hitl_approvals "
                "WHERE action_type = 'purchase_order_draft' AND status IN ('APPROVED', 'EXECUTED')"
            ).fetchall()
        total = 0.0
        for row in rows:
            row_id = row.get("id", "unknown")
            try:
                payload = _decode_json(row["payload_json"])
            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                raise ValueError(f"Malformed payload_json in committed PO '{row_id}'.") from exc
            if not isinstance(payload, dict) or "total_cost_usd" not in payload:
                raise ValueError(f"Missing total_cost_usd in committed PO '{row_id}'.")
            raw_cost = payload.get("total_cost_usd")
            if isinstance(raw_cost, bool):
                raise ValueError(f"Invalid boolean total_cost_usd in committed PO '{row_id}'.")
            try:
                cost = float(raw_cost)
            except (ValueError, TypeError) as exc:
                raise ValueError(f"Non-numeric total_cost_usd in committed PO '{row_id}'.") from exc
            if not math.isfinite(cost) or cost < 0.0:
                raise ValueError(f"Invalid total_cost_usd ({cost!r}) in committed PO '{row_id}'.")
            total += cost
        return round(total, 2)
