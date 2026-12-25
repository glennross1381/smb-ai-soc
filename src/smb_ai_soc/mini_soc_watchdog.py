"""AI Security: Host-Level Multi-Tenant 3-Tier Mini-SOC Watchdog.

Runs on the host outside all agent containers:
  - Segregates tenant telemetry, frozen incident bundles & runbooks under `tenants/<tenant_id>/`.
  - Tier 1 (`TelemetrySensor`): In-memory rolling RAM buffer (`deque(maxlen=3)`) of host processes & sockets.
  - Tier 2 (`DiffAnalyst`): Compares current telemetry vs rolling baseline via Local System LLM (`127.0.0.1`).
  - Tier 3 (`GatedResponder`): Drafts human-gated OS containment runbooks & isolates allowlisted Docker bridges.
  - Deduplicates repetitive sensor storms via configurable alert cooldown windows.
"""

import argparse
import json
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import psutil

from .config import DEFAULT_POLICY, SecurityPolicy, SecurityBoundaryError
from .llm_router import HybridLLMRouter
from .security_firewall import verify_egress_output, wrap_untrusted_data
from .soc_pipeline import (
    AGENT_ROLE,
    DiffAnalyst,
    GatedResponder,
    TelemetrySensor,
    new_incident_id,
    sanitize_telemetry_text,
)

_TENANT_RE = re.compile(r"^[a-z0-9_-]{2,32}\Z")


def _parse_nonneg_int(value: Any, *, max_value: Optional[int] = None) -> int:
    if value is None or value == "" or isinstance(value, bool):
        return 0
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return 0
    if parsed < 0:
        return 0
    if max_value is not None and parsed > max_value:
        return 0
    return parsed


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class MiniSOCWatchdog:
    """Host-level 3-tier multi-tenant security watchdog & automated bridge isolator."""

    def __init__(
        self,
        router: HybridLLMRouter,
        telemetry_root: str,
        policy: SecurityPolicy = DEFAULT_POLICY,
        dry_run: bool = True,
        time_fn: Callable[[], float] = time.monotonic,
    ):
        self.router = router
        self.telemetry_root = Path(telemetry_root).resolve()
        self.policy = policy
        self.dry_run = dry_run
        self._time_fn = time_fn

        self.sensor = TelemetrySensor(buffer_size=policy.watchdog_buffer_size)
        self.diff_analyst = DiffAnalyst(router=router, policy=policy)
        self.responder = GatedResponder()

        self._cooldown_lock = threading.Lock()
        self._file_lock = threading.Lock()
        self._cooldown_until: Dict[str, float] = {}
        self._frozen_fingerprints: Dict[str, set[str]] = {}
        self.suppressed_alert_count: int = 0

    def _tenant_dir(self, tenant_id: str) -> Path:
        if not isinstance(tenant_id, str) or not _TENANT_RE.fullmatch(tenant_id):
            raise SecurityBoundaryError(f"Invalid tenant_id '{tenant_id}' (rejected for tenant isolation).")
        tenant_dir = (self.telemetry_root / "tenants" / tenant_id).resolve()
        if not tenant_dir.is_relative_to(self.telemetry_root):
            raise SecurityBoundaryError("Tenant directory traversal denied.")
        tenant_dir.mkdir(parents=True, exist_ok=True)
        return tenant_dir

    def _tenant_alert_file(self, tenant_id: str) -> Path:
        return self._tenant_dir(tenant_id) / "alerts.jsonl"

    def _tenant_incidents_dir(self, tenant_id: str) -> Path:
        inc_dir = (self._tenant_dir(tenant_id) / "incidents").resolve()
        if not inc_dir.is_relative_to(self.telemetry_root):
            raise SecurityBoundaryError("Tenant incident directory traversal denied.")
        inc_dir.mkdir(parents=True, exist_ok=True)
        return inc_dir

    def _is_in_cooldown(self, fingerprint: str) -> bool:
        with self._cooldown_lock:
            expires_at = self._cooldown_until.get(fingerprint, 0.0)
            return self._time_fn() < expires_at

    def _mark_cooldown(self, fingerprint: str, cooldown_sec: Optional[int] = None) -> None:
        ttl = self.policy.watchdog_alert_cooldown_sec if cooldown_sec is None else max(0, int(cooldown_sec))
        if ttl <= 0:
            return
        with self._cooldown_lock:
            self._cooldown_until[fingerprint] = self._time_fn() + ttl

    def clear_cooldowns(self) -> None:
        with self._cooldown_lock:
            self._cooldown_until.clear()
            self._frozen_fingerprints.clear()
            self.suppressed_alert_count = 0

    def record_tenant_alert(self, tenant_id: str, alert: Dict[str, Any]) -> None:
        alert_file = self._tenant_alert_file(tenant_id)
        with self._file_lock:
            with open(alert_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(alert) + "\n")

    def read_tenant_alerts(self, tenant_id: str) -> List[Dict[str, Any]]:
        alert_file = self._tenant_alert_file(tenant_id)
        with self._file_lock:
            if not alert_file.exists():
                return []
            with open(alert_file, "r", encoding="utf-8") as f:
                return [json.loads(line) for line in f if line.strip()]

    def read_tenant_incidents(self, tenant_id: str, limit: int = 10) -> List[Dict[str, Any]]:
        inc_dir = self._tenant_incidents_dir(tenant_id)
        with self._file_lock:
            files = sorted(inc_dir.glob("INC-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            incidents: List[Dict[str, Any]] = []
            for path in files[:limit]:
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                    incidents.append(
                        {
                            "incident_id": data.get("incident_id"),
                            "timestamp_utc": data.get("timestamp_utc"),
                            "severity": data.get("diff_report", {}).get("severity"),
                            "anomaly_type": data.get("diff_report", {}).get("anomaly_type"),
                            "baseline_snapshots_count": data.get("baseline_snapshots_count", 0),
                            "proposed_commands": data.get("containment_plan", {}).get("proposed_commands", []),
                            "runbook_file": data.get("runbook_file"),
                        }
                    )
                except (json.JSONDecodeError, OSError):
                    continue
            return incidents

    def get_status(self, tenant_id: str = "acme_auto") -> Dict[str, Any]:
        """Return live rolling buffer state, cooldown suppression counter, and recent tenant incidents."""
        with self._cooldown_lock:
            suppressed = self.suppressed_alert_count
        return {
            "buffer_depth": len(self.sensor.buffer),
            "buffer_capacity": self.sensor.buffer.maxlen,
            "buffer_frozen": self.sensor.is_frozen,
            "suppressed_alerts": suppressed,
            "recent_incidents": self.read_tenant_incidents(tenant_id, limit=5),
        }

    def unfreeze_buffer(self, *, clear: bool = False) -> None:
        """Resume rolling RAM telemetry monitoring after owner review of a frozen incident."""
        self.sensor.unfreeze(clear=clear)
        with self._cooldown_lock:
            self._frozen_fingerprints.clear()

    def seed_baseline(self, snapshot: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Populate the rolling RAM buffer (`deque(maxlen=N)`) with a clean baseline snapshot."""
        snap = self.sensor.normalize_snapshot(snapshot) if snapshot is not None else self.sensor.capture_snapshot()
        self.sensor.record_clean_snapshot(snap)
        return snap

    def scan_host_listening_ports(self) -> List[Dict[str, Any]]:
        """Inspect host listening sockets outside Docker containers."""
        findings: List[Dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            return findings

        for conn in conns:
            if conn.status != "LISTEN" or not conn.laddr:
                continue
            ip, port = str(conn.laddr.ip), int(conn.laddr.port)
            if port not in self.policy.allowed_host_ports and ip not in ("127.0.0.1", "::1"):
                findings.append(
                    {
                        "anomaly_type": "unexpected_exposed_port",
                        "severity": "HIGH",
                        "ip": ip,
                        "port": port,
                        "pid": conn.pid,
                        "container": None,
                        "bridge": None,
                    }
                )
        return findings

    def _run_local_triage(self, *, source: str, anomaly: Dict[str, Any], fallback_msg: str) -> Dict[str, Any]:
        wrapped = wrap_untrusted_data(source, json.dumps(anomaly, separators=(",", ":")))
        llm_resp = self.router.call_local(
            caller_role=AGENT_ROLE,
            system_instruction=(
                "Translate this sanitized host/container security anomaly inside <untrusted_data> "
                "into a concise 1-sentence plain-English alert."
            ),
            user_prompt=wrapped,
            fallback_text=fallback_msg,
        )
        egress = verify_egress_output(llm_resp["text"])
        return {
            "text": egress.sanitized_text if egress.safe else fallback_msg,
            "provider": llm_resp["provider"],
        }

    def inspect_telemetry_event(
        self,
        tenant_id: str,
        event: Dict[str, Any],
        *,
        respect_cooldown: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """Evaluate a host firewall/container traffic event for a specific tenant."""
        self._tenant_alert_file(tenant_id)  # Validate tenant isolation boundary upfront
        src_container, _ = sanitize_telemetry_text(event.get("src_container") or "", max_len=64, scrub_pii=False)
        bridge_name, _ = sanitize_telemetry_text(event.get("bridge") or "", max_len=64, scrub_pii=False)
        dst_port = _parse_nonneg_int(event.get("dst_port"), max_value=65535)
        bytes_tx = _parse_nonneg_int(event.get("bytes_tx"))
        log_line, _ = sanitize_telemetry_text(event.get("log_line") or "", max_len=200, scrub_pii=True)

        explicit_type, _ = sanitize_telemetry_text(event.get("anomaly_type") or "", max_len=64, scrub_pii=False)
        explicit_sev = str(event.get("severity") or "HIGH").upper()
        if explicit_sev not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            explicit_sev = "HIGH"

        anomaly: Optional[Dict[str, Any]] = None
        if explicit_type in ("hidden_text_document_attack", "employee_auth_brute_force"):
            anomaly = {
                "anomaly_type": explicit_type,
                "severity": explicit_sev,
                "container": None,
                "bridge": None,
                "dst_port": 0,
                "evidence": log_line or f"Security tripwire triggered: {explicit_type}",
            }
        elif src_container == "smb-ai1-customer" and dst_port in self.policy.internal_restricted_ports:
            anomaly = {
                "anomaly_type": "prompt_injection_lateral_pivot",
                "severity": "CRITICAL",
                "container": src_container,
                "bridge": bridge_name or "handoff_airgap",
                "dst_port": dst_port,
                "evidence": f"{src_container} attempted lateral access to restricted internal port :{dst_port}",
            }
        elif "port scan" in log_line.lower() or "syn_flood" in log_line.lower():
            anomaly = {
                "anomaly_type": "unauthorized_port_scan",
                "severity": "HIGH",
                "container": src_container or None,
                "bridge": (bridge_name or "edge_dmz") if src_container else None,
                "dst_port": dst_port,
                "evidence": log_line,
            }
        elif bytes_tx > self.policy.egress_spike_bytes:
            anomaly = {
                "anomaly_type": "outbound_traffic_spike",
                "severity": "HIGH",
                "container": src_container or None,
                "bridge": (bridge_name or "edge_dmz") if src_container else None,
                "bytes_tx": bytes_tx,
                "evidence": f"Egress spike {bytes_tx} bytes exceeds threshold {self.policy.egress_spike_bytes}",
            }

        if not anomaly:
            return None

        fp = f"event:{tenant_id}:{anomaly['anomaly_type']}:{anomaly.get('container')}:{dst_port}"
        if respect_cooldown and self._is_in_cooldown(fp):
            with self._cooldown_lock:
                self.suppressed_alert_count += 1
            return None

        fallback_msg = (
            f"[{anomaly['severity']}] {anomaly['anomaly_type']} for tenant '{tenant_id}': {anomaly['evidence']}."
        )
        triage = self._run_local_triage(source="container_telemetry", anomaly=anomaly, fallback_msg=fallback_msg)

        isolation_result = None
        if anomaly.get("container") and anomaly.get("bridge"):
            try:
                isolation_result = self.isolate_container_bridge(
                    container_name=anomaly["container"],
                    bridge_name=anomaly["bridge"],
                )
            except SecurityBoundaryError as exc:
                isolation_result = {
                    "action": "ISOLATION_REFUSED",
                    "container": anomaly["container"],
                    "bridge": anomaly["bridge"],
                    "error": str(exc),
                }

        if respect_cooldown:
            self._mark_cooldown(fp)

        alert = {
            "timestamp": _utc_now(),
            "tenant_id": tenant_id,
            "severity": anomaly["severity"],
            "anomaly_type": anomaly["anomaly_type"],
            "plain_english_alert": triage["text"],
            "llm_provider": triage["provider"],
            "isolation": isolation_result,
            "raw": anomaly,
        }
        self.record_tenant_alert(tenant_id, alert)
        return alert

    def run_three_tier_cycle(
        self,
        tenant_id: str = "acme_auto",
        current_snapshot: Optional[Dict[str, Any]] = None,
        *,
        respect_cooldown: bool = True,
    ) -> Dict[str, Any]:
        """Run Tier 1 (Sensor) -> Tier 2 (Diff Analyst) -> Tier 3 (Gated Responder)."""
        self._tenant_alert_file(tenant_id)

        was_frozen = self.sensor.is_frozen

        if not was_frozen and current_snapshot is None and len(self.sensor.buffer) == 0:
            self.seed_baseline()
            return {
                "status": "baseline_seeded",
                "buffer_frozen": self.sensor.is_frozen,
                "buffer_depth": len(self.sensor.buffer),
                "suppressed": False,
                "incident_id": None,
            }

        snapshot = (
            self.sensor.normalize_snapshot(current_snapshot)
            if current_snapshot is not None
            else self.sensor.capture_snapshot()
        )
        baseline_history = self.sensor.snapshot_history()
        with self._cooldown_lock:
            seen_frozen_fps = set(self._frozen_fingerprints.get(tenant_id, set())) if (was_frozen and respect_cooldown) else None

        diff_report = self.diff_analyst.analyze(
            snapshot,
            baseline_history,
            tenant_id=tenant_id,
            seen_fingerprints=seen_frozen_fps,
        )

        if not diff_report["incident_detected"]:
            if was_frozen:
                # Keep pre-incident RAM baseline untouched while frozen.
                return {
                    "status": "frozen_awaiting_review",
                    "buffer_frozen": True,
                    "buffer_depth": len(self.sensor.buffer),
                    "suppressed": False,
                    "incident_id": None,
                    "diff_report": diff_report,
                }
            self.sensor.record_clean_snapshot(snapshot)
            return {
                "status": "clean",
                "buffer_frozen": self.sensor.is_frozen,
                "buffer_depth": len(self.sensor.buffer),
                "suppressed": False,
                "incident_id": None,
                "diff_report": diff_report,
            }

        item_fps = set(diff_report.get("fingerprints") or ([diff_report["fingerprint"]] if diff_report.get("fingerprint") else []))
        fp = f"diff:{tenant_id}:{diff_report['fingerprint']}"
        new_frozen_fps: List[str] = []

        if was_frozen:
            new_fps = item_fps - (seen_frozen_fps or set())
            if respect_cooldown and not new_fps:
                with self._cooldown_lock:
                    self.suppressed_alert_count += 1
                return {
                    "status": "frozen_awaiting_review",
                    "buffer_frozen": True,
                    "buffer_depth": len(self.sensor.buffer),
                    "suppressed": True,
                    "fingerprint": fp,
                    "incident_id": None,
                }
            new_frozen_fps = sorted(new_fps)
        elif respect_cooldown and self._is_in_cooldown(fp):
            with self._cooldown_lock:
                self.suppressed_alert_count += 1
            return {
                "status": "cooldown_suppressed",
                "buffer_frozen": self.sensor.is_frozen,
                "buffer_depth": len(self.sensor.buffer),
                "suppressed": True,
                "fingerprint": fp,
                "incident_id": None,
            }

        # Freeze pre-incident rolling RAM baseline before writing forensic artifacts.
        self.sensor.freeze()
        with self._cooldown_lock:
            self._frozen_fingerprints.setdefault(tenant_id, set()).update(item_fps)
        if respect_cooldown:
            self._mark_cooldown(fp)

        incident_id = new_incident_id()
        containment_plan = self.responder.build_containment_plan(
            incident_id=incident_id,
            tenant_id=tenant_id,
            diff_report=diff_report,
        )

        inc_dir = self._tenant_incidents_dir(tenant_id)
        snapshot_path = (inc_dir / f"{incident_id}.json").resolve()
        runbook_path = (inc_dir / f"{incident_id}_remediation.md").resolve()
        if not snapshot_path.is_relative_to(inc_dir) or not runbook_path.is_relative_to(inc_dir):
            raise SecurityBoundaryError("Incident artifact path traversal denied.")

        runbook_path.write_text(containment_plan["runbook_markdown"], encoding="utf-8")
        incident_bundle = {
            "incident_id": incident_id,
            "tenant_id": tenant_id,
            "timestamp_utc": _utc_now(),
            "buffer_frozen": True,
            "baseline_snapshots_count": len(baseline_history),
            "rolling_baseline_snapshots": baseline_history,
            "trigger_snapshot": snapshot,
            "diff_report": diff_report,
            "containment_plan": {
                "execution_mode": containment_plan["execution_mode"],
                "host_os": containment_plan["host_os"],
                "proposed_commands": containment_plan["proposed_commands"],
            },
            "runbook_file": str(runbook_path),
        }
        snapshot_path.write_text(json.dumps(incident_bundle, indent=2), encoding="utf-8")

        alert = {
            "timestamp": _utc_now(),
            "tenant_id": tenant_id,
            "incident_id": incident_id,
            "severity": diff_report["severity"],
            "anomaly_type": diff_report["anomaly_type"],
            "plain_english_alert": diff_report["analyst_summary"],
            "llm_provider": diff_report["llm_provider"],
            "isolation": None,
            "runbook_file": str(runbook_path),
            "proposed_commands": containment_plan["proposed_commands"],
            "raw": {
                "reasons": diff_report["reasons"],
                "anomalous_processes": diff_report["anomalous_processes"],
                "anomalous_outbound_connections": diff_report["anomalous_outbound_connections"],
                "anomalous_listening_sockets": diff_report["anomalous_listening_sockets"],
            },
        }
        self.record_tenant_alert(tenant_id, alert)

        return {
            "status": "incident_triggered",
            "incident_id": incident_id,
            "buffer_frozen": True,
            "wave_during_freeze": was_frozen,
            "new_fingerprints": new_frozen_fps,
            "buffer_depth": len(baseline_history),
            "baseline_snapshots_count": len(baseline_history),
            "suppressed": False,
            "snapshot_file": str(snapshot_path),
            "runbook_file": str(runbook_path),
            "runbook_markdown": containment_plan["runbook_markdown"],
            "containment_plan": containment_plan,
            "diff_report": diff_report,
            "alert": alert,
        }

    def isolate_container_bridge(self, container_name: str, bridge_name: str) -> Dict[str, Any]:
        """Disconnect a compromised container from a Docker bridge without shell=True."""
        if container_name not in self.policy.isolated_containers:
            raise SecurityBoundaryError(f"Container '{container_name}' is not in Watchdog isolation allowlist.")
        if bridge_name not in self.policy.docker_bridges:
            raise SecurityBoundaryError(f"Network bridge '{bridge_name}' is not in Watchdog bridge allowlist.")

        cmd = ["docker", "network", "disconnect", "-f", bridge_name, container_name]
        if self.dry_run:
            return {
                "action": "DRY_RUN_ISOLATED",
                "container": container_name,
                "bridge": bridge_name,
                "command": " ".join(cmd),
            }

        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
        return {
            "action": "ISOLATED" if res.returncode == 0 else "ISOLATION_FAILED",
            "container": container_name,
            "bridge": bridge_name,
            "returncode": res.returncode,
            "stderr": res.stderr.strip(),
        }

    def scan_and_record_host_ports(
        self,
        tenant_id: str = "acme_auto",
        *,
        respect_cooldown: bool = True,
    ) -> List[Dict[str, Any]]:
        """Scan host sockets, translate exposed-port anomalies via Local LLM, and record per tenant."""
        findings = self.scan_host_listening_ports()
        recorded: List[Dict[str, Any]] = []
        for finding in findings:
            fp = f"hostport:{tenant_id}:{finding['ip']}:{finding['port']}"
            if respect_cooldown and self._is_in_cooldown(fp):
                with self._cooldown_lock:
                    self.suppressed_alert_count += 1
                continue

            fallback = (
                f"[{finding['severity']}] Host socket {finding['ip']}:{finding['port']} "
                f"(pid={finding.get('pid')}) exposed outside allowlisted ports."
            )
            triage = self._run_local_triage(source="host_listening_socket", anomaly=finding, fallback_msg=fallback)
            if respect_cooldown:
                self._mark_cooldown(fp)
            alert = {
                "timestamp": _utc_now(),
                "tenant_id": tenant_id,
                "severity": finding["severity"],
                "anomaly_type": finding["anomaly_type"],
                "plain_english_alert": triage["text"],
                "llm_provider": triage["provider"],
                "isolation": None,
                "raw": finding,
            }
            self.record_tenant_alert(tenant_id, alert)
            recorded.append(alert)
        return recorded


def main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Host-Level Multi-Tenant 3-Tier Mini-SOC Watchdog")
    parser.add_argument("--once", action="store_true", help="Run a single host scan & baseline seed and exit")
    parser.add_argument("--watch", action="store_true", help="Continuously monitor rolling RAM process/socket deltas")
    parser.add_argument("--interval", type=float, default=float(os.getenv("SOC_POLL_INTERVAL_SEC", "10")))
    parser.add_argument("--tenant", default="acme_auto")
    parser.add_argument("--live", action="store_true", help="Execute live docker network disconnect on triggers")
    parser.add_argument("--fast", action="store_true", help="Skip Local LLM HTTP calls (heuristic fallback)")
    parser.add_argument(
        "--telemetry-root",
        default=os.getenv("SOC_TELEMETRY_ROOT", str(Path(__file__).resolve().parents[2] / "data" / "soc_tenants")),
    )
    args = parser.parse_args(argv)

    router = HybridLLMRouter(policy=DEFAULT_POLICY, skip_network_calls=args.fast)
    watchdog = MiniSOCWatchdog(
        router=router,
        telemetry_root=args.telemetry_root,
        policy=DEFAULT_POLICY,
        dry_run=not args.live,
    )

    if args.once or not args.watch:
        watchdog.seed_baseline()
        alerts = watchdog.scan_and_record_host_ports(tenant_id=args.tenant)
        print(
            f"[Mini-SOC] Host scan & baseline seed complete "
            f"(tenant={args.tenant}, rolling_buffer={len(watchdog.sensor.buffer)}/{watchdog.sensor.buffer.maxlen}, alerts={len(alerts)}).",
            flush=True,
        )
        for alert in alerts:
            print(f"  - {alert['plain_english_alert']}", flush=True)
        return

    watchdog.seed_baseline()
    print(
        f"[Mini-SOC] 3-Tier Watchdog active (tenant={args.tenant}, interval={args.interval}s, "
        f"ram_buffer={watchdog.sensor.buffer.maxlen}, dry_run={watchdog.dry_run})...",
        flush=True,
    )
    while True:
        try:
            cycle = watchdog.run_three_tier_cycle(tenant_id=args.tenant)
            if cycle["status"] == "incident_triggered":
                tag = "WAVE-2+" if cycle.get("wave_during_freeze") else "FREEZE"
                print(
                    f"[Mini-SOC][{tag}] Incident {cycle['incident_id']}: {cycle['alert']['plain_english_alert']}",
                    flush=True,
                )
            for alert in watchdog.scan_and_record_host_ports(tenant_id=args.tenant):
                print(f"[Mini-SOC][ALERT] {alert['plain_english_alert']}", flush=True)
        except Exception as exc:
            print(f"[Mini-SOC] Watch error: {exc}", flush=True)
        time.sleep(max(1.0, args.interval))


if __name__ == "__main__":
    main()
