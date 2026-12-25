"""Three-tier host & edge Mini-SOC pipeline (Sensor -> Diff Analyst -> Gated Responder).

Tier 1 (TelemetrySensor):
  - Read-only collection of host processes, outbound sockets, and listening ports.
  - Maintains a bounded in-memory rolling RAM buffer (`collections.deque(maxlen=N)`).
  - Scrubs secrets, control characters, invisible Unicode, and XML wrapper tags at capture.

Tier 2 (DiffAnalyst):
  - Zero system execution tools.
  - Evaluates current snapshot deltas against the rolling RAM baseline + policy allowlists.
  - Translates stripped telemetry deltas via Local System LLM (`127.0.0.1` only) wrapped in XML tags.

Tier 3 (GatedResponder):
  - Zero automatic host execution (`shell=False`, never runs Stop-Process/kill/pfctl/iptables).
  - Validates PIDs, ports, and IP addresses strictly before drafting OS-specific containment + rollback runbooks.
  - Verifies generated Markdown with Tier 3 egress guardrails prior to persistence.
"""

from __future__ import annotations

import collections
import ipaddress
import json
import platform
import re
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

import psutil

from .config import DEFAULT_POLICY, SecurityPolicy
from .llm_router import HybridLLMRouter
from .security_firewall import sanitize_ingress_text, verify_egress_output, wrap_untrusted_data

AGENT_ROLE = "mini_soc_watchdog"

_LOLBIN_CMDLINE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "encoded_powershell",
        re.compile(
            r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|en|enc|enco|encod|encodedcommand)\s+[A-Za-z0-9+/=]{12,}"
        ),
    ),
    (
        "reverse_shell_socket",
        re.compile(
            r"(?i)(?:/dev/(?:tcp|udp)/[^\s]+|\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:e|c)\s+|\bsocat\b[^\n]*exec:)"
        ),
    ),
    (
        "piped_remote_script",
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b"),
    ),
    (
        "known_offensive_tool",
        re.compile(r"(?i)\b(?:mimikatz|sekurlsa::|xmrig|stratum\+tcp://|meterpreter)\b"),
    ),
)

_SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_telemetry_text(value: Any, *, max_len: int = 200, scrub_pii: bool = True) -> Tuple[str, Dict[str, int]]:
    """Strip control/invisible characters, credentials, and prompt tags from raw telemetry."""
    raw = str(value or "")
    scan = sanitize_ingress_text(raw, max_chars=max_len, scrub_pii=scrub_pii)
    return scan.cleaned_text, scan.redaction_counts


def _safe_display_label(value: Any, max_len: int = 64) -> str:
    """Restrict process labels in analyst reasons/runbooks to inert identifier characters."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "unknown")).strip("_")
    return (cleaned or "unknown")[:max_len]


def _highest_severity(severities: Sequence[str]) -> str:
    best = "LOW"
    best_rank = 0
    for sev in severities:
        norm = str(sev or "LOW").upper()
        rank = _SEVERITY_ORDER.get(norm, 1)
        if rank > best_rank:
            best = norm
            best_rank = rank
    return best


def _safe_int(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _safe_ip(value: Any) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


class TelemetrySensor:
    """Tier 1 strictly read-only sensor with rolling RAM baseline buffer (`deque(maxlen=N)`)."""

    def __init__(self, buffer_size: int = 3) -> None:
        self._lock = threading.Lock()
        self.buffer: Deque[Dict[str, Any]] = collections.deque(maxlen=max(1, int(buffer_size)))
        self.is_frozen: bool = False

    def freeze(self) -> None:
        with self._lock:
            self.is_frozen = True

    def unfreeze(self, clear: bool = False) -> None:
        with self._lock:
            self.is_frozen = False
            if clear:
                self.buffer.clear()

    def snapshot_history(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self.buffer)

    def record_clean_snapshot(self, snapshot: Dict[str, Any]) -> bool:
        """Append a clean snapshot into the rolling RAM window unless frozen on an incident."""
        with self._lock:
            if self.is_frozen:
                return False
            self.buffer.append(snapshot)
            return True

    def _normalize_process(self, item: Dict[str, Any], total_redactions: Dict[str, int]) -> Dict[str, Any]:
        raw_cmd = item.get("cmdline")
        if isinstance(raw_cmd, list):
            raw_cmd = " ".join(str(x) for x in raw_cmd)
        clean_name, r_name = sanitize_telemetry_text(item.get("name") or "unknown", max_len=64, scrub_pii=False)
        clean_exe, r_exe = sanitize_telemetry_text(item.get("exe") or "", max_len=240, scrub_pii=False)
        clean_cmd, r_cmd = sanitize_telemetry_text(raw_cmd or "", max_len=240, scrub_pii=True)
        clean_user, r_user = sanitize_telemetry_text(item.get("username") or "unknown", max_len=64, scrub_pii=False)
        clean_status, _ = sanitize_telemetry_text(item.get("status") or "unknown", max_len=24, scrub_pii=False)
        for counts in (r_name, r_exe, r_cmd, r_user):
            for k, v in counts.items():
                total_redactions[k] = total_redactions.get(k, 0) + v
        return {
            "pid": _safe_int(item.get("pid")),
            "ppid": _safe_int(item.get("ppid")),
            "name": clean_name or "unknown",
            "exe": clean_exe,
            "cmdline": clean_cmd,
            "username": clean_user or "unknown",
            "status": clean_status or "unknown",
        }

    def _normalize_outbound(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        raw_ip = str(item.get("remote_ip") or "").strip()
        r_ip = _safe_ip(raw_ip.split("%", 1)[0])
        if not r_ip:
            r_ip, _ = sanitize_telemetry_text(raw_ip, max_len=48, scrub_pii=False)
            r_ip = _safe_display_label(r_ip, max_len=48) if r_ip else ""
        r_port = _safe_int(item.get("remote_port"))
        if not r_ip or r_port is None or r_ip.startswith("127.") or r_ip in ("::1", "0.0.0.0", "::"):
            return None
        clean_proc, _ = sanitize_telemetry_text(item.get("process_name") or "unknown", max_len=64, scrub_pii=False)
        clean_local, _ = sanitize_telemetry_text(item.get("local_address") or "", max_len=64, scrub_pii=False)
        clean_status, _ = sanitize_telemetry_text(item.get("status") or "ESTABLISHED", max_len=24, scrub_pii=False)
        return {
            "pid": _safe_int(item.get("pid")),
            "process_name": clean_proc or "unknown",
            "local_address": clean_local,
            "remote_ip": r_ip,
            "remote_port": r_port,
            "status": clean_status or "ESTABLISHED",
        }

    def _normalize_listening(self, item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        raw_ip = str(item.get("ip") or "").strip()
        ip = _safe_ip(raw_ip.split("%", 1)[0])
        if not ip:
            clean_raw, _ = sanitize_telemetry_text(raw_ip, max_len=48, scrub_pii=False)
            ip = _safe_display_label(clean_raw, max_len=48) if clean_raw else ""
        port = _safe_int(item.get("port"))
        if not ip or port is None or ip in ("127.0.0.1", "::1"):
            return None
        clean_proc, _ = sanitize_telemetry_text(item.get("process_name") or "unknown", max_len=64, scrub_pii=False)
        return {
            "ip": ip,
            "port": port,
            "pid": _safe_int(item.get("pid")),
            "process_name": clean_proc or "unknown",
        }

    def normalize_snapshot(self, snapshot: Dict[str, Any]) -> Dict[str, Any]:
        """Sanitize an externally provided snapshot using identical Tier 1 scrubbers."""
        total_redactions: Dict[str, int] = {}
        processes = [self._normalize_process(p, total_redactions) for p in snapshot.get("processes", [])]
        outbound: List[Dict[str, Any]] = []
        for conn in snapshot.get("outbound_connections", []):
            norm = self._normalize_outbound(conn)
            if norm is not None:
                outbound.append(norm)
        listening: List[Dict[str, Any]] = []
        for sock in snapshot.get("listening_sockets", []):
            norm = self._normalize_listening(sock)
            if norm is not None:
                listening.append(norm)
        clean_os, _ = sanitize_telemetry_text(snapshot.get("host_os") or platform.system(), max_len=32, scrub_pii=False)
        return {
            "timestamp_utc": str(snapshot.get("timestamp_utc") or snapshot.get("timestamp") or _utc_now()),
            "host_os": clean_os or platform.system(),
            "processes": processes,
            "outbound_connections": outbound,
            "listening_sockets": listening,
            "redaction_counts": total_redactions,
        }

    def capture_snapshot(self) -> Dict[str, Any]:
        """Capture a sanitized read-only snapshot of live processes and sockets."""
        total_redactions: Dict[str, int] = {}
        pid_names: Dict[int, str] = {}
        processes: List[Dict[str, Any]] = []

        try:
            proc_iter = psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "status"])
        except Exception:
            proc_iter = []

        for proc in proc_iter:
            try:
                info = proc.info
                norm = self._normalize_process(info, total_redactions)
                processes.append(norm)
                if norm["pid"] is not None:
                    pid_names[norm["pid"]] = norm["name"]
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        outbound: List[Dict[str, Any]] = []
        listening: List[Dict[str, Any]] = []
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            conns = []

        for conn in conns:
            proc_name = pid_names.get(conn.pid) if conn.pid else None
            if proc_name is None and conn.pid:
                try:
                    proc_name, _ = sanitize_telemetry_text(psutil.Process(conn.pid).name(), max_len=64, scrub_pii=False)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    proc_name = "unknown"

            if conn.status == "LISTEN" and conn.laddr:
                norm_listen = self._normalize_listening(
                    {
                        "ip": str(conn.laddr.ip),
                        "port": int(conn.laddr.port),
                        "pid": conn.pid,
                        "process_name": proc_name or "unknown",
                    }
                )
                if norm_listen is not None:
                    listening.append(norm_listen)

            if conn.raddr:
                norm_out = self._normalize_outbound(
                    {
                        "pid": conn.pid,
                        "process_name": proc_name or "unknown",
                        "local_address": f"{conn.laddr.ip if conn.laddr else ''}:{conn.laddr.port if conn.laddr else 0}",
                        "remote_ip": str(conn.raddr.ip),
                        "remote_port": int(conn.raddr.port),
                        "status": conn.status,
                    }
                )
                if norm_out is not None:
                    outbound.append(norm_out)

        return {
            "timestamp_utc": _utc_now(),
            "host_os": platform.system(),
            "processes": processes,
            "outbound_connections": outbound,
            "listening_sockets": listening,
            "redaction_counts": total_redactions,
        }


class DiffAnalyst:
    """Tier 2 zero-tool analyst comparing current telemetry against rolling RAM history."""

    _MACOS_TRUSTED_SYSTEM_PREFIXES: Tuple[str, ...] = (
        "/System/Library/",
        "/System/Applications/",
        "/System/Cryptexes/",
        "/usr/libexec/",
        "/usr/sbin/",
        "/usr/bin/",
        "/bin/",
        "/sbin/",
        "/Applications/Xcode.app/Contents/Developer/",
    )
    _NEVER_TRUSTED_BINARIES: frozenset[str] = frozenset(
        {
            "bash",
            "zsh",
            "sh",
            "csh",
            "tcsh",
            "ksh",
            "dash",
            "fish",
            "osascript",
            "python",
            "python3",
            "perl",
            "ruby",
            "php",
            "curl",
            "wget",
            "nc",
            "ncat",
            "netcat",
            "socat",
            "ssh",
            "scp",
            "sftp",
            "telnet",
            "openssl",
            "base64",
            "dd",
            "chmod",
            "chown",
            "powershell",
            "powershell.exe",
            "cmd.exe",
        }
    )

    def __init__(self, router: HybridLLMRouter, policy: SecurityPolicy = DEFAULT_POLICY) -> None:
        self.router = router
        self.policy = policy
        self._approved_procs = {p.lower() for p in policy.watchdog_approved_processes}
        self._approved_remote_ports = set(policy.watchdog_approved_remote_ports)

    @classmethod
    def _is_trusted_macos_system_process(cls, proc: Dict[str, Any], host_os: str) -> bool:
        """Trust immutable Darwin system executable paths only (never bare names or cmdline argv[0])."""
        if not host_os.lower().startswith("darwin"):
            return False
        name_l = str(proc.get("name") or "").strip().lower()
        if not name_l or name_l in cls._NEVER_TRUSTED_BINARIES:
            return False

        exe = str(proc.get("exe") or "").strip()
        if (
            not exe
            or not exe.startswith("/")
            or "//" in exe
            or "/./" in exe
            or any(ch in exe for ch in ("\x00", "\r", "\n"))
            or ".." in exe.split("/")
        ):
            return False

        base_l = exe.rsplit("/", 1)[-1].lower()
        if not base_l or base_l in cls._NEVER_TRUSTED_BINARIES:
            return False

        if exe.startswith(cls._MACOS_TRUSTED_SYSTEM_PREFIXES):
            return True
        if name_l == "llama-server" and (
            exe.startswith("/opt/homebrew/Cellar/ollama/")
            or exe.startswith("/opt/homebrew/opt/ollama/")
        ):
            return True
        return False

    def _build_baseline_index(
        self, baseline_history: Sequence[Dict[str, Any]]
    ) -> Tuple[set[int], set[str], set[Tuple[Optional[int], str]], set[Tuple[str, str, int]]]:
        known_pids: set[int] = set()
        known_names: set[str] = set()
        known_pid_cmds: set[Tuple[Optional[int], str]] = set()
        known_outbound: set[Tuple[str, str, int]] = set()

        for snap in baseline_history:
            for proc in snap.get("processes", []):
                pid = _safe_int(proc.get("pid"))
                name_l = str(proc.get("name") or "").lower()
                cmd = str(proc.get("cmdline") or "")
                if pid is not None:
                    known_pids.add(pid)
                if name_l:
                    known_names.add(name_l)
                known_pid_cmds.add((pid, cmd))
            for conn in snap.get("outbound_connections", []):
                known_outbound.add(
                    (
                        str(conn.get("process_name") or "").lower(),
                        str(conn.get("remote_ip") or ""),
                        int(conn.get("remote_port") or 0),
                    )
                )
        return known_pids, known_names, known_pid_cmds, known_outbound

    def analyze(
        self,
        current_snapshot: Dict[str, Any],
        baseline_history: Sequence[Dict[str, Any]],
        *,
        tenant_id: str,
        seen_fingerprints: Optional[set[str]] = None,
    ) -> Dict[str, Any]:
        """Compare `current_snapshot` to `baseline_history` and summarize any anomalies via Local LLM."""
        known_pids, known_names, known_pid_cmds, known_outbound = self._build_baseline_index(baseline_history)
        has_baseline = len(baseline_history) > 0
        host_os = str(current_snapshot.get("host_os") or platform.system())

        anomalous_processes: List[Dict[str, Any]] = []
        anomalous_outbound: List[Dict[str, Any]] = []
        anomalous_listening: List[Dict[str, Any]] = []
        severities: List[str] = []
        fingerprints: List[str] = []
        fp_reasons: List[Tuple[str, str]] = []

        for proc in current_snapshot.get("processes", []):
            pid = _safe_int(proc.get("pid"))
            name = str(proc.get("name") or "unknown")
            name_l = name.lower()
            cmdline = str(proc.get("cmdline") or "")

            lolbin_hits = [label for label, pat in _LOLBIN_CMDLINE_PATTERNS if pat.search(cmdline)]
            if lolbin_hits and (pid, cmdline) not in known_pid_cmds:
                reason = f"Matched suspicious command-line rule(s): {', '.join(lolbin_hits)}"
                fp_item = f"cmd:{name_l}:{','.join(lolbin_hits)}"
                anomalous_processes.append(
                    {
                        **proc,
                        "anomaly_type": "suspicious_process_command",
                        "severity": "CRITICAL",
                        "reason": reason,
                    }
                )
                severities.append("CRITICAL")
                fingerprints.append(fp_item)
                fp_reasons.append((fp_item, reason))
                continue

            if (
                has_baseline
                and pid not in known_pids
                and name_l not in self._approved_procs
                and name_l not in known_names
                and not self._is_trusted_macos_system_process(proc, host_os)
            ):
                safe_name = _safe_display_label(name)
                reason = f"Process '{safe_name}' (PID {pid}) absent from rolling RAM baseline and OS allowlist"
                fp_item = f"proc:{safe_name.lower()}"
                anomalous_processes.append(
                    {
                        **proc,
                        "anomaly_type": "unapproved_new_process",
                        "severity": "HIGH",
                        "reason": reason,
                    }
                )
                severities.append("HIGH")
                fingerprints.append(fp_item)
                fp_reasons.append((fp_item, reason))

        for conn in current_snapshot.get("outbound_connections", []):
            proc_name = str(conn.get("process_name") or "unknown")
            safe_proc = _safe_display_label(proc_name)
            proc_l = proc_name.lower()
            r_ip = str(conn.get("remote_ip") or "")
            r_port = int(conn.get("remote_port") or 0)
            key = (proc_l, r_ip, r_port)

            if r_port in self.policy.internal_restricted_ports:
                sev = "CRITICAL"
                reason = f"Restricted internal port :{r_port} contacted by '{safe_proc}' -> {r_ip}:{r_port}"
            elif r_port not in self._approved_remote_ports and key not in known_outbound:
                sev = "HIGH"
                reason = f"Unusual outbound socket to non-allowlisted port :{r_port} ({r_ip}) by '{safe_proc}'"
            else:
                continue

            fp_item = f"out:{safe_proc.lower()}:{r_ip}:{r_port}"
            anomalous_outbound.append(
                {
                    **conn,
                    "anomaly_type": "suspicious_outbound_socket",
                    "severity": sev,
                    "reason": reason,
                }
            )
            severities.append(sev)
            fingerprints.append(fp_item)
            fp_reasons.append((fp_item, reason))

        for sock in current_snapshot.get("listening_sockets", []):
            port = int(sock.get("port") or 0)
            ip = str(sock.get("ip") or "")
            if port not in self.policy.allowed_host_ports:
                reason = f"Exposed non-loopback listening socket {ip}:{port} outside host port allowlist"
                fp_item = f"listen:{ip}:{port}"
                anomalous_listening.append(
                    {
                        **sock,
                        "anomaly_type": "unexpected_exposed_port",
                        "severity": "HIGH",
                        "reason": reason,
                    }
                )
                severities.append("HIGH")
                fingerprints.append(fp_item)
                fp_reasons.append((fp_item, reason))

        incident_detected = bool(anomalous_processes or anomalous_outbound or anomalous_listening)
        if not incident_detected:
            return {
                "incident_detected": False,
                "severity": "LOW",
                "anomaly_type": "clean",
                "anomalous_processes": [],
                "anomalous_outbound_connections": [],
                "anomalous_listening_sockets": [],
                "reasons": [],
                "fingerprint": "clean",
                "fingerprints": [],
                "analyst_summary": "No telemetry delta anomalies detected.",
                "llm_provider": "none",
            }

        # Escalate to CRITICAL if a new/suspicious process AND unusual outbound socket occur together
        if anomalous_processes and anomalous_outbound:
            severities.append("CRITICAL")
        overall_severity = _highest_severity(severities)

        if anomalous_processes and anomalous_outbound:
            primary_type = "rogue_process_and_c2_socket"
        elif anomalous_processes:
            primary_type = anomalous_processes[0]["anomaly_type"]
        elif anomalous_outbound:
            primary_type = anomalous_outbound[0]["anomaly_type"]
        else:
            primary_type = "unexpected_exposed_port"

        reasons = [
            *(p["reason"] for p in anomalous_processes),
            *(c["reason"] for c in anomalous_outbound),
            *(s["reason"] for s in anomalous_listening),
        ]
        sorted_fps = sorted(set(fingerprints))
        fingerprint = "|".join(sorted_fps[:6])

        new_fps_set = set(sorted_fps) - seen_fingerprints if seen_fingerprints is not None else set(sorted_fps)
        lead_reason = next((r for fp_item, r in fp_reasons if fp_item in new_fps_set), reasons[0])

        compact_delta = {
            "tenant_id": tenant_id,
            "host_os": host_os,
            "baseline_window_count": len(baseline_history),
            "severity": overall_severity,
            "new_fingerprints": sorted(new_fps_set)[:10],
            "anomalous_processes": anomalous_processes[:10],
            "anomalous_outbound_connections": anomalous_outbound[:10],
            "anomalous_listening_sockets": anomalous_listening[:10],
        }
        fallback_summary = f"[{overall_severity}] {primary_type} for tenant '{tenant_id}': {lead_reason}"
        if seen_fingerprints is not None and set(sorted_fps).issubset(seen_fingerprints):
            analyst_summary = fallback_summary
            llm_provider = "suppressed_duplicate"
        else:
            wrapped_delta = wrap_untrusted_data("host_telemetry", json.dumps(compact_delta, separators=(",", ":")))
            llm_resp = self.router.call_local(
                caller_role=AGENT_ROLE,
                system_instruction=(
                    "You are an isolated SOC Diff Analyst. Summarize this sanitized telemetry delta in 1-2 plain-English "
                    "sentences strictly from the <untrusted_data> JSON. Do not invent facts or commands."
                ),
                user_prompt=wrapped_delta,
                fallback_text=fallback_summary,
            )
            egress = verify_egress_output(llm_resp["text"])
            analyst_summary = egress.sanitized_text if egress.safe else fallback_summary
            llm_provider = llm_resp["provider"]

        return {
            "incident_detected": True,
            "host_os": current_snapshot.get("host_os", platform.system()),
            "timestamp_utc": current_snapshot.get("timestamp_utc", _utc_now()),
            "severity": overall_severity,
            "anomaly_type": primary_type,
            "anomalous_processes": anomalous_processes,
            "anomalous_outbound_connections": anomalous_outbound,
            "anomalous_listening_sockets": anomalous_listening,
            "reasons": reasons,
            "fingerprint": fingerprint,
            "fingerprints": sorted_fps,
            "analyst_summary": analyst_summary,
            "llm_provider": llm_provider,
        }


class GatedResponder:
    """Tier 3 zero-execution responder producing human-gated OS containment runbooks."""

    def build_containment_plan(
        self,
        *,
        incident_id: str,
        tenant_id: str,
        diff_report: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Draft strict, human-gated OS containment & rollback commands without auto-executing."""
        host_os = str(diff_report.get("host_os") or platform.system())
        is_windows = host_os.lower().startswith("win")
        is_macos = host_os.lower().startswith("darwin")

        proposed_commands: List[Dict[str, str]] = []
        seen_cmds: set[str] = set()

        def _add_cmd(scope: str, command: str, rollback: str) -> None:
            if command in seen_cmds:
                return
            seen_cmds.add(command)
            proposed_commands.append({"scope": scope, "command": command, "rollback": rollback})

        for proc in diff_report.get("anomalous_processes", []):
            pid = _safe_int(proc.get("pid"))
            if pid is None or pid <= 0:
                continue
            if is_windows:
                _add_cmd(
                    "process",
                    f"Stop-Process -Id {pid} -Confirm",
                    f"# Verify parent process telemetry before restarting authorized binary for PID {pid}",
                )
            else:
                _add_cmd(
                    "process",
                    f"kill -STOP {pid}",
                    f"kill -CONT {pid}",
                )

        for conn in diff_report.get("anomalous_outbound_connections", []):
            ip = _safe_ip(conn.get("remote_ip"))
            port = _safe_int(conn.get("remote_port"))
            if not ip or port is None or port <= 0 or port > 65535:
                continue
            rule_tag = re.sub(r"[^A-Za-z0-9._-]", "_", ip)
            if is_windows:
                _add_cmd(
                    "outbound_network",
                    f'New-NetFirewallRule -DisplayName "SOC-Block-{rule_tag}-{port}" -Direction Outbound -RemoteAddress {ip} -RemotePort {port} -Protocol TCP -Action Block',
                    f'Remove-NetFirewallRule -DisplayName "SOC-Block-{rule_tag}-{port}"',
                )
            elif is_macos:
                _add_cmd(
                    "outbound_network",
                    f"sudo pfctl -t smb_soc_block -T add {ip}",
                    f"sudo pfctl -t smb_soc_block -T delete {ip}",
                )
            else:
                _add_cmd(
                    "outbound_network",
                    f"sudo iptables -I OUTPUT -d {ip} -p tcp --dport {port} -j DROP",
                    f"sudo iptables -D OUTPUT -d {ip} -p tcp --dport {port} -j DROP",
                )

        for sock in diff_report.get("anomalous_listening_sockets", []):
            port = _safe_int(sock.get("port"))
            pid = _safe_int(sock.get("pid"))
            if port is None or port <= 0 or port > 65535:
                continue
            if is_windows:
                _add_cmd(
                    "listening_socket",
                    f'New-NetFirewallRule -DisplayName "SOC-Block-Listen-{port}" -Direction Inbound -LocalPort {port} -Protocol TCP -Action Block',
                    f'Remove-NetFirewallRule -DisplayName "SOC-Block-Listen-{port}"',
                )
            elif pid and pid > 0:
                _add_cmd("listening_socket", f"kill -STOP {pid}", f"kill -CONT {pid}")

        lines = [
            f"# Gated Containment Runbook ({incident_id})",
            "",
            f"- **Tenant:** `{tenant_id}`",
            f"- **Host OS:** `{host_os}`",
            f"- **Severity:** `{diff_report.get('severity', 'HIGH')}`",
            f"- **Classification:** `{diff_report.get('anomaly_type', 'unknown')}`",
            "- **Execution Policy:** `HUMAN_APPROVAL_REQUIRED` (Zero automatic host execution)",
            "",
            "## 1. Analyst Summary",
            str(diff_report.get("analyst_summary") or "Anomaly detected by rolling baseline diff."),
            "",
            "## 2. Anomaly Findings",
        ]
        for reason in diff_report.get("reasons", []):
            lines.append(f"- {reason}")

        lines.extend(["", "## 3. Gated Containment Commands (Run ONLY After Human Review)"])
        if proposed_commands:
            for item in proposed_commands:
                lines.append(f"- **[{item['scope']}]** `{item['command']}`")
        else:
            lines.append("- Inspect tenant incident JSON snapshot manually; no direct PID/IP rule templated.")

        lines.extend(["", "## 4. Verification & Rollback Commands"])
        if proposed_commands:
            for item in proposed_commands:
                lines.append(f"- **Rollback ({item['scope']}):** `{item['rollback']}`")
        else:
            lines.append("- Unfreeze Watchdog RAM buffer after triage confirmation.")

        raw_markdown = "\n".join(lines) + "\n"
        egress = verify_egress_output(raw_markdown)
        safe_markdown = egress.sanitized_text
        if not egress.safe:
            safe_markdown = (
                f"# Gated Containment Runbook ({incident_id})\n\n"
                f"Runbook text replaced by Tier 3 safety filter ({', '.join(egress.findings)}).\n"
                f"Inspect frozen snapshot JSON for tenant `{tenant_id}`.\n"
            )

        return {
            "incident_id": incident_id,
            "execution_mode": "GATED_HUMAN_APPROVAL_ONLY",
            "host_os": host_os,
            "proposed_commands": proposed_commands,
            "runbook_markdown": safe_markdown,
        }


def new_incident_id() -> str:
    return f"INC-{uuid.uuid4().hex[:8].upper()}"
