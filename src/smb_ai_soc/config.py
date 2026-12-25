"""Central security boundaries, network allowlists, and hard-coded HITL caps."""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, FrozenSet, Tuple


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _load_watchdog_extra_processes() -> FrozenSet[str]:
    raw = os.getenv("WATCHDOG_EXTRA_PROCESSES", "")
    return frozenset(p.strip().lower() for p in raw.split(",") if p.strip())


_BASE_WATCHDOG_APPROVED_PROCESSES: FrozenSet[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "explorer.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "searchhost.exe",
        "runtimebroker.exe",
        "conhost.exe",
        "ollama.exe",
        "ollama app.exe",
        "kernel_task",
        "launchd",
        "system_profiler",
        "mdworker_shared",
        "mds",
        "mds_stores",
        "spotlight",
        "corespotlightd",
        "spotlightknowledged",
        "windowserver",
        "loginwindow",
        "logind",
        "dock",
        "finder",
        "cfprefsd",
        "distnoted",
        "notifyd",
        "trustd",
        "securityd",
        "securityd_system",
        "syspolicyd",
        "opendirectoryd",
        "coreaudiod",
        "nsurlsessiond",
        "networkserviceproxy",
        "airplayxpchelper",
        "biometrickitd",
        "useractivityd",
        "sharingd",
        "apsd",
        "tccd",
        "lsd",
        "powerd",
        "usermanagerd",
        "configd",
        "mdnsresponder",
        "airportd",
        "bluetoothd",
        "bluetoothuserd",
        "managedclient",
        "mdmclient",
        "trustevaluationagent",
        "trustevaluationa",
        "uncd",
        "biomesyncd",
        "sourcekitservice",
        "ibtoold",
        "llama-server",
        "systemd",
        "init",
        "kthreadd",
        "syslogd",
        "dockerd",
        "containerd",
        "postgres",
        "nginx",
        "squid",
        "ollama",
    }
)


def load_dotenv_file(env_path: str | Path | None = None) -> None:
    """Load key=value pairs from .env into os.environ without overwriting existing vars."""
    path = Path(env_path) if env_path else Path(__file__).resolve().parents[2] / ".env"
    if not path.is_file():
        return
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, val)


load_dotenv_file()


class SecurityBoundaryError(PermissionError):
    """Raised whenever an agent attempts to cross a network, model, or privilege boundary."""


@dataclass(frozen=True)
class SecurityPolicy:
    # Hybrid LLM Role Access Controls
    cloud_allowed_roles: FrozenSet[str] = frozenset({"ai1_customer_service"})
    local_allowed_roles: FrozenSet[str] = frozenset(
        {"ai2_inventory", "ai3_accounting", "mini_soc_watchdog", "orchestrator"}
    )
    allowed_local_hosts: FrozenSet[str] = frozenset({"127.0.0.1", "localhost", "::1", "local-llm"})

    # Hard-coded HITL Supply & Dynamic Financial Budget Caps
    max_po_units_per_sku: int = int(os.getenv("MAX_PO_UNITS_PER_SKU", "250"))
    max_po_amount_usd: float = float(os.getenv("MAX_PO_AMOUNT_USD", "2500.00"))
    monthly_parts_budget_usd: float = float(os.getenv("MONTHLY_PARTS_BUDGET_USD", "4500.00"))
    accounting_spike_multiplier: float = 2.5
    # AI-3 accounting access mode (strictly read-only by default; configured via ACCOUNTING_READ_ONLY).
    accounting_read_only: bool = field(default_factory=lambda: _env_bool("ACCOUNTING_READ_ONLY", True))

    # Denial-of-Wallet & Queue Backpressure Limits
    daily_cloud_call_limit: int = int(os.getenv("DAILY_CLOUD_CALL_LIMIT", "250"))
    daily_cloud_char_limit: int = int(os.getenv("DAILY_CLOUD_CHAR_LIMIT", "300000"))
    max_pending_stock_queries: int = int(os.getenv("MAX_PENDING_STOCK_QUERIES", "500"))
    ai1_max_sessions: int = 1000
    ai1_session_ttl_sec: int = 3600

    # Host & Container Port Segmentation Rules
    public_exposed_ports: FrozenSet[int] = frozenset({443})
    internal_restricted_ports: FrozenSet[int] = frozenset({5432, 8002, 8003, 8091, 11434, 11435})
    allowed_host_ports: FrozenSet[int] = frozenset({22, 53, 80, 443, 5050, 5055, 8090, 8091, 11434, 11435})

    # Watchdog Allowlisted Container & Bridge Names for Automated Isolation
    isolated_containers: FrozenSet[str] = frozenset(
        {"smb-ai1-customer", "smb-ai2-inventory", "smb-ai3-accounting", "smb-orchestrator"}
    )
    docker_bridges: FrozenSet[str] = frozenset(
        {"edge_dmz", "handoff_airgap", "internal_ops_net", "local_llm_net"}
    )
    egress_spike_bytes: int = 50 * 1024 * 1024  # 50 MB window spike threshold

    # Host Mini-SOC 3-Tier Rolling Buffer & Cooldown Controls
    watchdog_buffer_size: int = int(os.getenv("SOC_SNAPSHOT_BUFFER_SIZE", "3"))
    watchdog_alert_cooldown_sec: int = int(os.getenv("SOC_ALERT_COOLDOWN_SEC", "300"))
    watchdog_approved_remote_ports: FrozenSet[int] = frozenset({53, 80, 443, 853, 11434, 11435})
    watchdog_approved_processes: FrozenSet[str] = field(
        default_factory=lambda: _BASE_WATCHDOG_APPROVED_PROCESSES | _load_watchdog_extra_processes()
    )


# Public SKU catalog identifiers (allows AI-1 to construct valid stock_check schema queries without DB reads)
PUBLIC_SKU_CATALOG: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "SKU-BRAKE-01": ("Ceramic Brake Pad Set", ("brake", "brakes", "pad", "pads", "ceramic")),
    "SKU-FILTER-09": ("Synthetic Oil Filter Pack", ("oil", "filter", "synthetic", "lube")),
    "SKU-BATTERY-04": ("AGM 12V Battery", ("battery", "batteries", "agm", "12v")),
    "SKU-TIRE-17": ("All-Season Radial 225/65R17", ("tire", "tires", "radial", "225/65r17")),
}

DEFAULT_POLICY = SecurityPolicy()
