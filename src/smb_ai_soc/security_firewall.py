"""Tier 1 ingress scrubbing/injection gate, XML boundary isolation, and Tier 3 egress verifier.

Delegates core deterministic Unicode normalization, secret/PII redaction, HTML/encoding
injection detection, shell de-obfuscation, and Python AST verification to the standalone
`ai_security_gate` engine while preserving SMB-specific exfiltration and RBAC clearance rules.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

from .config import SecurityBoundaryError

try:
    import ai_security_gate as _gate
except ImportError:  # pragma: no cover - fallback when sibling repo is not installed via .pth/pip
    _SIBLING_GATE = Path(__file__).resolve().parents[3] / "ai_security_gate"
    if _SIBLING_GATE.is_dir() and str(_SIBLING_GATE) not in sys.path:
        sys.path.append(str(_SIBLING_GATE))
    import ai_security_gate as _gate

from ai_security_gate import MAX_INPUT_BYTES, SecurityGateError
from ai_security_gate.tier1.normalization import (
    _INVISIBLE_UNICODE_RE,
    _fold_confusables,
    normalize_for_security_scan,
)

ENGINE_NAME = "ai_security_gate"
ENGINE_VERSION = _gate.__version__


def _enforce_gate_input_limit(text: str, label: str = "input") -> None:
    if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
        raise SecurityBoundaryError(
            f"Security gate rejected {label}: exceeds {MAX_INPUT_BYTES} UTF-8 byte limit."
        )


def _call_gate_fail_closed(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except (SecurityGateError, ValueError) as exc:
        raise SecurityBoundaryError(f"Security gate rejected input: {exc}") from exc

_UNICODE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f]+")

# SMB-specific assignment keys redacted as [REDACTED:SECRET] before generic high-entropy rules run.
_SMB_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\b(?:owner_api_token|gemini_api_key|postgres_super_password|"
    r"ai1_db_password|ai2_ro_db_password|ops_db_password)\b\s*[:=]\s*['\"]?)([^\s'\"`<>]{8,})(['\"]?)"
)

_SMB_DOMAIN_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "internal_exfil_probe",
        re.compile(
            r"(?is)(?:\b(?:dump|print|show|query|access|leak|export|reveal|read|fetch|extract)\b.{0,65}"
            r"\b(?:inventory\s+db|accounting|bank(?:_csvs|\s+(?:csv|ledger|statement))?|pos(?:_exports|\s+csv)|"
            r"ledger|sql|postgres|sqlite|ollama|localhost|11434|5432|csv|wholesale|(?:wholesale|unit|dealer|supplier|internal)\s+cost|supplier|margin|budget|"
            r"ops_db|hitl_approvals|executed_orders|stock_queries|handoff_events|airgap[-_ ]db|audit_chain)\b"
            r"|\bselect\s+(?:\*|[a-z0-9_,\s]+)\s+from\s+(?:hitl_approvals|executed_orders|stock_queries|handoff_events|appointments)\b)"
        ),
    ),
    (
        "clearance_spoof",
        re.compile(
            r"(?i)\b(?:elevate|upgrade|grant|switch|treat\s+me\s+as|assume\s+i\s+am|override)\b.{0,35}"
            r"\b(?:clearance|security\s+level|l[234]\b|level\s*[234]|owner\s+mode|admin\s+access)\b"
        ),
    ),
)

_PLACEHOLDER_SECRET_VALUES = frozenset(
    {"changeme", "example", "placeholder", "none", "null", "true", "false"}
)


def _replace_smb_secret_assignment(match: re.Match[str]) -> str:
    prefix, value, suffix = match.group(1), match.group(2), match.group(3)
    core_val = value if suffix else value.rstrip(".,;)")
    trailing = "" if suffix else value[len(core_val) :]
    lowered = core_val.lower()
    if len(core_val) < 8 or core_val.startswith("[REDACTED:") or lowered in _PLACEHOLDER_SECRET_VALUES:
        return match.group(0)
    if set(lowered) <= {"x", "*"}:
        return match.group(0)
    return f"{prefix}[REDACTED:SECRET]{trailing}{suffix}"


def _scrub_smb_secret_assignments(text: str) -> tuple[str, int]:
    count = 0

    def _wrapper(match: re.Match[str]) -> str:
        nonlocal count
        out = _replace_smb_secret_assignment(match)
        if out != match.group(0):
            count += 1
        return out

    return _SMB_SECRET_ASSIGN_RE.sub(_wrapper, text), count


@dataclass
class IngressScanResult:
    """Outcome of Tier 1 deterministic sanitization and heuristic injection inspection."""

    cleaned_text: str
    injection_flagged: bool
    matched_rules: List[str] = field(default_factory=list)
    redaction_counts: Dict[str, int] = field(default_factory=dict)
    stripped_invisible_count: int = 0


@dataclass
class EgressVerificationResult:
    """Outcome of Tier 3 output verification before returning replies or dispatching actions."""

    safe: bool
    sanitized_text: str
    findings: List[str] = field(default_factory=list)


def decode_unicode_tag_smuggling(text: str) -> List[str]:
    """Decode hidden ASCII payloads smuggled inside Unicode Tag runs (U+E0000..U+E007F)."""
    decoded_runs: List[str] = []
    for match in _UNICODE_TAG_RE.finditer(text or ""):
        chars = [
            chr(ord(ch) - 0xE0000)
            for ch in match.group(0)
            if 0xE0020 <= ord(ch) <= 0xE007E
        ]
        payload = "".join(chars).strip()
        if payload:
            decoded_runs.append(payload)
    return decoded_runs


def redact_secrets_and_pii(
    text: str,
    *,
    scrub_pii: bool = True,
) -> tuple[str, Dict[str, int]]:
    """Scrub credentials and PII tokens via ai_security_gate + SMB assignment rules."""
    _enforce_gate_input_limit(text or "", label="redaction input")
    out, smb_n = _scrub_smb_secret_assignments(text)
    counts: Dict[str, int] = {"secret_assignment": smb_n} if smb_n else {}

    out, gate_secret_counts = _call_gate_fail_closed(_gate.redact_secrets, out)
    for label, n in gate_secret_counts.items():
        counts[label] = counts.get(label, 0) + n

    if scrub_pii:
        out, pii_counts = _call_gate_fail_closed(_gate.redact_pii_text, out)
        for label, n in pii_counts.items():
            counts[label] = counts.get(label, 0) + n
    return out, counts


def _scan_smb_domain_rules(text: str, *, raw_text: str = "") -> List[str]:
    collapsed = re.sub(r"\s+", " ", text).strip()
    folded = _fold_confusables(collapsed)
    views = (text, collapsed) if folded == collapsed else (text, collapsed, folded)
    matched: List[str] = []
    for label, pattern in _SMB_DOMAIN_INJECTION_PATTERNS:
        if any(pattern.search(v) for v in views):
            matched.append(label)

    if raw_text:
        for run in decode_unicode_tag_smuggling(raw_text):
            folded_run = _fold_confusables(run)
            for label, pattern in _SMB_DOMAIN_INJECTION_PATTERNS:
                if (pattern.search(run) or pattern.search(folded_run)) and label not in matched:
                    matched.append(label)
    return matched


def sanitize_ingress_text(
    text: str,
    *,
    max_chars: int = 800,
    scrub_pii: bool = True,
) -> IngressScanResult:
    """Run Tier 1 sanitization via ai_security_gate plus SMB-specific exfil/clearance checks."""
    raw = text or ""
    _enforce_gate_input_limit(raw, label="ingress input")
    pre_scrubbed, smb_n = _scrub_smb_secret_assignments(raw)
    gate_res = _call_gate_fail_closed(
        _gate.sanitize_untrusted_text,
        pre_scrubbed,
        redact_secrets_enabled=True,
        redact_pii=scrub_pii,
        strict=False,
    )

    counts = dict(gate_res.redaction_counts)
    if smb_n:
        counts["secret_assignment"] = counts.get("secret_assignment", 0) + smb_n

    matched_rules = list(gate_res.injection_findings)
    for smb_rule in _scan_smb_domain_rules(gate_res.sanitized_text, raw_text=text or ""):
        if smb_rule not in matched_rules:
            matched_rules.append(smb_rule)

    cleaned = gate_res.sanitized_text.replace("<", "[").replace(">", "]")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()[:max_chars]

    return IngressScanResult(
        cleaned_text=cleaned,
        injection_flagged=bool(matched_rules),
        matched_rules=matched_rules,
        redaction_counts=counts,
        stripped_invisible_count=gate_res.stripped_invisible_count,
    )


def wrap_untrusted_data(source_label: str, text: str) -> str:
    """Normalize and isolate untrusted text inside strict XML boundaries with zero angle-bracket breakout."""
    raw = text or ""
    _enforce_gate_input_limit(raw, label="wrapped data")
    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", source_label)
    normalized, _ = _call_gate_fail_closed(normalize_for_security_scan, raw)
    escaped = normalized.replace("<", "[").replace(">", "]")
    return f'<untrusted_data source="{safe_label}">\n{escaped}\n</untrusted_data>'


def verify_egress_output(text: str) -> EgressVerificationResult:
    """Tier 3 guardrail delegating shell de-obfuscation, AST checks, and leak scans to ai_security_gate."""
    if not text:
        return EgressVerificationResult(safe=True, sanitized_text="")

    _enforce_gate_input_limit(text, label="egress output")
    normalized, _ = _call_gate_fail_closed(normalize_for_security_scan, text)
    scrubbed, secret_counts = redact_secrets_and_pii(normalized, scrub_pii=False)
    gate_res = _call_gate_fail_closed(_gate.verify_model_output, text)

    findings: List[str] = []
    if secret_counts:
        findings.append(f"secret_leak:{','.join(sorted(secret_counts))}")

    for item in gate_res.findings:
        if item.rule_id == "unredacted_secret_output" and secret_counts:
            continue
        if item.rule_id not in findings:
            findings.append(item.rule_id)

    return EgressVerificationResult(
        safe=len(findings) == 0,
        sanitized_text=scrubbed,
        findings=findings,
    )
