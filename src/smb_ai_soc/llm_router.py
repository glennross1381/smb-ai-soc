"""Hybrid Cloud/Local LLM Router enforcing strict data-egress boundaries.

- Cloud LLM (Gemini Interactions API via `google-genai`): ONLY callable by `ai1_customer_service`.
- Local LLM (Ollama / LM Studio on 127.0.0.1 or internal `local-llm`): ONLY callable by internal roles.
"""

import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Sequence
from urllib.parse import urlparse

import requests

from .config import DEFAULT_POLICY, SecurityPolicy, SecurityBoundaryError

logger = logging.getLogger(__name__)
_MAX_LOCAL_RESPONSE_BYTES = 2 * 1024 * 1024
_USERINFO_URL_RE = re.compile(r"(https?://)([^/@\s]+)@", re.IGNORECASE)
_SECRET_TOKEN_RE = re.compile(
    r"(?:AIza[0-9A-Za-z_\-]{12,}|AQ\.[0-9A-Za-z_\-]{12,}|sk-[0-9A-Za-z_\-]{12,}|Bearer\s+[^\s]+)",
    re.IGNORECASE,
)


def _scrub_log_error(exc: BaseException, extra_secrets: Sequence[str] = ()) -> str:
    msg = str(exc)
    for sec in extra_secrets:
        if sec:
            msg = msg.replace(sec, "[REDACTED]")
    msg = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", msg)
    msg = _SECRET_TOKEN_RE.sub("[REDACTED]", msg)
    msg = re.sub(r"[\r\n\t]+", " ", msg).strip()
    return f"{type(exc).__name__}: {msg[:200]}"


def _read_bounded_json(resp: requests.Response, max_bytes: int = _MAX_LOCAL_RESPONSE_BYTES) -> Dict[str, Any]:
    raw_cl = resp.headers.get("Content-Length")
    if raw_cl:
        try:
            if int(raw_cl) > max_bytes:
                raise ValueError(f"Local LLM response Content-Length exceeds {max_bytes} bytes.")
        except ValueError as exc:
            if "exceeds" in str(exc):
                raise
    buf = bytearray()
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            continue
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError(f"Local LLM response exceeded {max_bytes} byte limit.")
    data = json.loads(bytes(buf).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Local LLM JSON response must be an object.")
    return data


class HybridLLMRouter:
    """Routes prompts strictly according to agent security clearance and budget caps."""

    def __init__(
        self,
        policy: SecurityPolicy = DEFAULT_POLICY,
        cloud_model: Optional[str] = None,
        local_url: Optional[str] = None,
        local_model: Optional[str] = None,
        skip_network_calls: bool = False,
        local_timeout_sec: Optional[float] = None,
        cloud_timeout_sec: Optional[float] = None,
    ):
        self.policy = policy
        self.cloud_model = (
            cloud_model if cloud_model is not None else os.getenv("CLOUD_LLM_MODEL", "gemini-3.1-flash-lite")
        )
        raw_local_url = local_url if local_url is not None else os.getenv("LOCAL_LLM_URL", "http://127.0.0.1:11435")
        self.local_url = raw_local_url.rstrip("/")
        self.local_model = (
            local_model if local_model is not None else os.getenv("LOCAL_LLM_MODEL", "qwen2.5:14b")
        )
        self.skip_network_calls = skip_network_calls
        raw_local_timeout = (
            local_timeout_sec if local_timeout_sec is not None else os.getenv("LOCAL_LLM_TIMEOUT_SEC", "60")
        )
        raw_cloud_timeout = (
            cloud_timeout_sec if cloud_timeout_sec is not None else os.getenv("CLOUD_LLM_TIMEOUT_SEC", "20")
        )
        self.local_timeout_sec = max(5.0, float(raw_local_timeout))
        self.cloud_timeout_sec = max(5.0, float(raw_cloud_timeout))
        self._budget_lock = threading.Lock()
        self._usage_day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        self._cloud_calls_today = 0
        self._cloud_chars_today = 0
        self._validate_local_endpoint(self.local_url)

    def _roll_budget_day(self) -> None:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if today != self._usage_day:
            self._usage_day = today
            self._cloud_calls_today = 0
            self._cloud_chars_today = 0

    def get_cloud_usage(self) -> Dict[str, Any]:
        """Return current UTC daily Cloud API usage and remaining Denial-of-Wallet headroom."""
        with self._budget_lock:
            self._roll_budget_day()
            return {
                "usage_date_utc": self._usage_day,
                "calls_used": self._cloud_calls_today,
                "calls_limit": self.policy.daily_cloud_call_limit,
                "remaining_calls": max(0, self.policy.daily_cloud_call_limit - self._cloud_calls_today),
                "chars_used": self._cloud_chars_today,
                "chars_limit": self.policy.daily_cloud_char_limit,
            }

    def _reserve_cloud_budget(self, prompt_chars: int) -> bool:
        with self._budget_lock:
            self._roll_budget_day()
            if self._cloud_calls_today >= self.policy.daily_cloud_call_limit:
                return False
            if self._cloud_chars_today + prompt_chars > self.policy.daily_cloud_char_limit:
                return False
            self._cloud_calls_today += 1
            self._cloud_chars_today += prompt_chars
            return True

    def _validate_local_endpoint(self, url: str) -> None:
        if any(ch in url for ch in ("\r", "\n", "\x00")):
            raise SecurityBoundaryError("Local LLM URL contains invalid control characters.")
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise SecurityBoundaryError(
                f"Local LLM URL scheme '{scheme or '<empty>'}' is prohibited (allowed: http, https)."
            )
        if parsed.username is not None or parsed.password is not None:
            raise SecurityBoundaryError("Local LLM URL must not embed credentials.")
        host = (parsed.hostname or "").lower()
        if host not in self.policy.allowed_local_hosts:
            raise SecurityBoundaryError(
                "Local LLM URL violates loopback/internal-only constraint "
                f"(allowed hosts: {sorted(self.policy.allowed_local_hosts)})."
            )

    def call_cloud(
        self,
        caller_role: str,
        system_instruction: str,
        user_prompt: str,
        fallback_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Invoke Cloud LLM API (Gemini Interactions API) strictly for public AI-1."""
        if caller_role not in self.policy.cloud_allowed_roles:
            raise SecurityBoundaryError(
                f"Role '{caller_role}' is prohibited from sending data to Cloud LLM APIs."
            )

        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if api_key and not self.skip_network_calls:
            if not self._reserve_cloud_budget(len(system_instruction) + len(user_prompt)):
                return {
                    "provider": "cloud_budget_capped",
                    "model": self.cloud_model,
                    "live": False,
                    "budget_capped": True,
                    "text": fallback_text or "Thank you for contacting support. How can I assist with our hours or appointment booking?",
                }
            try:
                from google import genai  # Current SDK (`google-genai >= 3.2.0`)
                from google.genai import types

                try:
                    client = genai.Client(
                        api_key=api_key,
                        http_options=types.HttpOptions(timeout=int(self.cloud_timeout_sec * 1000)),
                    )
                except TypeError:
                    client = genai.Client(api_key=api_key)

                if hasattr(client, "models"):
                    try:
                        resp = client.models.generate_content(
                            model=self.cloud_model,
                            contents=user_prompt,
                            config=types.GenerateContentConfig(
                                system_instruction=system_instruction,
                                temperature=0.3,
                            ),
                        )
                        text = (getattr(resp, "text", None) or "").strip()
                        if text:
                            return {
                                "provider": "gemini_cloud",
                                "model": self.cloud_model,
                                "live": True,
                                "text": text,
                            }
                    except Exception as exc:
                        logger.warning(
                            "Cloud models.generate_content failed, trying interactions API: %s",
                            _scrub_log_error(exc, (api_key,)),
                        )

                if hasattr(client, "interactions"):
                    interaction = client.interactions.create(
                        model=self.cloud_model,
                        system_instruction=system_instruction,
                        input=user_prompt,
                        store=False,
                    )
                    if getattr(interaction, "output_text", None):
                        return {
                            "provider": "gemini_cloud",
                            "model": self.cloud_model,
                            "live": True,
                            "text": interaction.output_text.strip(),
                        }
            except Exception as exc:
                logger.warning(
                    "Cloud LLM call failed, returning fallback: %s",
                    _scrub_log_error(exc, (api_key,)),
                )

        return {
            "provider": "gemini_cloud_stub",
            "model": self.cloud_model,
            "live": False,
            "text": fallback_text or "Thank you for contacting support. How can I assist with our hours or appointment booking?",
        }

    def call_local(
        self,
        caller_role: str,
        system_instruction: str,
        user_prompt: str,
        json_mode: bool = False,
        fallback_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Invoke Local System LLM (Ollama / OpenAI-compat) strictly for internal operations."""
        if caller_role not in self.policy.local_allowed_roles:
            raise SecurityBoundaryError(
                f"Public/untrusted role '{caller_role}' is prohibited from accessing the internal Local LLM."
            )

        self._validate_local_endpoint(self.local_url)
        parsed = urlparse(self.local_url)
        norm_path = parsed.path.rstrip("/")
        is_openai_compat = norm_path.endswith("/v1") or norm_path.endswith("/chat/completions")

        if is_openai_compat:
            endpoint = self.local_url if norm_path.endswith("/chat/completions") else f"{self.local_url}/chat/completions"
            payload: Dict[str, Any] = {
                "model": self.local_model,
                "messages": [
                    {"role": "system", "content": system_instruction},
                    {"role": "user", "content": user_prompt},
                ],
                "temperature": 0.1 if json_mode else 0.2,
                "max_tokens": 400,
                "stream": False,
                "reasoning_effort": "none",
            }
            if json_mode:
                payload["response_format"] = {"type": "json_object"}
            disable_key = "reasoning_effort"
            provider_name = "local_openai_compat"
        else:
            endpoint = f"{self.local_url}/api/generate"
            payload = {
                "model": self.local_model,
                "system": system_instruction,
                "prompt": user_prompt,
                "stream": False,
                "think": False,
                "keep_alive": "15m",
                "options": {"temperature": 0.1 if json_mode else 0.2, "num_predict": 400},
            }
            if json_mode:
                payload["format"] = "json"
            disable_key = "think"
            provider_name = "local_ollama"

        if not self.skip_network_calls:
            try:
                with requests.Session() as session:
                    session.trust_env = False
                    resp = session.post(
                        endpoint,
                        json=payload,
                        timeout=self.local_timeout_sec,
                        allow_redirects=False,
                        stream=True,
                    )
                    try:
                        if resp.status_code in (400, 422) and disable_key in payload:
                            resp.close()
                            retry_payload = {k: v for k, v in payload.items() if k != disable_key}
                            resp = session.post(
                                endpoint,
                                json=retry_payload,
                                timeout=self.local_timeout_sec,
                                allow_redirects=False,
                                stream=True,
                            )
                        if resp.status_code == 200:
                            data = _read_bounded_json(resp, _MAX_LOCAL_RESPONSE_BYTES)
                            if is_openai_compat:
                                choices = data.get("choices") or []
                                msg = choices[0].get("message", {}) if choices and isinstance(choices[0], dict) else {}
                                text = str(msg.get("content") or "").strip()
                            else:
                                text = str(data.get("response") or "").strip()
                            if text:
                                return {
                                    "provider": provider_name,
                                    "model": self.local_model,
                                    "live": True,
                                    "text": text,
                                }
                        else:
                            logger.warning(
                                "Local LLM returned non-200 status %s (provider=%s).",
                                resp.status_code,
                                provider_name,
                            )
                    finally:
                        resp.close()
            except Exception as exc:
                logger.warning(
                    "Local LLM call failed, returning fallback: %s",
                    _scrub_log_error(exc),
                )

        return {
            "provider": "local_deterministic_fallback",
            "model": f"{self.local_model}-fallback",
            "live": False,
            "text": fallback_text or "",
        }
