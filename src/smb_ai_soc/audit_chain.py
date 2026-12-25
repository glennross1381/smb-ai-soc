"""Tamper-evident SHA-256 hash-chained audit ledger for all security and HITL events."""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import stat
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

_GENESIS_HASH = "0" * 64
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_entry_hash(record_without_hash: Dict[str, Any]) -> str:
    canonical = json.dumps(
        record_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reject_symlink_or_non_regular(path: Path) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink path in audit log: '{path.name}'.")
    if getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR:
        raise PermissionError(f"Refusing reparse point path in audit log: '{path.name}'.")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular file in audit log: '{path.name}'.")
    return st


def _open_secure_fd(path: Path, *, for_write: bool, append: bool = False) -> int:
    """Open a regular file securely without following symlinks or reparse points."""
    base_flags = _O_BINARY | _O_NOFOLLOW
    for _ in range(4):
        pre_st = _reject_symlink_or_non_regular(path)
        if pre_st is None:
            if not for_write:
                raise FileNotFoundError(str(path))
            create_flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | base_flags
            try:
                fd = os.open(str(path), create_flags, 0o600)
            except FileExistsError:
                continue
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode):
                    raise PermissionError(f"Audit file '{path.name}' is not a regular file.")
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
            except Exception:
                os.close(fd)
                raise
            return fd

        if for_write:
            open_flags = (os.O_WRONLY | os.O_APPEND if append else os.O_RDWR) | base_flags
        else:
            open_flags = os.O_RDONLY | base_flags
        fd = os.open(str(path), open_flags, 0o600)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise PermissionError(f"Audit file '{path.name}' is not a regular file.")
            if (fst.st_dev, fst.st_ino) != (pre_st.st_dev, pre_st.st_ino):
                raise PermissionError(f"Audit file '{path.name}' changed during open.")
            if for_write and hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        except Exception:
            os.close(fd)
            raise
        return fd
    raise PermissionError(f"Unable to securely open audit file '{path.name}'.")


def _read_tail_lines(path: Path, max_lines: int, chunk_size: int = 4096) -> List[str]:
    """Read up to the last `max_lines` non-empty UTF-8 lines by seeking backwards."""
    if max_lines <= 0:
        return []
    try:
        fd = _open_secure_fd(path, for_write=False)
    except FileNotFoundError:
        return []
    with os.fdopen(fd, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        pos = handle.tell()
        if pos == 0:
            return []
        collected: List[bytes] = []
        remainder = b""
        while pos > 0 and len(collected) < max_lines:
            read_len = min(chunk_size, pos)
            pos -= read_len
            handle.seek(pos)
            chunk = handle.read(read_len) + remainder
            parts = chunk.splitlines()
            if pos > 0:
                remainder = parts[0]
                parts = parts[1:]
            else:
                remainder = b""
            for raw_line in reversed(parts):
                stripped = raw_line.strip()
                if stripped:
                    collected.append(stripped)
                    if len(collected) >= max_lines:
                        break
        if len(collected) < max_lines and remainder.strip():
            collected.append(remainder.strip())
    collected.reverse()
    return [line.decode("utf-8") for line in collected]


class TamperEvidentAuditLog:
    """Thread- and process-safe hash-chained JSONL audit log verifying genesis-to-tip integrity."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = Path(log_path)
        self._lock_path = Path(f"{self.log_path}.lock")
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def _locked(self) -> Iterator[None]:
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            fd = _open_secure_fd(self._lock_path, for_write=True, append=False)
            locked_windows = False
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                elif msvcrt is not None:
                    deadline = time.monotonic() + 30.0
                    while True:
                        try:
                            os.lseek(fd, 0, os.SEEK_SET)
                            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                            locked_windows = True
                            break
                        except OSError as exc:
                            if exc.errno not in (errno.EACCES, errno.EDEADLK) or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.01)
                yield
            finally:
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    elif msvcrt is not None and locked_windows:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                finally:
                    os.close(fd)

    def _read_last_state(self) -> Tuple[int, str]:
        tail = _read_tail_lines(self.log_path, max_lines=1)
        if not tail:
            return 0, _GENESIS_HASH
        last = json.loads(tail[-1])
        return int(last["seq"]), str(last["entry_hash"])

    def append_event(
        self,
        *,
        event_type: str,
        actor: str,
        outcome: str,
        metadata: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        """Append a cryptographically chained audit event (never stores raw credentials)."""
        with self._locked():
            last_seq, prev_hash = self._read_last_state()
            body: Dict[str, Any] = {
                "seq": last_seq + 1,
                "timestamp_utc": _utc_now(),
                "prev_hash": prev_hash,
                "event_type": event_type,
                "actor": actor,
                "outcome": outcome,
                "metadata": metadata or {},
            }
            entry_hash = _compute_entry_hash(body)
            record = {**body, "entry_hash": entry_hash}
            encoded = (json.dumps(record, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
            fd = _open_secure_fd(self.log_path, for_write=True, append=True)
            with os.fdopen(fd, "ab") as handle:
                handle.write(encoded)
                handle.flush()
            return record

    def verify_chain(self) -> Dict[str, Any]:
        """Stream and recompute hashes from genesis to tip to detect deletion or tampering."""
        with self._locked():
            try:
                fd = _open_secure_fd(self.log_path, for_write=False)
            except FileNotFoundError:
                return {"verified": True, "entries": 0, "head_hash": _GENESIS_HASH, "error": None}
            expected_prev = _GENESIS_HASH
            expected_seq = 1
            entries_count = 0
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                for raw in handle:
                    if not raw.strip():
                        continue
                    try:
                        rec = json.loads(raw)
                    except (json.JSONDecodeError, ValueError) as exc:
                        return {
                            "verified": False,
                            "entries": entries_count,
                            "head_hash": expected_prev,
                            "error": f"Corrupt JSON at seq {expected_seq}: {exc}",
                        }
                    if not isinstance(rec, dict):
                        return {
                            "verified": False,
                            "entries": entries_count,
                            "head_hash": expected_prev,
                            "error": f"Invalid record object at seq {expected_seq}.",
                        }
                    rec_seq = rec.get("seq")
                    rec_prev = rec.get("prev_hash")
                    rec_hash = rec.get("entry_hash")
                    if (
                        type(rec_seq) is not int
                        or rec_seq != expected_seq
                        or not isinstance(rec_prev, str)
                        or not hmac.compare_digest(rec_prev, expected_prev)
                    ):
                        return {
                            "verified": False,
                            "entries": entries_count,
                            "head_hash": expected_prev,
                            "error": f"Chain linkage broken at seq {expected_seq}.",
                        }
                    body = {k: v for k, v in rec.items() if k != "entry_hash"}
                    try:
                        actual_hash = _compute_entry_hash(body)
                    except (TypeError, ValueError) as exc:
                        return {
                            "verified": False,
                            "entries": entries_count,
                            "head_hash": expected_prev,
                            "error": f"Payload tampering detected at seq {expected_seq}: {exc}",
                        }
                    if not isinstance(rec_hash, str) or not hmac.compare_digest(rec_hash, actual_hash):
                        return {
                            "verified": False,
                            "entries": entries_count,
                            "head_hash": expected_prev,
                            "error": f"Payload tampering detected at seq {expected_seq}.",
                        }
                    expected_prev = actual_hash
                    expected_seq += 1
                    entries_count += 1
            return {
                "verified": True,
                "entries": entries_count,
                "head_hash": expected_prev,
                "error": None,
            }

    def read_recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        """Read newest audit chain records via bounded tail-seek."""
        safe_limit = max(1, int(limit))
        with self._locked():
            lines = _read_tail_lines(self.log_path, max_lines=safe_limit)
            out: List[Dict[str, Any]] = []
            for raw in reversed(lines):
                try:
                    rec = json.loads(raw)
                except (json.JSONDecodeError, ValueError):
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
            return out

    def reset(self) -> None:
        """Delete audit log file cleanly during explicit demo reset (keeps sidecar lock intact)."""
        with self._locked():
            if _reject_symlink_or_non_regular(self.log_path) is not None:
                self.log_path.unlink()
