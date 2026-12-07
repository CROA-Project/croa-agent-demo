"""Shared plumbing: paths, clock, canonical serialization, demo signatures.

Labels used in comments throughout this package:
  [spec §x]   - behaviour required by CROA v1.0.1 (section cited)
  [proposed]  - a choice made by this demo where the spec is silent or
                leaves the mechanism implementation-defined
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

CROA_DIR = Path(__file__).resolve().parent
REPO_DIR = CROA_DIR.parent

# [proposed] Identity given to the governed agent. Nothing authenticates it:
# it is asserted by whoever launches the MCP server (see README, limits).
DEFAULT_SUBJECT = "agent:claude-code-demo"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    """[spec §4.7.1] timestamps are ISO 8601 UTC."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


@dataclass
class Config:
    """Where everything lives. Tests build one pointing at a temp directory."""

    policy_path: Path = CROA_DIR / "policy.toml"
    keys_path: Path = CROA_DIR / "demo_keys.json"
    state_dir: Path = CROA_DIR / "state"
    governed_dir: Path = REPO_DIR / "governed-system"
    clock: Callable[[], datetime] = field(default=utc_now)

    @property
    def journal_path(self) -> Path:
        return self.state_dir / "c5_journal.jsonl"

    @property
    def policy_signature_path(self) -> Path:
        return self.state_dir / "c1_policy_signature.json"

    @property
    def ecc_dir(self) -> Path:
        return self.state_dir / "c7_ecc_registry"

    @property
    def redemption_dir(self) -> Path:
        return self.state_dir / "c6_redemptions"

    def ensure_state(self) -> None:
        for d in (self.state_dir, self.ecc_dir, self.redemption_dir):
            d.mkdir(parents=True, exist_ok=True)


def canonical(obj) -> bytes:
    """[spec §4.4.1] "The canonical serialization format is implementation-
    defined. Implementations MUST document their serialization format."

    [proposed] UTF-8 JSON, keys sorted, no insignificant whitespace.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_ref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Keyring:
    """Demo signer. [proposed] HMAC-SHA256 with keys from demo_keys.json.

    [spec §4.3.3] allows HMAC for ECCs and requires HSM custody for C1; the
    stdlib has no asymmetric signatures, so everything here is HMAC with
    public demo keys. See README "Declared limits".
    """

    def __init__(self, keys_path: Path):
        data = json.loads(Path(keys_path).read_text(encoding="utf-8"))
        self.algorithm: str = data["algorithm"]
        self.epoch: str = data["epoch"]
        self._keys: dict[str, str] = data["keys"]

    def knows(self, component: str) -> bool:
        return component in self._keys

    def signer_id(self, component: str) -> str:
        return f"{component}-demo-key"

    def sign(self, component: str, payload: bytes) -> str:
        key = self._keys[component].encode("utf-8")
        return "hmac-sha256:" + hmac.new(key, payload, hashlib.sha256).hexdigest()

    def verify(self, component: str, payload: bytes, signature: str) -> bool:
        if component not in self._keys:
            return False
        return hmac.compare_digest(self.sign(component, payload), str(signature))


def pid_is_dead(pid: int) -> bool:
    """True only when the operating system says that no process has this PID.

    "Don't know" (no permission to look, odd PID, any error) is False: a lock
    is removed on proof, never on doubt. A PID that was reused by an unrelated
    program counts as alive - see README, "A journal lock left behind".
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            handle = kernel32.OpenProcess(0x1000, False, pid)   # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return ctypes.get_last_error() == 87            # ERROR_INVALID_PARAMETER: no such process
            try:
                code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value != 259                        # STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001 - doubt is not proof
            return False
    try:
        os.kill(pid, 0)          # signal 0: existence check only (POSIX; never used on Windows)
    except ProcessLookupError:
        return True
    except OSError:
        return False             # e.g. EPERM: it exists and belongs to someone else
    return False


class LockHeld(TimeoutError):
    """The journal lock could not be acquired. Callers fail closed.

    str(exc) is for the operator (full path). `public_message` is what the
    agent may be told: file name, PID and age, no local path.
    """

    def __init__(self, path: Path, pid: int | None, host: str | None, age_seconds: float | None, why: str):
        self.path, self.pid, self.host, self.age_seconds, self.why = Path(path), pid, host, age_seconds, why
        holder = f"PID {pid}" if pid is not None else "no PID recorded"
        if host and host != socket.gethostname():
            holder += f" on host {host}"
        age = f"age {age_seconds:.0f} s" if age_seconds is not None else "age unknown"
        self.public_message = (
            f"The C5 journal is locked ({self.path.name}, {holder}, {age}): {why}. Nothing was recorded "
            f"and nothing was done. An operator has to clear the lock; retrying will not help.")
        super().__init__(
            f"C5 journal lock is held: {self.path} ({holder}, {age}): {why}. Nothing was recorded. "
            f"If no CROA process is running, delete that file by hand "
            f"(README, \"A journal lock left behind\").")


class FileLock:
    """[proposed] Cross-process lock by exclusive file creation (stdlib only,
    works on Windows). Serializes appends to the C5 journal.

    The file holds the PID of its holder, the host name and the creation time.
    A lock found in place is waited for, up to `timeout`. It is removed
    without its holder only when that PID is PROVEN dead on this host. In
    every other case (holder alive, PID reused by another program, another
    host, no PID in the file) LockHeld is raised and the caller fails closed.
    """

    DEFAULT_TIMEOUT = 10.0
    # A holder writes its PID right after creating the file. A lock that stays
    # without a readable PID this long was not written by this version.
    NO_PID_GRACE = 1.0

    def __init__(self, path: Path, timeout: float | None = None):
        self.path = Path(path)
        self.timeout = self.DEFAULT_TIMEOUT if timeout is None else timeout
        self._token: str | None = None

    # -- what is in the file ---------------------------------------------------
    def _read(self) -> tuple[str, dict] | None:
        """(raw text, parsed content) of the lock file; None if there is no file."""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        except OSError:
            return "", {}
        try:
            info = json.loads(raw)
        except ValueError:
            info = {}
        return raw, info if isinstance(info, dict) else {}

    def _age(self, info: dict) -> float | None:
        try:
            return max(0.0, time.time() - float(info["created_epoch"]))
        except (KeyError, TypeError, ValueError):
            pass
        try:
            return max(0.0, time.time() - self.path.stat().st_mtime)
        except OSError:
            return None

    def _remove_stale(self, raw: str) -> None:
        """Remove the lock whose content was `raw` (holder proven dead).

        The file is first moved aside and compared: if another process replaced
        the lock in between, what was moved is not what was examined and it is
        put back. [proposed] best effort - the window between the move and the
        put-back is not closed.
        """
        aside = self.path.with_name(f"{self.path.name}.stale-{os.getpid()}-{uuid.uuid4().hex[:8]}")
        try:
            os.rename(self.path, aside)
        except OSError:
            return                     # already gone, or busy: the caller looks again
        try:
            same = aside.read_text(encoding="utf-8") == raw
        except OSError:
            same = False
        if not same:
            try:
                os.link(aside, self.path)      # fails if a lock is in place again
            except OSError:
                pass
        try:
            os.unlink(aside)
        except OSError:
            pass

    # -- acquire / release -------------------------------------------------------
    def __enter__(self):
        started = time.monotonic()
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                pass
            except PermissionError:
                # Windows reports a file that is being deleted this way; anything
                # else (a read-only folder) is a real error.
                if not self.path.exists():
                    raise
            else:
                token = uuid.uuid4().hex
                now = utc_now()
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump({"pid": os.getpid(), "host": socket.gethostname(), "created_at": iso(now),
                                   "created_epoch": now.timestamp(), "token": token}, fh)
                except BaseException:
                    try:
                        os.unlink(self.path)
                    except OSError:
                        pass
                    raise
                self._token = token
                return self

            found = self._read()
            if found is None:
                continue                                   # released meanwhile: try again at once
            raw, info = found
            pid = info.get("pid") if isinstance(info.get("pid"), int) else None
            host = info.get("host") if isinstance(info.get("host"), str) else None
            local = host == socket.gethostname()
            if pid is not None and local and pid != os.getpid() and pid_is_dead(pid):
                self._remove_stale(raw)
                continue
            waited = time.monotonic() - started
            if pid is None and waited > min(self.timeout, self.NO_PID_GRACE):
                raise LockHeld(self.path, None, host, self._age(info),
                               "the lock file does not say which process holds it")
            if waited > self.timeout:
                why = (f"a process with that PID is running and did not release it within {self.timeout:g} s"
                       if local else "it was written on another host, where this PID cannot be checked")
                raise LockHeld(self.path, pid, host, self._age(info), why)
            time.sleep(0.02)

    def __exit__(self, *exc):
        token, self._token = self._token, None
        found = self._read()
        # Only our own lock is deleted: if it was removed by hand and taken by
        # another process in the meantime, that one is left alone.
        if found is not None and token is not None and found[1].get("token") == token:
            try:
                os.unlink(self.path)
            except FileNotFoundError:
                pass
