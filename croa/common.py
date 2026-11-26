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
import time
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


class FileLock:
    """[proposed] Cross-process lock by exclusive file creation (stdlib only,
    works on Windows). Serializes appends to the C5 journal."""

    def __init__(self, path: Path, timeout: float = 10.0):
        self.path, self.timeout = Path(path), timeout

    def __enter__(self):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                return self
            except FileExistsError:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"could not acquire {self.path}")
                time.sleep(0.02)

    def __exit__(self, *exc):
        try:
            os.unlink(self.path)
        except FileNotFoundError:
            pass
