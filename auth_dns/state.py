from __future__ import annotations

import os
import threading
import time
from typing import Any

from shared.config import (
    AUTH_HTTP_URL,  # noqa: F401  (re-exported for deployment introspection)
    PHASE_ORIGINAL,
    ZSK_FLAGS,
    data_path,
)
from shared.dnssec import fixed_ksk, generate_key
from shared.storage import load_json, save_json_atomic

DEFAULT_STATE_PATH = data_path("AUTH_DATA_DIR", "auth", "auth-state.json")


class AuthState:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("AUTH_STATE_PATH", DEFAULT_STATE_PATH)
        self.lock = threading.RLock()
        self.state: dict[str, Any] = load_json(self.path, self._default())
        # Backfill fields if an older/demo file is encountered.
        self.state.setdefault("publish_calls", [])
        self.state.setdefault("fault_mode", "none")
        self.state.setdefault("fault_armed_for", None)
        self.save()

    def _default(self) -> dict[str, Any]:
        now = int(time.time())
        ksk = fixed_ksk()
        old_zsk = generate_key(ZSK_FLAGS)
        return {
            "schema": 1,
            "now": now,
            "phase": PHASE_ORIGINAL,
            "first_effective": {PHASE_ORIGINAL: now},
            "keys": {"ksk": ksk, "zsk_old": old_zsk, "zsk_new": None},
            "plan": None,
            "fault_mode": "none",
            "fault_armed_for": None,
            "publish_calls": [],
            "created_real": time.time(),
        }

    def save(self) -> None:
        save_json_atomic(self.path, self.state)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            # Shallow/deep-ish JSON copy; callers only need serializable data.
            import copy

            return copy.deepcopy(self.state)

    def public_snapshot(self) -> dict[str, Any]:
        with self.lock:
            s = self.snapshot()
        # Never expose private seed over HTTP, even on an intranet demo.
        for role, key in (s.get("keys") or {}).items():
            if isinstance(key, dict):
                key.pop("seed_hex", None)
        s["trust_anchor"] = {
            "dnskey": _public_dnskey_text(s["keys"]["ksk"]),
            "keytag": _keytag(s["keys"]["ksk"]),
        }
        return s

    def advance_clock(self, seconds: int) -> int:
        seconds = int(seconds)
        if seconds < 0:
            raise ValueError("seconds must be non-negative")
        with self.lock:
            self.state["now"] = int(self.state["now"]) + seconds
            self.save()
            return int(self.state["now"])

    def reset(self) -> None:
        with self.lock:
            self.state = self._default()
            self.save()

    def drill_now(self) -> int:
        with self.lock:
            return int(self.state["now"])

    def host_signing_key(self) -> dict:
        """ZSK used to sign the pc#### host plane.

        Host publishing is exercised in the original rollover phase, where
        zsk_old is the stable ZSK. It is generated on demand for freshly
        reset state so the host plane always has a signer.
        """
        with self.lock:
            key = self.state["keys"].get("zsk_old")
            if not key:
                key = generate_key(ZSK_FLAGS)
                self.state["keys"]["zsk_old"] = key
                self.save()
            return dict(key)


def _public_dnskey_text(public_key: dict[str, Any]) -> str:
    # Import locally to keep state initialization light and avoid cycles.
    from shared.dnssec import ZONE, dnskey_rdata

    return f"{ZONE.to_text()} IN DNSKEY {dnskey_rdata(public_key)}"


def _keytag(public_key: dict[str, Any]) -> int:
    from shared.dnssec import key_tag

    return key_tag(public_key)
