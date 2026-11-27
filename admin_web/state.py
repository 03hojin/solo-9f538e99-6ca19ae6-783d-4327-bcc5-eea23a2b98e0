from __future__ import annotations

import os
import threading
import time
from typing import Any

from shared.config import data_path
from shared.storage import load_json, save_json_atomic

DEFAULT_ADMIN_STATE_PATH = data_path("ADMIN_DATA_DIR", "admin", "admin-state.json")


class AdminState:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("ADMIN_STATE_PATH", DEFAULT_ADMIN_STATE_PATH)
        self.lock = threading.RLock()
        self.data: dict[str, Any] = load_json(
            self.path,
            {
                "pending_start": None,
                "adopted_plan": None,
                "last_auth": None,
                "assessment": None,
                "hold": None,
                "last_error": None,
                "ledger": [],
                "fault_selection": {"mode": "none", "phase": None},
                "started_real": time.time(),
            },
        )
        self.data.setdefault("ledger", [])

    def save(self) -> None:
        save_json_atomic(self.path, self.data)

    def event(self, kind: str, message: str, **extra: Any) -> None:
        with self.lock:
            item = {
                "real_time": time.time(),
                "kind": kind,
                "message": message,
                **extra,
            }
            self.data["ledger"].append(item)
            # Keep the persistent volume small while retaining useful history.
            self.data["ledger"] = self.data["ledger"][-200:]
            self.save()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            import copy

            return copy.deepcopy(self.data)
