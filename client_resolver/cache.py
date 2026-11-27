from __future__ import annotations

import os
import threading
from typing import Any

from shared.config import data_path
from shared.storage import load_json, save_json_atomic

DEFAULT_CACHE_PATH = data_path("CLIENT_DATA_DIR", "client", "client-cache.json")


class ClientCache:
    def __init__(self, path: str | None = None) -> None:
        self.path = path or os.environ.get("CLIENT_CACHE_PATH", DEFAULT_CACHE_PATH)
        self.lock = threading.RLock()
        self.data: dict[str, Any] = load_json(
            self.path,
            {"dnskey": None, "a": None, "hosts": {}, "negatives": {}},
        )
        self.data.setdefault("dnskey", None)
        self.data.setdefault("a", None)
        # hosts: qname text -> positive A/RRSIG cache entry.
        self.data.setdefault("hosts", {})
        # negatives: coverage key (covering NSEC owner wire b64) -> proof entry
        # reusable for every qname inside the same authenticated NSEC gap.
        self.data.setdefault("negatives", {})

    def get(self, kind: str) -> dict[str, Any] | None:
        with self.lock:
            value = self.data.get(kind)
            return dict(value) if value else None

    def put(self, kind: str, entry: dict[str, Any]) -> None:
        with self.lock:
            self.data[kind] = entry
            self.save()

    def get_host(self, qname: str) -> dict[str, Any] | None:
        with self.lock:
            value = self.data["hosts"].get(qname)
            return dict(value) if value else None

    def put_host(self, qname: str, entry: dict[str, Any]) -> None:
        with self.lock:
            self.data["hosts"][qname] = entry
            self._trim(self.data["hosts"])
            self.save()

    def get_negative(self, coverage_key: str) -> dict[str, Any] | None:
        with self.lock:
            value = self.data["negatives"].get(coverage_key)
            return dict(value) if value else None

    def put_negative(self, coverage_key: str, entry: dict[str, Any]) -> None:
        with self.lock:
            self.data["negatives"][coverage_key] = entry
            self._trim(self.data["negatives"])
            self.save()

    @staticmethod
    def _trim(bucket: dict[str, Any], limit: int = 2048) -> None:
        # Keep the persistent volume bounded; oldest entries (insertion order
        # in the JSON dict) are dropped first.
        if len(bucket) > limit:
            for key in list(bucket.keys())[: len(bucket) - limit]:
                bucket.pop(key, None)

    def clear(self, kind: str | None = None) -> None:
        with self.lock:
            if kind is None:
                self.data = {"dnskey": None, "a": None, "hosts": {}, "negatives": {}}
            elif kind in ("hosts", "negatives"):
                self.data[kind] = {}
            else:
                self.data[kind] = None
            self.save()

    def save(self) -> None:
        save_json_atomic(self.path, self.data)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            import copy

            return copy.deepcopy(self.data)
