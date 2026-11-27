"""Authoritative pc#### host-plane persistence, bulk publish and toggles.

Durable state lives in a dedicated JSON file (separate from the rollover
demo's auth-state.json) so host-name publishing survives restarts and so a
single toggle rewrites one small file rather than the rollover state:

* ``enabled``: sorted list of pc indexes (the last successfully published list);
* ``version``: monotonic view version, bumped on every durable change;
* ``bulk``: in-flight / last bulk-publish job status;
* ``fault``: injected disk-failure mode for host writes;
* ``last_toggle``: actual TouchStats for the most recent single enable/disable.

Two write paths:

* bulk publish is built on a worker thread; until it commits, UDP keeps
  answering from the previous view ("prepare new version while serving old");
* a single toggle is serialized on ``lock``, performs an incremental rebuild,
  enforces the 64-entry touch budget, and atomically durably commits.

A simulated disk failure makes the durable write raise *before* the in-memory
view is swapped, so the authority keeps answering the old version and the same
request can be retried after the fault is cleared.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

from shared.config import (
    HOST_MAX_INDEX,
    HOST_MIN_INDEX,
    SINGLE_TOGGLE_BUDGET,
    data_path,
)
from shared.host_zone import HostZoneView, build_host_view, toggle_host_view
from shared.storage import load_json, save_json_atomic

DEFAULT_HOST_STATE_PATH = data_path("AUTH_DATA_DIR", "auth", "host-state.json")

# Re-sign this many drill seconds before the current signatures expire, so a
# continuously running authority rolls to fresh signatures without ever serving
# an expired RRSIG. A clock jump that skips this window is self-healed with a
# synchronous rebuild on the next access.
HOST_RRSIG_RESIGN_LEAD = int(os.environ.get("HOST_RRSIG_RESIGN_LEAD", "30"))


class HostDiskError(RuntimeError):
    """Raised when the injected disk fault blocks a durable host write."""


class HostState:
    def __init__(
        self,
        path: str | None = None,
        signer_provider: Any = None,
        clock_provider: Any = None,
    ) -> None:
        self.path = path or os.environ.get("HOST_STATE_PATH", DEFAULT_HOST_STATE_PATH)
        self.lock = threading.RLock()
        # signer_provider() -> (key_dict, tag); clock_provider() -> drill now.
        self._signer_provider = signer_provider
        self._clock_provider = clock_provider
        self.state: dict[str, Any] = load_json(self.path, self._default_state())
        self.state.setdefault("enabled", [])
        self.state.setdefault("version", 0)
        self.state.setdefault("bulk", None)
        self.state.setdefault("fault", "none")
        self.state.setdefault("last_toggle", None)
        self.state.setdefault("last_commit", None)
        self.view: HostZoneView | None = None
        # A bulk job in progress; the live view stays unchanged until commit.
        self._bulk_thread: threading.Thread | None = None
        # A background signature-roll job in progress.
        self._resign_thread: threading.Thread | None = None
        self._ensure_dir()

    @staticmethod
    def _default_state() -> dict[str, Any]:
        return {
            "schema": 1,
            "enabled": [],
            "version": 0,
            "bulk": None,
            "fault": "none",
            "last_toggle": None,
            "last_commit": None,
        }

    def _ensure_dir(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)

    # --- dependencies ----------------------------------------------------

    def _now(self) -> int:
        if self._clock_provider is not None:
            return int(self._clock_provider())
        return int(time.time())

    def _signer(self) -> dict:
        if self._signer_provider is None:
            raise RuntimeError("HostState requires a signer key provider")
        key = self._signer_provider()
        if key is None:
            raise RuntimeError("signing key not available")
        return key

    # --- durable write with fault injection ------------------------------

    def _durable_save(self) -> None:
        if self.state.get("fault") in ("disk_fail", "disk_fail_once"):
            # Consume a one-shot fault; persistent fault stays armed.
            if self.state.get("fault") == "disk_fail_once":
                self.state["fault"] = "none"
            raise HostDiskError("模拟落盘失败：主机名单未持久化，权威端继续按旧版应答")
        save_json_atomic(self.path, self.state)

    def set_fault(self, mode: str) -> None:
        if mode not in ("none", "disk_fail", "disk_fail_once"):
            raise ValueError(f"unknown host fault mode: {mode}")
        with self.lock:
            self.state["fault"] = mode
            save_json_atomic(self.path, self.state)

    # --- view lifecycle --------------------------------------------------

    def ensure_view(self) -> HostZoneView:
        """Rebuild the in-memory signed view from the durable enabled list."""
        with self.lock:
            if self.view is None or list(self.view.enabled) != list(self.state["enabled"]):
                key = self._signer()
                self.view = build_host_view(
                    list(self.state["enabled"]),
                    key,
                    version=int(self.state["version"]),
                    sign_time=self._now(),
                )
            self._maybe_resign_locked()
            return self.view

    def _maybe_resign_locked(self) -> None:
        """Roll signatures before/after expiry while keeping the view serving.

        * Within the resign lead window: start one background re-sign; the old
          view keeps answering until the new one commits.
        * Already expired (e.g. the drill clock jumped past the lifetime):
          rebuild synchronously so the next UDP answer carries valid RRSIGs.
        """
        view = self.view
        if view is None:
            return
        now = self._now()
        if now >= int(view.expiration):
            self._resign_sync_locked()
            return
        if now >= int(view.expiration) - HOST_RRSIG_RESIGN_LEAD:
            if self._resign_thread and self._resign_thread.is_alive():
                return
            thread = threading.Thread(
                target=self._resign_worker, name="host-resign", daemon=True
            )
            self._resign_thread = thread
            thread.start()

    def _resign_sync_locked(self) -> None:
        key = self._signer()
        now = self._now()
        self.view = build_host_view(
            list(self.state["enabled"]),
            key,
            version=int(self.state["version"]),
            sign_time=now,
            a_ttl=int(self.view.a_ttl),
            neg_ttl=int(self.view.neg_ttl),
            nsec_ttl=int(self.view.nsec_ttl),
        )

    def _resign_worker(self) -> None:
        try:
            with self.lock:
                if self.view is None:
                    return
                enabled = list(self.state["enabled"])
                version = int(self.state["version"])
                a_ttl, neg_ttl, nsec_ttl = (
                    int(self.view.a_ttl),
                    int(self.view.neg_ttl),
                    int(self.view.nsec_ttl),
                )
                old_expiration = int(self.view.expiration)
            key = self._signer()
            candidate = build_host_view(
                enabled,
                key,
                version=version,
                sign_time=self._now(),
                a_ttl=a_ttl,
                neg_ttl=neg_ttl,
                nsec_ttl=nsec_ttl,
            )
            with self.lock:
                # Skip if a toggle/bulk already moved the view forward.
                if self.view is None or int(self.view.expiration) != old_expiration:
                    return
                self.view = candidate
        except Exception as exc:  # pragma: no cover - defensive
            print(f"[host-state] background resign failed: {type(exc).__name__}: {exc}")

    def current_view(self) -> HostZoneView:
        return self.ensure_view()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            import copy

            data = copy.deepcopy(self.state)
        view = self.ensure_view()
        data["view"] = view.summary()
        data["toggle_budget"] = SINGLE_TOGGLE_BUDGET
        data["host_min"] = HOST_MIN_INDEX
        data["host_max"] = HOST_MAX_INDEX
        data["bulk_running"] = bool(self._bulk_thread and self._bulk_thread.is_alive())
        data["resign_running"] = bool(self._resign_thread and self._resign_thread.is_alive())
        return data

    # --- bulk publish ----------------------------------------------------

    def start_bulk_publish(self, indexes: list[int]) -> dict[str, Any]:
        indexes = sorted({int(i) for i in indexes})
        for i in indexes:
            if not (HOST_MIN_INDEX <= i <= HOST_MAX_INDEX):
                raise ValueError(f"主机序号越界：{i}")
        with self.lock:
            if self._bulk_thread and self._bulk_thread.is_alive():
                running = self.state.get("bulk") or {}
                return {"ok": False, "error": "已有全量发布在进行中", "bulk": running}
            request_id = f"bulk-{os.getpid()}-{self._now()}-{len(indexes)}"
            self.state["bulk"] = {
                "request_id": request_id,
                "status": "running",
                "requested_count": len(indexes),
                "requested_sample": indexes[:5] + (["..."] if len(indexes) > 5 else []),
                "requested_indexes": list(indexes),
                "started_at": self._now(),
                "finished_at": None,
                "old_version": int(self.state["version"]),
                "error": None,
            }
            # The job descriptor itself is durable intent; a failure here also
            # leaves the live view untouched.
            save_json_atomic(self.path, self.state)
            thread = threading.Thread(
                target=self._bulk_worker,
                args=(request_id, indexes),
                name="host-bulk-publish",
                daemon=True,
            )
            self._bulk_thread = thread
            thread.start()
            return {"ok": True, "bulk": dict(self.state["bulk"])}

    def _bulk_worker(self, request_id: int | str, indexes: list[int]) -> None:
        try:
            key = self._signer()
            sign_time = self._now()
            # Expensive signing happens off the request path; the live view
            # remains the previous one until the atomic commit below.
            candidate = build_host_view(
                indexes, key, version=int(self.state["version"]) + 1, sign_time=sign_time
            )
            with self.lock:
                if (self.state.get("bulk") or {}).get("request_id") != request_id:
                    return  # superseded/reset
                old_view = self.view
                old_enabled = list(self.state["enabled"])
                old_version = int(self.state["version"])
                self.state["enabled"] = list(indexes)
                self.state["version"] = candidate.version
                try:
                    self._durable_save()
                except HostDiskError as exc:
                    # Nothing durably changed: restore both the in-memory list
                    # and the version, keep the old view, and mark the job
                    # failed so the UI can clear the fault and retry.
                    self.state["enabled"] = old_enabled
                    self.state["version"] = old_version
                    self.view = old_view
                    self.state["bulk"].update(
                        status="failed", finished_at=self._now(), error=str(exc)
                    )
                    save_json_atomic(self.path, self.state)
                    return
                self.view = candidate
                self.state["bulk"].update(status="committed", finished_at=self._now(), error=None)
                self.state["last_commit"] = {
                    "kind": "bulk",
                    "at": self._now(),
                    "version": candidate.version,
                    "enabled_count": len(indexes),
                }
                save_json_atomic(self.path, self.state)
        except Exception as exc:  # pragma: no cover - defensive
            with self.lock:
                if self.state.get("bulk"):
                    self.state["bulk"].update(
                        status="failed", finished_at=self._now(), error=f"{type(exc).__name__}: {exc}"
                    )
                    save_json_atomic(self.path, self.state)

    def bulk_status(self) -> dict[str, Any]:
        with self.lock:
            import copy

            bulk = copy.deepcopy(self.state.get("bulk"))
            running = bool(self._bulk_thread and self._bulk_thread.is_alive())
        return {"bulk": bulk, "running": running, "version": int(self.state["version"])}

    def retry_bulk(self) -> dict[str, Any]:
        """Re-attempt the last bulk request after a disk fault was cleared."""
        with self.lock:
            bulk = self.state.get("bulk") or {}
            if bulk.get("status") != "failed":
                return {"ok": False, "error": "没有失败的全量发布可重试", "bulk": bulk}
            # Reconstruct the requested list from the failed job's descriptor;
            # the full requested list is stored in the job for retry.
            indexes = list(bulk.get("requested_indexes") or [])
        return self.start_bulk_publish(indexes)

    # --- single enable / disable -----------------------------------------

    def toggle(self, index: int, enable: bool) -> dict[str, Any]:
        index = int(index)
        if not (HOST_MIN_INDEX <= index <= HOST_MAX_INDEX):
            raise ValueError(f"主机序号必须在 {HOST_MIN_INDEX:04d}..{HOST_MAX_INDEX:04d} 之间")
        with self.lock:
            if self._bulk_thread and self._bulk_thread.is_alive():
                return {"ok": False, "error": "全量发布进行中，请等待提交后再单名启停"}
            previous = self.ensure_view()
            key = self._signer()
            now = self._now()
            try:
                candidate, stats = toggle_host_view(previous, index, enable, key, sign_time=now)
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}

            if stats.total > SINGLE_TOGGLE_BUDGET:
                return {
                    "ok": False,
                    "error": (
                        f"本次启停累计触碰 {stats.total} 份条目/记录集，超过预算 "
                        f"{SINGLE_TOGGLE_BUDGET}；拒绝执行，旧版保持不变。"
                    ),
                    "stats": stats.as_dict(),
                }

            old_enabled = list(self.state["enabled"])
            self.state["enabled"] = list(candidate.enabled)
            self.state["version"] = candidate.version
            try:
                self._durable_save()
            except HostDiskError as exc:
                # Roll back the in-memory intent; the view is only swapped
                # after a successful durable write.
                self.state["enabled"] = old_enabled
                return {
                    "ok": False,
                    "error": str(exc),
                    "disk_failed": True,
                    "stats": stats.as_dict(),
                    "current_version": int(self.state["version"]),
                }
            self.view = candidate
            self.state["last_toggle"] = {
                "index": index,
                "enable": bool(enable),
                "at": now,
                "stats": stats.as_dict(),
                "version": candidate.version,
            }
            self.state["last_commit"] = {
                "kind": "toggle",
                "at": now,
                "index": index,
                "enable": bool(enable),
                "version": candidate.version,
            }
            save_json_atomic(self.path, self.state)
            return {
                "ok": True,
                "index": index,
                "enabled": enable,
                "version": candidate.version,
                "stats": stats.as_dict(),
                "budget": SINGLE_TOGGLE_BUDGET,
                "within_budget": stats.total <= SINGLE_TOGGLE_BUDGET,
                "enabled_count": len(candidate.enabled),
            }

    # --- restart / reset -------------------------------------------------

    def reset(self) -> None:
        with self.lock:
            self.state = self._default_state()
            self.view = None
            self._bulk_thread = None
            save_json_atomic(self.path, self.state)
