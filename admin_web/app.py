from __future__ import annotations

import os
import signal
import threading
import time
from typing import Any

from flask import Flask, jsonify, render_template, request

from shared.dnssec import trust_anchor_info

from .orchestrator import Orchestrator


def create_app(orchestrator: Orchestrator | None = None) -> Flask:
    app = Flask(__name__)
    orch = orchestrator or Orchestrator()
    app.extensions["orchestrator"] = orch

    @app.get("/")
    def index() -> str:
        return render_template("index.html")

    @app.get("/health")
    def health() -> Any:
        return jsonify(ok=True, service="admin", pid=os.getpid())

    @app.get("/api/anchor")
    def anchor() -> Any:
        return jsonify(trust_anchor_info())

    @app.get("/api/state")
    def state() -> Any:
        view = orch.view()
        try:
            live_auth = orch.get_auth_state()
        except Exception as exc:
            live_auth = {"ok": False, "error": str(exc)}
        return jsonify(view=view, live_auth=live_auth)

    @app.post("/api/plan/check")
    def plan_check() -> Any:
        try:
            return jsonify(orch.check_plan(request.get_json(silent=True) or {}))
        except Exception as exc:
            return jsonify(feasible=False, errors=[f"{type(exc).__name__}: {exc}"]), 502

    @app.post("/api/rollover/start")
    def start() -> Any:
        body = request.get_json(silent=True) or {}
        result = orch.submit_rollover(body)
        status = 200 if result.get("ok") else 400
        return jsonify(result), status

    @app.post("/api/reconcile")
    def reconcile() -> Any:
        return jsonify(orch.reconcile(auto_publish=True))

    @app.post("/api/clock/advance")
    def advance() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            seconds = int(body.get("seconds", 0))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="seconds 必须是整数"), 400
        if seconds < 0:
            return jsonify(ok=False, error="seconds 不能为负"), 400
        try:
            return jsonify(orch.advance_clock(seconds))
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/fault")
    def fault() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "none")
        phase = body.get("phase")
        try:
            return jsonify(orch.set_fault(mode, phase))
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/reset")
    def reset() -> Any:
        try:
            return jsonify(ok=True, auth=orch.reset_demo())
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/probe")
    def probe() -> Any:
        body = request.get_json(silent=True) or {}
        return jsonify(orch.probe_client(body))

    # --- pc#### host-plane management ------------------------------------

    @app.get("/api/hosts/state")
    def hosts_state() -> Any:
        try:
            return jsonify(orch.host_state())
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.get("/api/hosts/bulk")
    def hosts_bulk() -> Any:
        try:
            return jsonify(orch.host_bulk_status())
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/hosts/publish")
    def hosts_publish() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            data = orch.host_publish(body)
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502
        return jsonify(data), data.get("_status", 200)

    @app.post("/api/hosts/toggle")
    def hosts_toggle() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            index = int(body.get("index"))
            enable = bool(body.get("enable", True))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="index 必须是整数"), 400
        try:
            data = orch.host_toggle(index, enable)
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502
        return jsonify(data), data.get("_status", 200)

    @app.post("/api/hosts/bulk/retry")
    def hosts_bulk_retry() -> Any:
        try:
            data = orch.host_retry_bulk()
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502
        return jsonify(data), data.get("_status", 200)

    @app.post("/api/hosts/fault")
    def hosts_fault() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "none")
        try:
            return jsonify(orch.host_set_fault(mode))
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/hosts/reset")
    def hosts_reset() -> Any:
        try:
            return jsonify(orch.host_reset())
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/hosts/probe")
    def hosts_probe() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            return jsonify(orch.host_probe(body))
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.post("/api/admin/abort")
    def abort_admin() -> Any:
        def kill_soon() -> None:
            time.sleep(0.25)
            os.kill(os.getpid(), signal.SIGKILL)

        timer = threading.Timer(0.25, kill_soon)
        timer.daemon = False
        timer.start()
        return jsonify(ok=True, message="管理端将在 0.25s 后收到 SIGKILL；用 docker compose start admin 或重启进程恢复。")

    return app


def _startup_reconcile(orch: Orchestrator) -> None:
    # Compose `depends_on` only waits for container start; retry HTTP readiness.
    for attempt in range(60):
        try:
            orch.reconcile(auto_publish=True)
            orch.state.event("admin_started", "管理端启动并完成首次权威端对账", pid=os.getpid())
            return
        except Exception as exc:
            if attempt == 0 or attempt % 10 == 0:
                print(f"[admin] waiting for auth ({attempt}): {exc}")
            time.sleep(0.5)


def main() -> None:
    host = os.environ.get("ADMIN_HOST", "0.0.0.0")
    port = int(os.environ.get("ADMIN_PORT", "8080"))
    orch = Orchestrator()
    app = create_app(orch)
    threading.Thread(target=_startup_reconcile, args=(orch,), name="startup-reconcile", daemon=True).start()
    print(f"[admin] management UI on http://{host}:{port}")
    print(f"[admin] persistent state: {orch.state.path}")
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
