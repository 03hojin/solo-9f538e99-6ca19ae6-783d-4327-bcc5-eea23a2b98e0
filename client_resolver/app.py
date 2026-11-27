from __future__ import annotations

import os
from typing import Any

from flask import Flask, jsonify, render_template, request

from shared.dnssec import trust_anchor_info

from .cache import ClientCache
from .host_probe import HostProbeService
from .resolver import ProbeService


def create_app(service: ProbeService | None = None) -> Flask:
    app = Flask(__name__)
    cache = ClientCache()
    probes = service or ProbeService(cache=cache)
    host_probes = HostProbeService(cache=cache)
    app.extensions["probe_service"] = probes
    app.extensions["host_probe_service"] = host_probes

    @app.get("/")
    def index() -> str:
        return render_template("client.html", anchor=trust_anchor_info())

    @app.get("/health")
    def health() -> Any:
        return jsonify(ok=True, service="client-cache-validator", pid=os.getpid())

    @app.get("/api/anchor")
    def anchor() -> Any:
        return jsonify(trust_anchor_info())

    @app.get("/api/cache")
    def get_cache() -> Any:
        snap = cache.snapshot()
        # Do not ship raw base64 in the cache table by default.
        for entry in snap.values():
            if entry:
                entry.pop("wire_b64", None)
        return jsonify(snap)

    @app.post("/api/cache/clear")
    def clear_cache() -> Any:
        body = request.get_json(silent=True) or {}
        kind = body.get("kind")
        if kind not in (None, "dnskey", "a"):
            return jsonify(ok=False, error="kind must be dnskey/a/empty"), 400
        cache.clear(kind)
        return jsonify(ok=True)

    @app.post("/api/probe")
    def probe() -> Any:
        body = request.get_json(silent=True) or {}
        force = body.get("force")
        now = body.get("now")
        try:
            result = probes.probe(now=int(now) if now is not None else None, force=force)
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502
        return jsonify(result)

    @app.post("/api/clock/advance")
    def clock_advance() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            seconds = int(body.get("seconds", 0))
            state = probes.auth_advance(seconds)
            result = probes.probe(force=body.get("force"))
            return jsonify(ok=True, clock=state, probe=result)
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    @app.get("/api/auth-state")
    def auth_state() -> Any:
        try:
            return jsonify(probes.auth_state())
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502

    # --- pc#### host-plane probes ----------------------------------------

    @app.post("/api/host/probe")
    def host_probe() -> Any:
        body = request.get_json(silent=True) or {}
        qname = body.get("qname")
        if not qname:
            return jsonify(ok=False, error="qname 必填，例如 pc0100.roll.test."), 400
        force = bool(body.get("force"))
        try:
            result = host_probes.probe(qname, force=force)
        except Exception as exc:
            return jsonify(ok=False, error=f"{type(exc).__name__}: {exc}"), 502
        result.setdefault("qname", qname)
        return jsonify(result)

    @app.get("/api/host/cache")
    def host_cache() -> Any:
        snap = cache.snapshot()
        return jsonify(
            hosts={k: _without_wire(v) for k, v in (snap.get("hosts") or {}).items()},
            negatives={k: _without_wire(v) for k, v in (snap.get("negatives") or {}).items()},
        )

    @app.post("/api/host/cache/clear")
    def host_cache_clear() -> Any:
        body = request.get_json(silent=True) or {}
        kind = body.get("kind")
        if kind not in (None, "hosts", "negatives"):
            return jsonify(ok=False, error="kind 必须是 hosts/negatives/空"), 400
        cache.clear(kind)
        return jsonify(ok=True)

    return app


def _without_wire(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    out.pop("wire_b64", None)
    return out


def main() -> None:
    host = os.environ.get("CLIENT_HOST", "0.0.0.0")
    port = int(os.environ.get("CLIENT_PORT", "8082"))
    app = create_app()
    print(f"[client] cache/validator UI on http://{host}:{port}")
    print(f"[client] cache path: {ClientCache().path}")
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
