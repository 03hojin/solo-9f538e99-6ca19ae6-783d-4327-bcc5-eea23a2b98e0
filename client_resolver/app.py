from __future__ import annotations

import os
from typing import Any

from flask import Flask, jsonify, render_template, request

from shared.dnssec import trust_anchor_info

from .cache import ClientCache
from .resolver import ProbeService


def create_app(service: ProbeService | None = None) -> Flask:
    app = Flask(__name__)
    cache = ClientCache()
    probes = service or ProbeService(cache=cache)
    app.extensions["probe_service"] = probes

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

    return app


def main() -> None:
    host = os.environ.get("CLIENT_HOST", "0.0.0.0")
    port = int(os.environ.get("CLIENT_PORT", "8082"))
    app = create_app()
    print(f"[client] cache/validator UI on http://{host}:{port}")
    print(f"[client] cache path: {ClientCache().path}")
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
