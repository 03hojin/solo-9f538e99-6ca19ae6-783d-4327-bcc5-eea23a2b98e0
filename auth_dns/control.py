from __future__ import annotations

import os
import socket
import struct
import time
from typing import Any

from flask import Flask, jsonify, request

from shared.config import (
    DEFAULT_A_TTL,
    DEFAULT_DNSKEY_TTL,
    DEFAULT_RETIRE_SECONDS,
    DEFAULT_UDP_CAP,
    HOST_MAX_INDEX,
    HOST_MIN_INDEX,
    NEXT_PHASE,
    PHASE_ORIGINAL,
    ZSK_FLAGS,
)
from shared.dnssec import ds_sha256_text, generate_key
from shared.hosts import host_name_text
from shared.schedule import initial_timing_check
from shared.zone_builder import all_phase_sizes

from .host_state import HostDiskError, HostState
from .state import AuthState


def _int_field(body: dict[str, Any], name: str, default: int | None = None) -> int:
    value = body.get(name, default)
    if value is None:
        raise ValueError(f"缺少参数 {name}")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"参数 {name} 必须是整数") from exc


def _candidate_keys(state: AuthState) -> dict[str, dict]:
    keys = state.snapshot()["keys"]
    if not keys.get("zsk_new"):
        # Ephemeral key for size/feasibility preview; not persisted by /check.
        keys = dict(keys)
        keys["zsk_new"] = generate_key(ZSK_FLAGS)
    return keys


def evaluate_parameters(body: dict[str, Any], state: AuthState) -> dict[str, Any]:
    dnskey_ttl = _int_field(body, "dnskey_ttl", DEFAULT_DNSKEY_TTL)
    a_ttl = _int_field(body, "a_ttl", DEFAULT_A_TTL)
    udp_cap = _int_field(body, "udp_cap", DEFAULT_UDP_CAP)
    retire_seconds = _int_field(body, "retire_seconds", DEFAULT_RETIRE_SECONDS)

    errors: list[str] = []
    if not (1 <= dnskey_ttl <= 7 * 86400):
        errors.append("DNSKEY TTL 必须在 1..604800 秒之间")
    if not (1 <= a_ttl <= 7 * 86400):
        errors.append("A TTL 必须在 1..604800 秒之间")
    if not (64 <= udp_cap <= 65535):
        errors.append("完整 UDP 应答上限必须在 64..65535 字节之间")
    if not (2 <= retire_seconds <= 366 * 86400):
        errors.append("撤旧期限必须在 2..31622400 秒之间")

    params_valid = len(errors) == 0
    now = int(state.state["now"])
    timing = initial_timing_check(now, dnskey_ttl, a_ttl, retire_seconds)
    if not timing["feasible"]:
        errors.append(timing["reason"])

    sizes: dict[str, dict[str, int]] = {}
    max_size = 0
    if params_valid:
        # TTL values are in range, so exact wire sizes are meaningful even if
        # the deadline is independently infeasible.
        sizes = all_phase_sizes(
            dnskey_ttl=dnskey_ttl,
            a_ttl=a_ttl,
            keys=_candidate_keys(state),
            sign_time=now,
        )
        max_size = max(max(values.values()) for values in sizes.values())
        if max_size > udp_cap:
            errors.append(
                f"最大完整 DNS/UDP 应答为 {max_size} 字节，超过上限 {udp_cap} 字节；"
                "为避免发送超限或 TC 截断，不能开始换钥，原区保持不变。"
            )

    return {
        "feasible": not errors,
        "errors": errors,
        "dnskey_ttl": dnskey_ttl,
        "a_ttl": a_ttl,
        "udp_cap": udp_cap,
        "retire_seconds": retire_seconds,
        "timing": timing,
        "sizes": sizes,
        "max_size": max_size,
        "udp_payload_with_8_byte_header_max": max_size + 8 if max_size else None,
    }


def _drop_response_like_lost_receipt() -> None:
    """Persist before calling this, then close the TCP connection with RST.

    This exercises the real "authority committed but HTTP receipt is lost"
    case under the Werkzeug server used by the demo/image.
    """
    sock = request.environ.get("werkzeug.socket")
    if sock is not None:
        try:
            sock.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
        except OSError:
            pass
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
    # Stop Flask/Werkzeug from writing a normal response on the closed conn.
    raise ConnectionAbortedError("simulated receipt loss after authoritative commit")


def create_app(state: AuthState | None = None, host_state: HostState | None = None) -> Flask:
    app = Flask(__name__)
    app.config["JSON_AS_ASCII"] = False
    auth_state = state or AuthState()
    host_state = host_state or HostState(
        signer_provider=auth_state.host_signing_key,
        clock_provider=auth_state.drill_now,
    )
    # Make sure the signed view exists before the first UDP query arrives.
    host_state.ensure_view()
    app.extensions["auth_state"] = auth_state
    app.extensions["host_state"] = host_state

    @app.get("/")
    def index() -> Any:
        return jsonify(
            service="dnssec-authoritative",
            endpoints=[
                "/health",
                "/state",
                "/trust-anchor",
                "/sizes",
                "/clock/advance",
                "/plan/check",
                "/rollover/start",
                "/publish",
                "/fault",
                "/reset",
                "/hosts/state",
                "/hosts/publish",
                "/hosts/bulk",
                "/hosts/toggle",
                "/hosts/fault",
                "/hosts/reset",
            ],
        )

    @app.get("/health")
    def health() -> Any:
        return jsonify(ok=True, service="auth", pid=os.getpid(), time=int(time.time()))

    @app.get("/state")
    def get_state() -> Any:
        return jsonify(auth_state.public_snapshot())

    @app.get("/trust-anchor")
    def trust_anchor() -> Any:
        ksk = auth_state.snapshot()["keys"]["ksk"]
        from shared.dnssec import ZONE, dnskey_text, key_tag

        return jsonify(
            owner=ZONE.to_text(),
            algorithm=15,
            key_tag=key_tag(ksk),
            dnskey=dnskey_text(ksk),
            ds_sha256=ds_sha256_text(ksk),
            public_hex=ksk["public_hex"],
        )

    @app.get("/sizes")
    def sizes() -> Any:
        s = auth_state.snapshot()
        plan = s.get("plan") or {}
        result = all_phase_sizes(
            dnskey_ttl=int(plan.get("dnskey_ttl", DEFAULT_DNSKEY_TTL)),
            a_ttl=int(plan.get("a_ttl", DEFAULT_A_TTL)),
            keys=_candidate_keys(auth_state),
            sign_time=int(s["now"]),
        )
        return jsonify(sizes=result)

    @app.post("/clock/advance")
    def clock_advance() -> Any:
        body = request.get_json(silent=True) or {}
        seconds = _int_field(body, "seconds", 0)
        if seconds < 0:
            return jsonify(ok=False, error="seconds must be non-negative"), 400
        now = auth_state.advance_clock(seconds)
        return jsonify(ok=True, now=now, advanced=seconds)

    @app.post("/fault")
    def set_fault() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "none")
        phase = body.get("phase")
        if mode not in ("none", "reject", "drop_once"):
            return jsonify(ok=False, error="mode must be none/reject/drop_once"), 400
        with auth_state.lock:
            auth_state.state["fault_mode"] = mode
            auth_state.state["fault_armed_for"] = phase
            auth_state.save()
        return jsonify(ok=True, fault_mode=mode, fault_armed_for=phase)

    @app.post("/plan/check")
    def plan_check() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            result = evaluate_parameters(body, auth_state)
        except ValueError as exc:
            return jsonify(feasible=False, errors=[str(exc)]), 400
        return jsonify(result)

    @app.post("/rollover/start")
    def rollover_start() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            evaluation = evaluate_parameters(body, auth_state)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        if not evaluation["feasible"]:
            return jsonify(ok=False, error="；".join(evaluation["errors"]), evaluation=evaluation), 400

        with auth_state.lock:
            s = auth_state.state
            if s["phase"] != PHASE_ORIGINAL or s.get("plan"):
                return jsonify(ok=False, error="换钥计划已存在；如需重练请先 /reset"), 409

            # Fault injection uses the same commit path as ordinary publishing.
            fault_mode = s.get("fault_mode", "none")
            armed_for = s.get("fault_armed_for")
            if fault_mode == "reject" and armed_for in (None, "prepublished"):
                s.setdefault("publish_calls", []).append(
                    {"phase": "prepublished", "at_drill": s["now"], "result": "injected_no_effect"}
                )
                auth_state.save()
                return jsonify(ok=False, error="模拟故障：权威端未使该阶段生效"), 500

            if not s["keys"].get("zsk_new"):
                s["keys"]["zsk_new"] = generate_key(ZSK_FLAGS)
            params = evaluation
            now = int(s["now"])
            s["plan"] = {
                "dnskey_ttl": params["dnskey_ttl"],
                "a_ttl": params["a_ttl"],
                "udp_cap": params["udp_cap"],
                "retire_seconds": params["retire_seconds"],
                "started_at": now,
                "deadline_drill": params["timing"]["deadline_at"],
                "schedule_preview": params["timing"],
                "sizes": params["sizes"],
                "max_size": params["max_size"],
            }
            s["phase"] = "prepublished"
            s["first_effective"].setdefault("prepublished", now)
            s.setdefault("publish_calls", []).append(
                {"phase": "prepublished", "at_drill": now, "result": "effective_start"}
            )
            drop = fault_mode == "drop_once" and armed_for in (None, "prepublished")
            if drop:
                s["fault_mode"] = "none"
                s["fault_armed_for"] = None
            auth_state.save()

        if drop:
            _drop_response_like_lost_receipt()
        return jsonify(ok=True, phase="prepublished", state=auth_state.public_snapshot())

    @app.post("/publish")
    def publish() -> Any:
        body = request.get_json(silent=True) or {}
        target = body.get("phase")
        request_id = body.get("request_id")
        if target not in NEXT_PHASE:
            return jsonify(ok=False, error=f"无效阶段：{target}"), 400

        drop_after_commit = False
        with auth_state.lock:
            s = auth_state.state
            current = s["phase"]

            # Idempotent retry after a lost receipt or admin restart.
            if target == current:
                s.setdefault("publish_calls", []).append(
                    {
                        "phase": target,
                        "at_drill": s["now"],
                        "result": "duplicate_ack",
                        "request_id": request_id,
                    }
                )
                auth_state.save()
                return jsonify(
                    ok=True,
                    duplicate=True,
                    phase=current,
                    first_effective=s["first_effective"].get(target),
                    state=auth_state.public_snapshot(),
                )

            expected = NEXT_PHASE.get(current)
            if target != expected:
                return (
                    jsonify(
                        ok=False,
                        error=f"不能从 {current} 跳到 {target}；下一阶段应为 {expected}",
                        current=current,
                        expected=expected,
                    ),
                    409,
                )

            fault_mode = s.get("fault_mode", "none")
            armed_for = s.get("fault_armed_for")
            if fault_mode == "reject" and armed_for in (None, target):
                s.setdefault("publish_calls", []).append(
                    {
                        "phase": target,
                        "at_drill": s["now"],
                        "result": "injected_no_effect",
                        "request_id": request_id,
                    }
                )
                auth_state.save()
                return jsonify(ok=False, error="模拟故障：权威端收到请求但未使阶段生效"), 500

            now = int(s["now"])
            s["phase"] = target
            # setdefault is the "already effective phase counts once" guarantee.
            s["first_effective"].setdefault(target, now)
            s.setdefault("publish_calls", []).append(
                {
                    "phase": target,
                    "at_drill": now,
                    "result": "effective",
                    "request_id": request_id,
                }
            )

            if fault_mode == "drop_once" and armed_for in (None, target):
                # Disarm before the receipt is lost; the retry is then acknowledged.
                drop_after_commit = True
                s["fault_mode"] = "none"
                s["fault_armed_for"] = None
            auth_state.save()
            first_effective = s["first_effective"][target]

        if drop_after_commit:
            _drop_response_like_lost_receipt()

        return jsonify(
            ok=True,
            duplicate=False,
            phase=target,
            first_effective=first_effective,
            state=auth_state.public_snapshot(),
        )

    def _normalize_indexes(body: dict[str, Any]) -> list[int]:
        raw = body.get("indexes")
        if raw is None:
            # Convenience forms: range start/end or "all".
            if body.get("all") is True or body.get("mode") == "all":
                return list(range(HOST_MIN_INDEX, HOST_MAX_INDEX + 1))
            start = _int_field(body, "start", HOST_MIN_INDEX)
            end = _int_field(body, "end", HOST_MAX_INDEX)
            if end < start:
                raise ValueError("end 不能小于 start")
            raw = list(range(start, end + 1))
        if not isinstance(raw, list):
            raise ValueError("indexes 必须是数组")
        out = sorted({int(i) for i in raw})
        for i in out:
            if not (HOST_MIN_INDEX <= i <= HOST_MAX_INDEX):
                raise ValueError(f"主机序号 {i} 越界（{HOST_MIN_INDEX:04d}..{HOST_MAX_INDEX:04d}）")
        return out

    @app.get("/hosts/state")
    def hosts_state() -> Any:
        return jsonify(host_state.snapshot())

    @app.post("/hosts/publish")
    def hosts_publish() -> Any:
        """Bulk publish: accept enabled indexes, build+sign on a worker thread."""
        body = request.get_json(silent=True) or {}
        try:
            indexes = _normalize_indexes(body)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        result = host_state.start_bulk_publish(indexes)
        status = 200 if result.get("ok") else 409
        return jsonify(result), status

    @app.get("/hosts/bulk")
    def hosts_bulk() -> Any:
        return jsonify(host_state.bulk_status())

    @app.post("/hosts/bulk/retry")
    def hosts_bulk_retry() -> Any:
        result = host_state.retry_bulk()
        status = 200 if result.get("ok") else 409
        return jsonify(result), status

    @app.post("/hosts/toggle")
    def hosts_toggle() -> Any:
        body = request.get_json(silent=True) or {}
        try:
            index = _int_field(body, "index")
            enable = bool(body.get("enable", True))
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        try:
            result = host_state.toggle(index, enable)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        except HostDiskError as exc:
            return jsonify(ok=False, error=str(exc), disk_failed=True), 500
        status = 200 if result.get("ok") else (500 if result.get("disk_failed") else 409)
        # Annotate the human-friendly name for the UI.
        if result.get("ok"):
            result["name"] = host_name_text(index)
        return jsonify(result), status

    @app.post("/hosts/fault")
    def hosts_fault() -> Any:
        body = request.get_json(silent=True) or {}
        mode = body.get("mode", "none")
        try:
            host_state.set_fault(mode)
        except ValueError as exc:
            return jsonify(ok=False, error=str(exc)), 400
        return jsonify(ok=True, fault=mode)

    @app.post("/hosts/reset")
    def hosts_reset() -> Any:
        host_state.reset()
        host_state.ensure_view()
        return jsonify(ok=True, state=host_state.snapshot())

    @app.post("/reset")
    def reset() -> Any:
        auth_state.reset()
        # A full demo reset clears the host plane too, then re-keys the view.
        host_state.reset()
        host_state.ensure_view()
        return jsonify(ok=True, state=auth_state.public_snapshot())

    return app
