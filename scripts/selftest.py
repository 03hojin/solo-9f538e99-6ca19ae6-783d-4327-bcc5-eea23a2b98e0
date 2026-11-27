#!/usr/bin/env python3
"""Self-test for the DNSSEC ZSK rollover demo.

Two modes:
  python scripts/selftest.py unit
  python scripts/selftest.py e2e

The e2e mode starts real auth/admin/client Python processes on localhost ports,
uses real UDP DNS queries, persistent temporary volumes, HTTP fault injection,
SIGKILL, restart reconciliation, cache TTL checks and size checks.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

import requests  # noqa: E402

from shared.config import ZSK_FLAGS  # noqa: E402
from shared.dnssec import (  # noqa: E402
    fixed_ksk,
    generate_key,
    key_tag,
    trust_anchor_rdata,
    verify_rrsig,
)
from shared.schedule import assess_next_action, initial_timing_check  # noqa: E402
from shared.zone_builder import build_phase_bundle  # noqa: E402
from client_resolver.resolver import ProbeService  # noqa: E402
import dns.message  # noqa: E402
import dns.rdatatype  # noqa: E402

PASS = "PASS"
FAIL = "FAIL"
results: list[tuple[str, str, str]] = []


def check(name: str, condition: bool, detail: Any = "") -> None:
    if condition:
        results.append((PASS, name, str(detail)))
        print(f"  ✓ {name} {detail}")
    else:
        results.append((FAIL, name, str(detail)))
        print(f"  ✗ {name} {detail}")


def section(title: str) -> None:
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)


def free_port(udp: bool = False) -> int:
    kind = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    sock = socket.socket(socket.AF_INET, kind)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def wait_http(url: str, proc: subprocess.Popen | None = None, timeout: float = 25.0) -> None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"process exited early code={proc.returncode}; see temp log")
        try:
            r = requests.get(url, timeout=0.8)
            if r.ok:
                return
        except Exception as exc:
            last = exc
        time.sleep(0.2)
    raise TimeoutError(f"timeout waiting for {url}: {last}")


def start_process(name: str, tmp: Path, port: int, env_extra: dict[str, str]) -> subprocess.Popen:
    log_path = tmp / f"{name}.log"
    log = open(log_path, "ab", buffering=0)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONUNBUFFERED"] = "1"
    env.update(env_extra)
    proc = subprocess.Popen(
        [sys.executable, "-m", name],
        cwd=str(REPO),
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    proc._log_path = str(log_path)  # type: ignore[attr-defined]
    proc._log_handle = log  # type: ignore[attr-defined]
    return proc


def stop_process(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=4)
    try:
        proc._log_handle.close()  # type: ignore[attr-defined]
    except Exception:
        pass


def get_json(url: str) -> Any:
    r = requests.get(url, timeout=5)
    r.raise_for_status()
    return r.json()


def post_json(url: str, payload: dict[str, Any] | None = None, timeout: float = 8) -> Any:
    r = requests.post(url, json=payload or {}, timeout=timeout)
    try:
        data = r.json()
    except ValueError:
        data = {"text": r.text}
    data["_status"] = r.status_code
    return data


def unit_tests() -> None:
    section("UNIT: DNSSEC wire sizes, signatures, schedule")
    keys = {
        "ksk": fixed_ksk(),
        "zsk_old": generate_key(ZSK_FLAGS),
        "zsk_new": generate_key(ZSK_FLAGS),
    }
    sign_time = 1795000000
    cap = 512
    all_ok = True
    max_seen = 0
    bundles = {}
    for phase in ("original", "prepublished", "swapped", "retired"):
        b = build_phase_bundle(
            phase, dnskey_ttl=30, a_ttl=15, keys=keys, sign_time=sign_time
        )
        bundles[phase] = b
        max_seen = max(max_seen, b.dnskey_size, b.a_size)
        dmsg = dns.message.from_wire(b.dnskey_wire)
        amsg = dns.message.from_wire(b.a_wire)
        dnskey_rrset = next(r for r in dmsg.answer if r.rdtype == dns.rdatatype.DNSKEY)
        dns_sig = next(
            sig
            for rr in dmsg.answer
            if rr.rdtype == dns.rdatatype.RRSIG
            for sig in rr
            if sig.type_covered == dns.rdatatype.DNSKEY
        )
        a_rrset = next(r for r in amsg.answer if r.rdtype == dns.rdatatype.A)
        a_sig = next(
            sig
            for rr in amsg.answer
            if rr.rdtype == dns.rdatatype.RRSIG
            for sig in rr
            if sig.type_covered == dns.rdatatype.A
        )
        ok_d, detail_d = verify_rrsig(dnskey_rrset, dns_sig, trust_anchor_rdata(), sign_time + 10)
        zsk_tag = a_sig.key_tag
        zsk_rdata = next(r for r in dnskey_rrset if key_tag(r) == int(zsk_tag))
        ok_a, detail_a = verify_rrsig(a_rrset, a_sig, zsk_rdata, sign_time + 10)
        size_ok = b.dnskey_size <= cap and b.a_size <= cap
        all_ok &= ok_d and ok_a and size_ok and len(a_rrset) == 20
        print(f"    {phase}: KEY={b.dnskey_size}B A={b.a_size}B dnskey={ok_d} a={ok_a} ({detail_a})")
    check("all four phases sign/verify with fixed KSK and rotate ZSK", all_ok)
    check("measured max response is 456 bytes and fits default 512 cap", max_seen == 456, f"max={max_seen}")

    # Cross-phase cache matrix. The two False corners are precisely the pairs
    # that the TTL waiting periods make non-coexistent while both are unexpired.
    matrix_ok = True
    matrix_lines = []
    for key_phase, kb in bundles.items():
        for a_phase, ab in bundles.items():
            dns_entry = {"wire_b64": base64.b64encode(kb.dnskey_wire).decode()}
            a_entry = {"wire_b64": base64.b64encode(ab.a_wire).decode()}
            verdict = ProbeService.verify_combination(dns_entry, a_entry, sign_time + 10)
            if key_phase == "original":
                expected = a_phase in ("original", "prepublished")
            elif key_phase in ("prepublished", "swapped"):
                expected = True  # double DNSKEY contains both old and new ZSK
            else:  # retired DNSKEY contains only new ZSK
                expected = a_phase in ("swapped", "retired")
            matrix_ok &= bool(verdict["ok"]) == expected
            if bool(verdict["ok"]) != expected:
                matrix_lines.append(f"{key_phase}+{a_phase}: got {verdict['ok']} expected {expected}")
    check("cross-phase DNSKEY/A cache matrix matches TTL rollover invariants", matrix_ok, "; ".join(matrix_lines))

    bad_deadline = initial_timing_check(1000, 30, 15, 40)
    check("deadline shorter than DNSKEY+A safety wait is rejected", not bad_deadline["feasible"], bad_deadline["reason"])
    good_deadline = initial_timing_check(1000, 8, 5, 300)
    check("generous deadline is feasible", good_deadline["feasible"], {k: good_deadline[k] for k in ("required_seconds", "deadline_at", "retire_earliest_at")})

    wait = assess_next_action("prepublished", 1005, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("prepublish waits DNSKEY TTL+margin", wait["action"] == "wait" and wait["earliest_at"] == 1009, wait)
    publish = assess_next_action("prepublished", 1009, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("swap is allowed after DNSKEY TTL+margin", publish["action"] == "publish" and publish["publish_phase"] == "swapped", publish)
    hold = assess_next_action("prepublished", 1295, {"prepublished": 1000}, {"dnskey_ttl": 8, "a_ttl": 5, "deadline_drill": 1300})
    check("late prepublish holds current phase when A wait would miss deadline", hold["action"] == "hold_deadline", hold.get("hold_reason"))
    swapped_hold = assess_next_action("swapped", 1041, {"swapped": 1020}, {"dnskey_ttl": 4, "a_ttl": 20, "deadline_drill": 1030})
    check("actual late swapped phase holds old ZSK instead of unsafe retire", swapped_hold["action"] == "hold_deadline", swapped_hold.get("hold_reason"))


def e2e_tests() -> None:
    section("E2E: starting real auth/admin/client processes")
    tmp = Path(tempfile.mkdtemp(prefix="dnsroll-selftest-"))
    auth_dir, admin_dir, client_dir = tmp / "auth", tmp / "admin", tmp / "client"
    for d in (auth_dir, admin_dir, client_dir):
        d.mkdir()
    auth_http = free_port()
    admin_http = free_port()
    client_http = free_port()
    dns_port = free_port(udp=True)
    auth_url = f"http://127.0.0.1:{auth_http}"
    admin_url = f"http://127.0.0.1:{admin_http}"
    client_url = f"http://127.0.0.1:{client_http}"

    auth_proc = start_process(
        "auth_dns.app", tmp, auth_http,
        {
            "AUTH_DATA_DIR": str(auth_dir), "AUTH_HTTP_HOST": "127.0.0.1",
            "AUTH_HTTP_PORT": str(auth_http), "DNS_BIND_HOST": "127.0.0.1",
            "DNS_PORT": str(dns_port),
        },
    )
    admin_proc = start_process(
        "admin_web.app", tmp, admin_http,
        {
            "ADMIN_DATA_DIR": str(admin_dir), "ADMIN_HOST": "127.0.0.1",
            "ADMIN_PORT": str(admin_http), "AUTH_HTTP_URL": auth_url,
            "CLIENT_HTTP_URL": client_url,
        },
    )
    client_proc = start_process(
        "client_resolver.app", tmp, client_http,
        {
            "CLIENT_DATA_DIR": str(client_dir), "CLIENT_HOST": "127.0.0.1",
            "CLIENT_PORT": str(client_http), "AUTH_HTTP_URL": auth_url,
            "DNS_SERVER": "127.0.0.1", "DNS_PORT": str(dns_port),
        },
    )
    try:
        wait_http(f"{auth_url}/health", auth_proc)
        wait_http(f"{client_url}/health", client_proc)
        wait_http(f"{admin_url}/health", admin_proc)
        time.sleep(0.8)  # let startup reconciliation finish

        section("E2E: initial infeasible parameters preserve original zone")
        bad_cap = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 400, "retire_seconds": 300,
        })
        check("cap=400 is rejected with measured-size reason", bad_cap.get("ok") is False and "456" in json.dumps(bad_cap, ensure_ascii=False), bad_cap.get("error") or bad_cap)
        auth = get_json(f"{auth_url}/state")
        check("authority remains original and has no plan after cap failure", auth["phase"] == "original" and auth["plan"] is None, auth["phase"])

        bad_deadline = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 30, "a_ttl": 15, "udp_cap": 512, "retire_seconds": 20,
        })
        check("too-short deadline is rejected", bad_deadline.get("ok") is False and "安全换钥" in json.dumps(bad_deadline, ensure_ascii=False))
        auth = get_json(f"{auth_url}/state")
        check("authority still original after deadline failure", auth["phase"] == "original" and auth["plan"] is None)

        cap455 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 455, "retire_seconds": 300,
        })
        check("cap=455 rejects exact 456-byte A response", cap455.get("feasible") is False and cap455.get("max_size") == 456)
        cap456 = post_json(f"{admin_url}/api/plan/check", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 456, "retire_seconds": 300,
        })
        check("cap=456 fits exact maximum", cap456.get("feasible") is True and cap456.get("max_size") == 456)

        section("E2E: cache combinations, TTL expiry and UDP limit")
        started = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 8, "a_ttl": 5, "udp_cap": 512, "retire_seconds": 300,
        })
        check("feasible rollover starts and publishes prepublished", started.get("ok") and started["auth"]["phase"] == "prepublished", started.get("error", ""))
        t1 = int(started["auth"]["now"])

        r = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("prepublished fresh DNSKEY+A verify", r.get("ok") and r["auth_phase"] == "prepublished", r.get("verification", {}).get("checks"))
        check("20 A records received", r["verification"]["address_count"] == 20)
        check("response sizes within cap", r["size_ok"] and r["wire_sizes"]["a"] == 456 and r["wire_sizes"]["dnskey"] == 276, r["wire_sizes"])

        # Prime both caches shortly before swap; these old RRsets remain valid after swap.
        post_json(f"{auth_url}/clock/advance", {"seconds": 6})
        primed = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("prime caches at T+6 while still prepublished", primed["auth_phase"] == "prepublished", primed["cache"])
        d_fetch = primed["cache"]["dnskey"]["fetched_at"]
        a_fetch = primed["cache"]["a"]["fetched_at"]

        adv = post_json(f"{admin_url}/api/clock/advance", {"seconds": 3})
        check("admin publishes swapped at DNSKEY TTL+margin", adv["auth"]["phase"] == "swapped", adv.get("assessment"))
        combo_old_old = post_json(f"{client_url}/api/probe", {})
        check("cached prepub DNSKEY + cached old A/RRSIG combination verifies", combo_old_old["ok"] and combo_old_old["sources"] == {"dnskey": "cache", "a": "cache"}, combo_old_old["sources"])

        combo_oldkey_newa = post_json(f"{client_url}/api/probe", {"force": "a"})
        check("cached double DNSKEY + freshly swapped new-ZSK A verifies", combo_oldkey_newa["ok"] and combo_oldkey_newa["sources"]["dnskey"] == "cache" and combo_oldkey_newa["sources"]["a"] == "udp")

        combo_newkey_newa = post_json(f"{client_url}/api/probe", {"force": "dnskey"})
        check("fresh swapped DNSKEY + current A verifies", combo_newkey_newa["ok"] and combo_newkey_newa["sources"]["dnskey"] == "udp")
        swap_dns_fetch = combo_newkey_newa["cache"]["dnskey"]["fetched_at"]

        # Three seconds after swap, both swap-time buckets are still unexpired.
        post_json(f"{auth_url}/clock/advance", {"seconds": 3})
        mid_cache = post_json(f"{client_url}/api/probe", {})
        check("three seconds after swap both swap-time caches remain valid",
              mid_cache["sources"] == {"dnskey": "cache", "a": "cache"}, mid_cache["sources"])

        # Two more seconds reaches A_TTL after swap; DNSKEY TTL=8 still has 3s.
        post_json(f"{auth_url}/clock/advance", {"seconds": 2})
        expiry_probe = post_json(f"{client_url}/api/probe", {})
        check("at A TTL boundary A refreshes while DNSKEY keeps its fetch timestamp",
              expiry_probe["sources"] == {"dnskey": "cache", "a": "udp"} and
              expiry_probe["cache"]["dnskey"]["fetched_at"] == swap_dns_fetch and
              expiry_probe["cache"]["dnskey"]["remaining"] == 3,
              {"sources": expiry_probe["sources"], "dns": expiry_probe["cache"]["dnskey"]})

        # This fresh A cache is from the last swapped-phase second used by the
        # schedule boundary and remains valid across retirement.
        pre_retire = expiry_probe
        check("A refresh occurs while authority is still swapped", pre_retire["auth_phase"] == "swapped")
        adv_retire = post_json(f"{admin_url}/api/clock/advance", {"seconds": 1})
        check("admin retires old ZSK after A TTL+margin", adv_retire["auth"]["phase"] == "retired", adv_retire.get("assessment"))

        retire_combo = post_json(f"{client_url}/api/probe", {})
        check("unexpired old double-DNSKEY cache + swapped A cache verifies after retire",
              retire_combo["ok"] and retire_combo["sources"] == {"dnskey": "cache", "a": "cache"}, retire_combo["sources"])
        fresh_dnskey = post_json(f"{client_url}/api/probe", {"force": "dnskey"})
        check("fresh retired DNSKEY + unexpired A cache verifies", fresh_dnskey["ok"] and fresh_dnskey["sources"]["dnskey"] == "udp" and fresh_dnskey["sources"]["a"] == "cache")

        section("E2E: injected phase-not-effective then recovery")
        params = {"dnskey_ttl": 4, "a_ttl": 3, "udp_cap": 512, "retire_seconds": 300}
        started2 = post_json(f"{admin_url}/api/rollover/start", params)
        check("fault-scenario rollover starts", started2.get("ok") and started2["auth"]["phase"] == "prepublished")
        t_fault = int(started2["auth"]["now"])
        post_json(f"{admin_url}/api/fault", {"mode": "reject", "phase": "swapped"})
        rejected = post_json(f"{admin_url}/api/clock/advance", {"seconds": 5})
        auth = get_json(f"{auth_url}/state")
        check("reject fault leaves authority in prepublished", auth["phase"] == "prepublished", rejected.get("assessment"))
        check("admin ledger records no-effect failure", any(e["kind"] == "publish_failed_or_unknown" and "未使阶段生效" in e["message"] for e in rejected["view"]["ledger"]))
        post_json(f"{admin_url}/api/fault", {"mode": "none"})
        recovered = post_json(f"{admin_url}/api/reconcile", {})
        check("after clearing fault, reconciliation publishes swapped at actual later time", recovered["auth"]["phase"] == "swapped", recovered.get("assessment"))
        t_swap_actual = int(recovered["auth"]["first_effective"]["swapped"])
        check("swapped first-effective is actual publish time, not backdated", t_swap_actual >= t_fault + 5, t_swap_actual)

        section("E2E: effective-but-receipt-lost, admin SIGKILL, downtime cache expiry")
        post_json(f"{admin_url}/api/fault", {"mode": "drop_once", "phase": "retired"})
        dropped = post_json(f"{admin_url}/api/clock/advance", {"seconds": 4})
        auth = get_json(f"{auth_url}/state")
        check("authority committed retired despite lost HTTP receipt", auth["phase"] == "retired", auth["phase"])
        check("admin ledger records uncertain/lost receipt", any("回执/传输丢失" in e.get("message", "") for e in dropped["view"]["ledger"]), "")
        first_retired = auth["first_effective"]["retired"]
        effective_retired_events = [c for c in auth["publish_calls"] if c.get("phase") == "retired" and c.get("result") == "effective"]
        check("retired phase has exactly one effective commit event", len(effective_retired_events) == 1, len(effective_retired_events))

        primed_down = post_json(f"{client_url}/api/probe", {"force": "both"})
        down_fetch = int(primed_down["drill_now"])
        check("cache primed before admin abort", primed_down["ok"])

        abort = post_json(f"{admin_url}/api/admin/abort", {})
        check("abort endpoint acknowledges SIGKILL", abort.get("ok") is True, abort)
        try:
            admin_proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            admin_proc.kill()
            raise
        check("admin process is dead from SIGKILL", admin_proc.returncode == -9, admin_proc.returncode)
        admin_down = False
        try:
            get_json(f"{admin_url}/health")
        except Exception:
            admin_down = True
        check("admin HTTP is unavailable", admin_down)

        auth_during_down = get_json(f"{auth_url}/state")
        check("authority still answers/control and remains retired", auth_during_down["phase"] == "retired")
        udp_during_down = post_json(f"{client_url}/api/probe", {})
        check("UDP trial/validation still works with admin down", udp_during_down["ok"] and udp_during_down["auth_phase"] == "retired")

        # A TTL=3: at +3 A expires; DNSKEY TTL=4 remains valid until +4.
        get_json  # noop
        post_json(f"{auth_url}/clock/advance", {"seconds": 3})
        after_a_ttl = post_json(f"{client_url}/api/probe", {})
        check("with admin down, A expires on original timestamp but DNSKEY remains cached",
              after_a_ttl["sources"] == {"dnskey": "cache", "a": "udp"} and
              after_a_ttl["cache"]["dnskey"]["fetched_at"] == down_fetch and
              after_a_ttl["cache"]["dnskey"]["remaining"] == 1,
              after_a_ttl["cache"])
        post_json(f"{auth_url}/clock/advance", {"seconds": 1})
        after_dns_ttl = post_json(f"{client_url}/api/probe", {})
        check("one second later DNSKEY also expires and is refetched over UDP",
              after_dns_ttl["sources"]["dnskey"] == "udp" and after_dns_ttl["ok"], after_dns_ttl["sources"])

        section("E2E: restart admin and reconcile from authority actual phase/time")
        # Close old log handle before spawning a replacement on the same port.
        try:
            admin_proc._log_handle.close()  # type: ignore[attr-defined]
        except Exception:
            pass
        admin_proc = start_process(
            "admin_web.app", tmp, admin_http,
            {
                "ADMIN_DATA_DIR": str(admin_dir), "ADMIN_HOST": "127.0.0.1",
                "ADMIN_PORT": str(admin_http), "AUTH_HTTP_URL": auth_url,
                "CLIENT_HTTP_URL": client_url,
            },
        )
        wait_http(f"{admin_url}/health", admin_proc)
        deadline_poll = time.time() + 10
        reconciled = None
        while time.time() < deadline_poll:
            reconciled = get_json(f"{admin_url}/api/state")
            if reconciled.get("live_auth", {}).get("phase") == "retired":
                break
            time.sleep(0.25)
        check("restarted admin adopts authority phase retired", reconciled and reconciled["live_auth"]["phase"] == "retired")
        check("restarted admin retained persistent ledger", len(reconciled["view"]["ledger"]) > 0)
        post_json(f"{admin_url}/api/reconcile", {})
        auth_after = get_json(f"{auth_url}/state")
        check("first-effective retired timestamp is unchanged after restart", auth_after["first_effective"]["retired"] == first_retired)
        events_after = [c for c in auth_after["publish_calls"] if c.get("phase") == "retired" and c.get("result") == "effective"]
        check("restart/reconcile does not apply already-effective phase twice", len(events_after) == 1, len(events_after))

        section("E2E: restart authoritative process from its persistent volume")
        auth_env = {
            "AUTH_DATA_DIR": str(auth_dir), "AUTH_HTTP_HOST": "127.0.0.1",
            "AUTH_HTTP_PORT": str(auth_http), "DNS_BIND_HOST": "127.0.0.1",
            "DNS_PORT": str(dns_port),
        }
        stop_process(auth_proc)
        auth_proc = start_process("auth_dns.app", tmp, auth_http, auth_env)
        wait_http(f"{auth_url}/health", auth_proc)
        auth_restarted = get_json(f"{auth_url}/state")
        check("restarted authority restores actual retired phase", auth_restarted["phase"] == "retired")
        check("restarted authority restores original first-effective time",
              auth_restarted["first_effective"]["retired"] == first_retired)
        post_json(f"{admin_url}/api/reconcile", {})
        auth_udp_after_restart = post_json(f"{client_url}/api/probe", {"force": "both"})
        check("UDP validation succeeds after authority restart", auth_udp_after_restart["ok"], auth_udp_after_restart.get("error", ""))

        section("E2E: late delay makes safe retirement impossible; hold current phase")
        hold_started = post_json(f"{admin_url}/api/rollover/start", {
            "dnskey_ttl": 4, "a_ttl": 4, "udp_cap": 512, "retire_seconds": 30,
        })
        check("deadline-hold scenario starts feasibly", hold_started.get("ok"))
        held = post_json(f"{admin_url}/api/clock/advance", {"seconds": 40})
        auth_held = get_json(f"{auth_url}/state")
        check("late clock holds prepublished and does not skip into unsafe swap/retire",
              auth_held["phase"] == "prepublished" and held["assessment"]["action"] == "hold_deadline",
              held.get("assessment", {}).get("hold_reason"))

        print(f"\nLogs and persistent volumes retained at: {tmp}")
        print("Files:", "\n  ".join(str(p) for p in tmp.iterdir()))
        return tmp
    finally:
        # Leave processes up if an assertion unexpectedly raises? The script exits
        # and temp logs are useful; always clean child processes.
        stop_process(admin_proc)
        stop_process(client_proc)
        stop_process(auth_proc)


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode in ("unit", "all"):
        unit_tests()
    if mode in ("e2e", "all"):
        e2e_tests()
    failed = [r for r in results if r[0] == FAIL]
    section(f"SELFTEST SUMMARY: {len(results) - len(failed)} passed, {len(failed)} failed")
    for status, name, detail in results:
        if status == FAIL:
            print(f"FAIL: {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
