from __future__ import annotations

import base64
import socket
import time
from typing import Any, Iterable

import dns.dnssec
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import requests

from shared.config import (
    AUTH_HTTP_URL,
    DNS_PORT,
    DNS_SERVER,
    OWNER,
    ZONE,
)
from shared.dnssec import key_tag, trust_anchor_rdata, verify_rrsig

from .cache import ClientCache


class UdpDnsClient:
    def __init__(self, server: str = DNS_SERVER, port: int = DNS_PORT, timeout: float = 3.0):
        self.server = server
        self.port = int(port)
        self.timeout = timeout

    def query(self, qname: str, qtype: str) -> tuple[bytes, dns.message.Message, float]:
        query = dns.message.make_query(qname, dns.rdatatype.from_text(qtype), use_edns=False)
        wire = query.to_wire()
        started = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(wire, (self.server, self.port))
            data, _addr = sock.recvfrom(65535)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        message = dns.message.from_wire(data)
        if message.flags & dns.flags.TC:
            raise RuntimeError("DNS response was truncated (TC); UDP cap/limit violated")
        if message.rcode() != dns.rcode.NOERROR:
            raise RuntimeError(f"DNS rcode={dns.rcode.to_text(message.rcode())}")
        return data, message, elapsed_ms


def first_rrset(message: dns.message.Message, rdtype: int, covered: int | None = None) -> Any:
    for rrset in message.answer:
        if int(rrset.rdtype) != int(rdtype):
            continue
        if covered is not None and int(rdtype) == dns.rdatatype.RRSIG:
            if not any(int(r.type_covered) == int(covered) for r in rrset):
                continue
        return rrset
    return None


def all_rdata(message: dns.message.Message, rdtype: int) -> list[Any]:
    out: list[Any] = []
    for rrset in message.answer:
        if int(rrset.rdtype) == int(rdtype):
            out.extend(list(rrset))
    return out


class ProbeService:
    def __init__(
        self,
        cache: ClientCache | None = None,
        dns_client: UdpDnsClient | None = None,
        auth_url: str = AUTH_HTTP_URL,
    ) -> None:
        self.cache = cache or ClientCache()
        self.dns = dns_client or UdpDnsClient()
        self.auth_url = auth_url.rstrip("/")

    def auth_state(self) -> dict[str, Any]:
        response = requests.get(f"{self.auth_url}/state", timeout=2.5)
        response.raise_for_status()
        return response.json()

    def auth_advance(self, seconds: int) -> dict[str, Any]:
        response = requests.post(
            f"{self.auth_url}/clock/advance", json={"seconds": int(seconds)}, timeout=2.5
        )
        response.raise_for_status()
        return response.json()

    def current_drill_now(self) -> int:
        return int(self.auth_state()["now"])

    def fetch_bucket(self, kind: str, now: int) -> dict[str, Any]:
        if kind == "dnskey":
            qname, qtype = ZONE.to_text(), "DNSKEY"
        elif kind == "a":
            qname, qtype = OWNER.to_text(), "A"
        else:
            raise ValueError(kind)

        raw, message, elapsed_ms = self.dns.query(qname, qtype)
        ttl = min((int(rrset.ttl) for rrset in message.answer), default=0)
        entry = {
            "kind": kind,
            "qname": qname,
            "qtype": qtype,
            "fetched_at": int(now),
            "ttl": int(ttl),
            "expires_at": int(now) + int(ttl),
            "wire_size": len(raw),
            "elapsed_ms": round(elapsed_ms, 2),
            "wire_b64": base64.b64encode(raw).decode("ascii"),
        }
        self.cache.put(kind, entry)
        return entry

    def get_bucket(
        self, kind: str, now: int, force: bool = False
    ) -> tuple[dict[str, Any], str]:
        cached = self.cache.get(kind)
        if not force and cached and int(now) < int(cached["expires_at"]):
            return cached, "cache"
        return self.fetch_bucket(kind, now), "udp"

    def probe(
        self,
        now: int | None = None,
        force: str | Iterable[str] | None = None,
    ) -> dict[str, Any]:
        auth = self.auth_state()
        if now is None:
            now = int(auth["now"])
        force_set = self._force_set(force)

        dnskey_entry, dnskey_source = self.get_bucket(
            "dnskey", now, force=("dnskey" in force_set or "both" in force_set)
        )
        a_entry, a_source = self.get_bucket(
            "a", now, force=("a" in force_set or "both" in force_set)
        )

        verification = self.verify_combination(dnskey_entry, a_entry, now)
        plan = auth.get("plan") or {}
        cap = int(plan.get("udp_cap", 512))
        sizes = {
            "dnskey": int(dnskey_entry["wire_size"]),
            "a": int(a_entry["wire_size"]),
        }
        size_ok = all(size <= cap for size in sizes.values())

        result = {
            "ok": bool(verification["ok"] and size_ok),
            "drill_now": int(now),
            "auth_phase": auth.get("phase"),
            "udp_cap": cap,
            "sources": {"dnskey": dnskey_source, "a": a_source},
            "cache": {
                "dnskey": self._public_cache_info(dnskey_entry, now, dnskey_source),
                "a": self._public_cache_info(a_entry, now, a_source),
            },
            "wire_sizes": sizes,
            "size_ok": size_ok,
            "verification": verification,
        }
        return result

    @staticmethod
    def _force_set(force: str | Iterable[str] | None) -> set[str]:
        if not force:
            return set()
        if isinstance(force, str):
            return {part.strip().lower() for part in force.split(",") if part.strip()}
        return {str(part).lower() for part in force}

    @staticmethod
    def _public_cache_info(entry: dict[str, Any], now: int, source: str) -> dict[str, Any]:
        return {
            "source": source,
            "fetched_at": entry["fetched_at"],
            "ttl": entry["ttl"],
            "expires_at": entry["expires_at"],
            "remaining": int(entry["expires_at"]) - int(now),
            "wire_size": entry["wire_size"],
            "elapsed_ms": entry.get("elapsed_ms"),
        }

    @staticmethod
    def verify_combination(
        dnskey_entry: dict[str, Any], a_entry: dict[str, Any], now: int
    ) -> dict[str, Any]:
        dnskey_wire = base64.b64decode(dnskey_entry["wire_b64"])
        a_wire = base64.b64decode(a_entry["wire_b64"])
        dmsg = dns.message.from_wire(dnskey_wire)
        amsg = dns.message.from_wire(a_wire)

        dnskey_rrset = first_rrset(dmsg, dns.rdatatype.DNSKEY)
        dnskey_rrsig_rrset = first_rrset(
            dmsg, dns.rdatatype.RRSIG, covered=dns.rdatatype.DNSKEY
        )
        a_rrset = first_rrset(amsg, dns.rdatatype.A)
        a_rrsig_rrset = first_rrset(amsg, dns.rdatatype.RRSIG, covered=dns.rdatatype.A)

        checks: list[dict[str, Any]] = []
        if dnskey_rrset is None or dnskey_rrsig_rrset is None:
            return {
                "ok": False,
                "checks": [{"name": "DNSKEY/RRSIG parse", "ok": False, "detail": "缺少记录"}],
            }
        if a_rrset is None or a_rrsig_rrset is None:
            return {
                "ok": False,
                "checks": [{"name": "A/RRSIG parse", "ok": False, "detail": "缺少记录"}],
            }

        ta_rdata = trust_anchor_rdata()
        ta_tag = key_tag(ta_rdata)
        anchor_present = any(bytes(r.key) == bytes(ta_rdata.key) for r in dnskey_rrset)
        checks.append(
            {
                "name": "固定 KSK 信任锚在 DNSKEY RRset 中",
                "ok": anchor_present,
                "detail": f"key_tag={ta_tag}",
            }
        )

        dnskey_ok = False
        for sig in dnskey_rrsig_rrset:
            if int(sig.key_tag) != ta_tag:
                continue
            ok, detail = verify_rrsig(dnskey_rrset, sig, ta_rdata, now)
            checks.append(
                {"name": "用信任锚验证 DNSKEY RRset", "ok": ok, "detail": detail, "key_tag": sig.key_tag}
            )
            dnskey_ok = dnskey_ok or ok

        key_by_tag: dict[int, list[Any]] = {}
        for rdata in dnskey_rrset:
            key_by_tag.setdefault(key_tag(rdata), []).append(rdata)

        a_ok = False
        for sig in a_rrsig_rrset:
            candidates = key_by_tag.get(int(sig.key_tag), [])
            if not candidates:
                checks.append(
                    {
                        "name": "用 DNSKEY 验证 A/RRSIG",
                        "ok": False,
                        "detail": f"缓存 DNSKEY 中没有 key_tag={sig.key_tag}",
                        "key_tag": sig.key_tag,
                    }
                )
                continue
            for dnskey_rdata in candidates:
                ok, detail = verify_rrsig(a_rrset, sig, dnskey_rdata, now)
                checks.append(
                    {
                        "name": "用缓存 DNSKEY 验证 A/RRSIG",
                        "ok": ok,
                        "detail": detail,
                        "key_tag": sig.key_tag,
                    }
                )
                a_ok = a_ok or ok

        # Also exercise dnspython's native validator. The fixed-anchor and
        # canonical checks above are what pin trust to the known KSK; this
        # cross-check catches wire/canonicalization discrepancies.
        native_dnskey_ok = False
        try:
            dns.dnssec.validate(
                dnskey_rrset,
                dnskey_rrsig_rrset,
                {ZONE: dnskey_rrset},
                now=float(now),
            )
            native_dnskey_ok = True
            checks.append({"name": "dnspython 原生验证 DNSKEY", "ok": True, "detail": "dns.dnssec.validate passed"})
        except Exception as exc:
            checks.append({"name": "dnspython 原生验证 DNSKEY", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})

        native_a_ok = False
        try:
            dns.dnssec.validate(
                a_rrset,
                a_rrsig_rrset,
                {ZONE: dnskey_rrset},
                now=float(now),
            )
            native_a_ok = True
            checks.append({"name": "dnspython 原生验证 A/RRSIG", "ok": True, "detail": "dns.dnssec.validate passed"})
        except Exception as exc:
            checks.append({"name": "dnspython 原生验证 A/RRSIG", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})

        addresses = sorted(r.address for r in a_rrset)
        overall_ok = bool(
            anchor_present and dnskey_ok and a_ok and native_dnskey_ok and native_a_ok
        )
        return {
            "ok": overall_ok,
            "dnskey_ok": dnskey_ok,
            "a_ok": a_ok,
            "native_dnskey_ok": native_dnskey_ok,
            "native_a_ok": native_a_ok,
            "address_count": len(addresses),
            "addresses": addresses,
            "dnskey_tags": sorted(key_by_tag.keys()),
            "checks": checks,
        }
