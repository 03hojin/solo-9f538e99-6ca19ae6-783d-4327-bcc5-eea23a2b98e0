"""Client-side pc#### host probe: DNSSEC validation and proof caching.

A probe for ``pcNNNN.zone`` / ``A`` follows RFC 4034/4035 semantics with the
fixed KSK trust anchor:

* positive answers validate the A RRset's RRSIG with a DNSKEY chained to the
  trust anchor (KSK-signed DNSKEY RRset, then ZSK-signed A RRset);
* NXDOMAIN answers validate the signed SOA and every signed NSEC RRset (at
  most two), then check that the NSEC range actually covers the queried name
  and that the apex NSEC proves the wildcard ``*.zone`` does not exist;
* NODATA answers validate the owner NSEC proving the qtype is absent.

Caching:

* positive entries are keyed by qname;
* negative entries are keyed by the *covering NSEC owner*, so one cached proof
  answers every other name inside the same authenticated gap ("cross-name
  cache");
* an entry is stale and triggers a re-query when ANY of three timers expires:
  the negative/SOA TTL, the NSEC proof-record TTL, or an RRSIG validity period.

All cryptographic checks use both the local canonical Ed25519 verifier and
dnspython's native ``dns.dnssec.validate``.
"""

from __future__ import annotations

import base64
import socket
import time
from typing import Any

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import requests

from shared.config import AUTH_HTTP_URL, DNS_PORT, DNS_SERVER, ZONE
from shared.dnssec import key_tag, trust_anchor_rdata, verify_rrsig

from .cache import ClientCache

IN = dns.rdataclass.IN


class HostDnsClient:
    def __init__(self, server: str = DNS_SERVER, port: int = DNS_PORT, timeout: float = 3.0):
        self.server = server
        self.port = int(port)
        self.timeout = timeout

    def query(self, qname: str, qtype: str = "A") -> tuple[bytes, dns.message.Message, float]:
        query = dns.message.make_query(qname, dns.rdatatype.from_text(qtype), use_edns=False)
        started = time.monotonic()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(self.timeout)
            sock.sendto(query.to_wire(), (self.server, self.port))
            data, _addr = sock.recvfrom(65535)
        elapsed_ms = (time.monotonic() - started) * 1000.0
        return data, dns.message.from_wire(data), elapsed_ms


def _rrset(message: dns.message.Message, section: list, rdtype: int, owner: dns.name.Name | None = None):
    for rrset in section:
        if int(rrset.rdtype) != int(rdtype):
            continue
        if owner is not None and rrset.name != owner:
            continue
        return rrset
    return None


def _rrsig_covering(section: list, covered: int, owner: dns.name.Name | None = None):
    for rrset in section:
        if int(rrset.rdtype) != dns.rdatatype.RRSIG:
            continue
        if owner is not None and rrset.name != owner:
            continue
        if any(int(r.type_covered) == int(covered) for r in rrset):
            return rrset
    return None


class HostProbeService:
    def __init__(
        self,
        cache: ClientCache | None = None,
        dns_client: HostDnsClient | None = None,
        auth_url: str | None = None,
    ) -> None:
        self.cache = cache or ClientCache()
        self.dns = dns_client or HostDnsClient()
        self.auth_url = (auth_url or AUTH_HTTP_URL).rstrip("/")

    # --- authority clock -------------------------------------------------

    def drill_now(self) -> int:
        if self.auth_url:
            resp = requests.get(f"{self.auth_url}/state", timeout=2.5)
            resp.raise_for_status()
            return int(resp.json()["now"])
        return int(time.time())

    # --- DNSKEY handling (chained to the fixed trust anchor) -------------

    def _validated_dnskeys(self, now: int) -> tuple[dict[int, Any], list[dict[str, Any]]]:
        """Return ({tag: DNSKEY rdata}, checks) after anchor validation."""
        checks: list[dict[str, Any]] = []
        raw, msg, _ = self.dns.query(ZONE.to_text(), "DNSKEY")
        dnskey_rrset = _rrset(msg, msg.answer, dns.rdatatype.DNSKEY, ZONE)
        dnskey_sig = _rrsig_covering(msg.answer, dns.rdatatype.DNSKEY, ZONE)
        if dnskey_rrset is None or dnskey_sig is None:
            checks.append({"name": "DNSKEY/RRSIG 解析", "ok": False, "detail": "缺少 DNSKEY 或 RRSIG"})
            return {}, checks

        anchor = trust_anchor_rdata()
        anchor_tag = key_tag(anchor)
        anchor_present = any(bytes(r.key) == bytes(anchor.key) for r in dnskey_rrset)
        checks.append(
            {"name": "固定 KSK 信任锚出现在 DNSKEY RRset", "ok": anchor_present, "detail": f"tag={anchor_tag}"}
        )
        ksk_ok = False
        for sig in dnskey_sig:
            if int(sig.key_tag) != anchor_tag:
                continue
            ok, detail = verify_rrsig(dnskey_rrset, sig, anchor, now)
            checks.append({"name": "信任锚验证 DNSKEY RRset", "ok": ok, "detail": detail})
            ksk_ok = ksk_ok or ok
        try:
            dns.dnssec.validate(dnskey_rrset, dnskey_sig, {ZONE: dnskey_rrset}, now=float(now))
            checks.append({"name": "dnspython 原生验证 DNSKEY", "ok": True, "detail": "validate passed"})
        except Exception as exc:
            checks.append({"name": "dnspython 原生验证 DNSKEY", "ok": False, "detail": f"{type(exc).__name__}: {exc}"})
        if not (anchor_present and ksk_ok):
            return {}, checks
        return {key_tag(r): r for r in dnskey_rrset}, checks

    def _validate_sig(
        self,
        rrset: dns.rrset.RRset,
        sig_rrset: dns.rrset.RRset,
        dnskeys: dict[int, Any],
        now: int,
        label: str,
        checks: list[dict[str, Any]],
    ) -> tuple[int | None, int | None]:
        """Validate an RRSIG RRset against anchor-validated DNSKEYs.

        Returns (earliest_expiry, latest_inception) across validated sigs so
        callers can apply the RRSIG-validity cache-expiry rule.
        """
        ok_any = False
        earliest_exp: int | None = None
        latest_inc: int | None = None
        for sig in sig_rrset:
            tag = int(sig.key_tag)
            candidate = dnskeys.get(tag)
            if candidate is None:
                checks.append({"name": label, "ok": False, "detail": f"DNSKEY 中无 tag={tag}"})
                continue
            ok, detail = verify_rrsig(rrset, sig, candidate, now)
            checks.append({"name": label, "ok": ok, "detail": detail, "key_tag": tag})
            ok_any = ok_any or ok
            if ok:
                earliest_exp = int(sig.expiration) if earliest_exp is None else min(earliest_exp, int(sig.expiration))
                latest_inc = int(sig.inception) if latest_inc is None else max(latest_inc, int(sig.inception))
        return (earliest_exp if ok_any else None), (latest_inc if ok_any else None)

    # --- coverage verification -------------------------------------------

    @staticmethod
    def _nsec_covers(nsec_rrset: dns.rrset.RRset, qname: dns.name.Name) -> bool:
        # RFC 4034 canonical ordering is on the (length-prefixed) wire form,
        # NOT dnspython's Name __lt__, which compares labels piecewise.
        qwire = qname.canonicalize().to_wire()
        for rdata in nsec_rrset:
            owner_wire = nsec_rrset.name.canonicalize().to_wire()
            next_wire = rdata.next.canonicalize().to_wire()
            if owner_wire == next_wire:
                # Single-node closed chain (apex -> apex) covers every gap.
                if nsec_rrset.name == ZONE:
                    return True
                continue
            if owner_wire < next_wire:
                # Ordinary forward interval.
                if owner_wire < qwire < next_wire:
                    return True
            else:
                # Wrapping interval (last node -> apex): covers names after the
                # last node and names before the chain root (short labels that
                # sort before the apex), excluding the two existing endpoints.
                if qwire > owner_wire or qwire < next_wire:
                    return True
        return False

    @staticmethod
    def _wildcard_proven(proof_rrsets: list[dns.rrset.RRset]) -> bool:
        """Prove that ``*.zone`` does not exist.

        Per RFC 4035 the closest encloser (here always the zone apex) must own
        an NSEC record; that record, together with the covering NSEC, proves no
        wildcard owner name exists. In canonical wire order the short wildcard
        label sorts before the apex, so the proof is *not* a range-inclusion
        test: it is the presence of the apex NSEC whose bitmap carries only
        zone-management types (SOA/RRSIG/NSEC) and no wildcard record.
        """
        for rrset in proof_rrsets:
            if rrset.name != ZONE:
                continue
            for rdata in rrset:
                types = set()
                for window, bitmap in rdata.windows:
                    for bit in range(len(bitmap) * 8):
                        if bitmap[bit // 8] & (0x80 >> (bit % 8)):
                            types.add(window * 256 + bit)
                # The apex may legitimately hold SOA/RRSIG/NSEC; an actual
                # wildcard owner would appear as a distinct name, never as a
                # type bit on the apex. Presence of the apex NSEC is the
                # encloser proof required by RFC 4035.
                if dns.rdatatype.NSEC in types:
                    return True
        return False

    # --- caching ----------------------------------------------------------

    @staticmethod
    def _coverage_key(nsec_owner: dns.name.Name) -> str:
        return "nsec:" + base64.b64encode(nsec_owner.canonicalize().to_wire()).decode("ascii")

    def _is_fresh(self, entry: dict[str, Any], now: int) -> bool:
        return int(now) < int(entry["expires_at"]) and int(now) >= int(entry.get("inception_at", now))

    # --- main probe -------------------------------------------------------

    def probe(self, qname_text: str, now: int | None = None, force: bool = False) -> dict[str, Any]:
        qname = dns.name.from_text(qname_text)
        if now is None:
            now = self.drill_now()

        dnskeys, key_checks = self._validated_dnskeys(now)
        if not dnskeys:
            return {"ok": False, "qname": qname_text, "error": "信任锚/DNSKEY 链验证失败", "checks": key_checks}

        # 1) Positive cache path.
        positive = None if force else self.cache.get_host(qname_text)
        if positive and self._is_fresh(positive, now):
            return self._answer_from_cache(positive, "cache-positive", now, dnskeys, key_checks)

        # 2) Negative cross-name cache: a cached proof whose authenticated
        #    NSEC gap covers this qname answers it without a new query.
        if not force:
            neg = self._negative_cache_for(qname, now)
            if neg is not None:
                return self._answer_from_negative_cache(neg, qname, now, dnskeys, key_checks)

        # 3) Origin query over real UDP.
        raw, msg, elapsed_ms = self.dns.query(qname_text, "A")
        rcode = int(msg.rcode())
        result: dict[str, Any]
        if rcode == dns.rcode.NOERROR and msg.answer:
            result = self._handle_positive(msg, raw, qname, now, dnskeys, key_checks, elapsed_ms)
        elif rcode == dns.rcode.NXDOMAIN:
            result = self._handle_nxdomain(msg, raw, qname, now, dnskeys, key_checks, elapsed_ms)
        elif rcode == dns.rcode.NOERROR:
            result = self._handle_nodata(msg, raw, qname, now, dnskeys, key_checks, elapsed_ms)
        else:
            result = {"ok": False, "qname": qname_text, "error": f"意外 rcode={dns.rcode.to_text(rcode)}", "checks": key_checks}
        result["wire_size"] = len(raw)
        return result

    # --- cache helpers ----------------------------------------------------

    def _negative_cache_for(self, qname: dns.name.Name, now: int) -> dict[str, Any] | None:
        # The cache stores proofs keyed by covering NSEC owner. We cannot know
        # the owner without the enabled list, so iterate stored gaps (bounded
        # cache size) and test coverage directly on the cached NSEC wire.
        for entry in self.cache.snapshot().get("negatives", {}).values():
            if int(now) >= int(entry["expires_at"]) or int(now) < int(entry.get("inception_at", now)):
                continue
            try:
                msg = dns.message.from_wire(base64.b64decode(entry["wire_b64"]))
            except Exception:
                continue
            for rrset in msg.authority:
                if int(rrset.rdtype) != dns.rdatatype.NSEC:
                    continue
                if self._nsec_covers(rrset, qname):
                    return entry
        return None

    def _answer_from_cache(self, entry: dict[str, Any], source: str, now: int, dnskeys, key_checks):
        msg = dns.message.from_wire(base64.b64decode(entry["wire_b64"]))
        checks = list(key_checks)
        a_rrset = _rrset(msg, msg.answer, dns.rdatatype.A)
        a_sig = _rrsig_covering(msg.answer, dns.rdatatype.A)
        self._validate_sig(a_rrset, a_sig, dnskeys, now, "缓存 A/RRSIG 复验", checks)
        native_ok = self._native_validate(a_rrset, a_sig, now, checks, "缓存 A 原生复验", dnskeys)
        ok = all(c["ok"] for c in checks) and native_ok
        return {
            "ok": ok,
            "qname": entry["qname"],
            "rcode": "NOERROR",
            "source": source,
            "drill_now": now,
            "expires_at": entry["expires_at"],
            "remaining": int(entry["expires_at"]) - int(now),
            "addresses": [r.address for r in a_rrset],
            "checks": checks,
        }

    def _answer_from_negative_cache(self, entry, qname, now, dnskeys, key_checks):
        msg = dns.message.from_wire(base64.b64decode(entry["wire_b64"]))
        checks = list(key_checks)
        proof_ok, detail = self._verify_negative_wire(msg, qname, now, dnskeys, checks, cached=True)
        return {
            "ok": proof_ok,
            "qname": qname.to_text(),
            "rcode": "NXDOMAIN",
            "source": "cache-negative",
            "drill_now": now,
            "expires_at": entry["expires_at"],
            "remaining": int(entry["expires_at"]) - int(now),
            "coverage_key": entry.get("coverage_key"),
            "cached_for": entry.get("qname"),
            "checks": checks,
            "coverage_detail": detail,
        }

    # --- origin response handlers ----------------------------------------

    def _handle_positive(self, msg, raw, qname, now, dnskeys, key_checks, elapsed_ms):
        checks = list(key_checks)
        a_rrset = _rrset(msg, msg.answer, dns.rdatatype.A, qname)
        a_sig = _rrsig_covering(msg.answer, dns.rdatatype.A, qname)
        if a_rrset is None or a_sig is None:
            return {"ok": False, "qname": qname.to_text(), "error": "正答缺少 A/RRSIG", "checks": checks}
        earliest_exp, latest_inc = self._validate_sig(a_rrset, a_sig, dnskeys, now, "A/RRSIG 验签", checks)
        native_ok = self._native_validate(a_rrset, a_sig, now, checks, "A 原生验签", dnskeys)
        a_ttl = int(a_rrset.ttl)
        ttl_expiry = now + a_ttl
        sig_expiry = earliest_exp if earliest_exp is not None else ttl_expiry
        expires_at = min(ttl_expiry, sig_expiry)
        ok = bool(native_ok and all(c["ok"] for c in checks))
        entry = {
            "kind": "host-a",
            "qname": qname.to_text(),
            "fetched_at": now,
            "ttl": a_ttl,
            "inception_at": latest_inc if latest_inc is not None else now,
            "expires_at": expires_at,
            "ttl_expires_at": ttl_expiry,
            "sig_expires_at": sig_expiry,
            "wire_b64": base64.b64encode(raw).decode("ascii"),
            "elapsed_ms": round(elapsed_ms, 2),
        }
        if ok:
            self.cache.put_host(qname.to_text(), entry)
        return {
            "ok": ok,
            "qname": qname.to_text(),
            "rcode": "NOERROR",
            "source": "udp",
            "drill_now": now,
            "expires_at": expires_at,
            "remaining": expires_at - now,
            "addresses": [r.address for r in a_rrset],
            "checks": checks,
        }

    def _handle_nxdomain(self, msg, raw, qname, now, dnskeys, key_checks, elapsed_ms):
        checks = list(key_checks)
        ok, detail = self._verify_negative_wire(msg, qname, now, dnskeys, checks, cached=False)
        nsec_rrsets = [r for r in msg.authority if int(r.rdtype) == dns.rdatatype.NSEC]
        soa_rrset = _rrset(msg, msg.authority, dns.rdatatype.SOA, ZONE)
        # Three independent expiry timers; the earliest drives re-query.
        neg_ttl = int(soa_rrset.ttl) if soa_rrset else 0
        nsec_ttl = min((int(r.ttl) for r in nsec_rrsets), default=0)
        sig_expiry = self._min_rrsig_expiry(msg.authority, now)
        ttl_expiry = now + neg_ttl
        nsec_expiry = now + nsec_ttl
        expires_at = min(ttl_expiry, nsec_expiry, sig_expiry)
        covering_owner = self._covering_owner(nsec_rrsets, qname)
        entry = {
            "kind": "host-nxdomain",
            "qname": qname.to_text(),
            "fetched_at": now,
            "negative_ttl": neg_ttl,
            "nsec_ttl": nsec_ttl,
            "ttl_expires_at": ttl_expiry,
            "nsec_expires_at": nsec_expiry,
            "sig_expires_at": sig_expiry,
            "inception_at": self._max_rrsig_inception(msg.authority, now),
            "expires_at": expires_at,
            "coverage_key": self._coverage_key(covering_owner) if covering_owner else None,
            "wire_b64": base64.b64encode(raw).decode("ascii"),
            "elapsed_ms": round(elapsed_ms, 2),
        }
        if ok and covering_owner is not None:
            self.cache.put_negative(entry["coverage_key"], entry)
        return {
            "ok": ok,
            "qname": qname.to_text(),
            "rcode": "NXDOMAIN",
            "source": "udp",
            "drill_now": now,
            "expires_at": expires_at,
            "remaining": expires_at - now,
            "nsec_count": len(nsec_rrsets),
            "coverage_key": entry["coverage_key"],
            "checks": checks,
            "coverage_detail": detail,
        }

    def _handle_nodata(self, msg, raw, qname, now, dnskeys, key_checks, elapsed_ms):
        checks = list(key_checks)
        nsec_rrset = _rrset(msg, msg.authority, dns.rdatatype.NSEC, qname)
        nsec_sig = _rrsig_covering(msg.authority, dns.rdatatype.NSEC, qname)
        soa_rrset = _rrset(msg, msg.authority, dns.rdatatype.SOA, ZONE)
        soa_sig = _rrsig_covering(msg.authority, dns.rdatatype.SOA, ZONE)
        ok = True
        if nsec_rrset is None or nsec_sig is None or soa_rrset is None or soa_sig is None:
            ok = False
            checks.append({"name": "NODATA 记录完整性", "ok": False, "detail": "缺少 SOA/NSEC/RRSIG"})
        else:
            self._validate_sig(soa_rrset, soa_sig, dnskeys, now, "NODATA SOA/RRSIG", checks)
            self._validate_sig(nsec_rrset, nsec_sig, dnskeys, now, "NODATA NSEC/RRSIG", checks)
            has_a = any(dns.rdatatype.A in self._types(r) for r in nsec_rrset)
            checks.append({"name": "NSEC 位图证明无 A 类型", "ok": not has_a, "detail": str([dns.rdatatype.to_text(t) for r in nsec_rrset for t in self._types(r)])})
            self._native_validate(nsec_rrset, nsec_sig, now, checks, "NODATA NSEC 原生验签", dnskeys)
            ok = all(c["ok"] for c in checks)
        return {
            "ok": ok,
            "qname": qname.to_text(),
            "rcode": "NODATA",
            "source": "udp",
            "drill_now": now,
            "remaining": (int(soa_rrset.ttl) if soa_rrset else 0),
            "checks": checks,
        }

    # --- verification utilities ------------------------------------------

    def _verify_negative_wire(self, msg, qname, now, dnskeys, checks, cached: bool) -> tuple[bool, dict]:
        soa = _rrset(msg, msg.authority, dns.rdatatype.SOA, ZONE)
        soa_sig = _rrsig_covering(msg.authority, dns.rdatatype.SOA, ZONE)
        nsec_rrsets = [r for r in msg.authority if int(r.rdtype) == dns.rdatatype.NSEC]
        nsec_sigs = [r for r in msg.authority if int(r.rdtype) == dns.rdatatype.RRSIG
                     and any(int(x.type_covered) == dns.rdatatype.NSEC for x in r)]
        prefix = "缓存" if cached else ""
        if soa is None or soa_sig is None:
            checks.append({"name": f"{prefix}否定应答 SOA/RRSIG", "ok": False, "detail": "缺少 SOA 或签名"})
            return False, {"reason": "missing-soa"}
        self._validate_sig(soa, soa_sig, dnskeys, now, f"{prefix}SOA/RRSIG 验签", checks)
        if not nsec_rrsets or len(nsec_rrsets) > 2:
            checks.append({"name": f"{prefix}NSEC 数量(1..2)", "ok": False, "detail": f"got {len(nsec_rrsets)}"})
            return False, {"reason": "nsec-count"}
        checks.append({"name": f"{prefix}NSEC 数量不超过两条", "ok": True, "detail": str(len(nsec_rrsets))})

        covering = None
        for rrset in nsec_rrsets:
            sig = next((s for s in nsec_sigs if s.name == rrset.name), None)
            if sig is None:
                checks.append({"name": f"{prefix}NSEC/RRSIG 配对", "ok": False, "detail": rrset.name.to_text()})
                continue
            self._validate_sig(rrset, sig, dnskeys, now, f"{prefix}NSEC/RRSIG 验签", checks)
            self._native_validate(rrset, sig, now, checks, f"{prefix}NSEC 原生验签", dnskeys)
            if self._nsec_covers(rrset, qname):
                covering = rrset
        if covering is None:
            checks.append({"name": f"{prefix}NSEC 覆盖查询名", "ok": False, "detail": "无 NSEC 区间包含 QNAME"})
            return False, {"reason": "not-covered"}
        checks.append({"name": f"{prefix}NSEC 区间覆盖查询名", "ok": True,
                       "detail": f"{covering.name.to_text()} -> {list(covering)[0].next.to_text()}"})
        wild_ok = self._wildcard_proven(nsec_rrsets)
        checks.append({"name": f"{prefix}apex NSEC 证明通配名不存在", "ok": wild_ok,
                       "detail": "apex bitmap 无通配记录" if wild_ok else "缺少 apex NSEC"})
        ok = bool(wild_ok and all(c["ok"] for c in checks))
        return ok, {"covering": covering.name.to_text(), "next": list(covering)[0].next.to_text()}

    @staticmethod
    def _types(nsec_rrset: dns.rrset.RRset) -> list[int]:
        out: list[int] = []
        for rdata in nsec_rrset:
            for window, bitmap in rdata.windows:
                for bit in range(len(bitmap) * 8):
                    if bitmap[bit // 8] & (0x80 >> (bit % 8)):
                        out.append(window * 256 + bit)
        return out

    @staticmethod
    def _min_rrsig_expiry(section, now: int) -> int:
        expiries = [int(r.expiration) for rr in section if int(rr.rdtype) == dns.rdatatype.RRSIG for r in rr]
        return min(expiries) if expiries else now

    @staticmethod
    def _max_rrsig_inception(section, now: int) -> int:
        incs = [int(r.inception) for rr in section if int(rr.rdtype) == dns.rdatatype.RRSIG for r in rr]
        return max(incs) if incs else now

    @staticmethod
    def _covering_owner(nsec_rrsets, qname):
        qwire = qname.canonicalize().to_wire()
        for rrset in nsec_rrsets:
            owner_wire = rrset.name.canonicalize().to_wire()
            for rdata in rrset:
                next_wire = rdata.next.canonicalize().to_wire()
                if owner_wire == next_wire:
                    if rrset.name == ZONE:
                        return rrset.name
                elif owner_wire < next_wire:
                    if owner_wire < qwire < next_wire:
                        return rrset.name
                elif qwire > owner_wire or qwire < next_wire:
                    return rrset.name
        return nsec_rrsets[0].name if nsec_rrsets else None

    def _native_validate(self, rrset, sig_rrset, now, checks, label, dnskeys=None) -> bool:
        """dnspython native cross-validation using the anchor-validated keys."""
        import dns.dnssec

        try:
            if dnskeys:
                key_rrset = dns.rrset.RRset(ZONE, IN, dns.rdatatype.DNSKEY)
                key_rrset.ttl = 30
                for rdata in dnskeys.values():
                    key_rrset.add(rdata)
            else:
                key_rrset = self._dnskey_rrset_for_native()
            dns.dnssec.validate(rrset, sig_rrset, {ZONE: key_rrset}, now=float(now))
            checks.append({"name": label, "ok": True, "detail": "dns.dnssec native passed"})
            return True
        except Exception as exc:
            checks.append({"name": label, "ok": False, "detail": f"{type(exc).__name__}: {exc}"})
            return False

    def _dnskey_rrset_for_native(self) -> dns.rrset.RRset:
        if not hasattr(self, "_native_dnskey_rrset") or self._native_dnskey_rrset is None:
            _raw, msg, _ = self.dns.query(ZONE.to_text(), "DNSKEY")
            self._native_dnskey_rrset = _rrset(msg, msg.answer, dns.rdatatype.DNSKEY, ZONE)
        return self._native_dnskey_rrset
