from __future__ import annotations

import socket
import threading
from typing import Any

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype

from shared.config import (
    DEFAULT_A_TTL,
    DEFAULT_DNSKEY_TTL,
    DEFAULT_UDP_CAP,
    OWNER,
    PHASE_ORIGINAL,
    ZONE,
)
from shared.hosts import is_in_zone, parse_host_name
from shared.zone_builder import build_phase_bundle


class AuthoritativeUdpServer:
    def __init__(
        self,
        state: Any,
        host: str = "0.0.0.0",
        port: int = 5353,
        host_state: Any = None,
    ) -> None:
        self.state = state
        self.host_state = host_state
        self.host = host
        self.requested_port = port
        self.sock: socket.socket | None = None
        self.port: int | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()

    def start(self) -> int:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((self.host, self.requested_port))
        self.sock.settimeout(0.25)
        self.port = int(self.sock.getsockname()[1])
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="auth-udp", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._stop.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)

    def _serve(self) -> None:
        assert self.sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            threading.Thread(
                target=self._safe_handle, args=(data, addr), name="auth-query", daemon=True
            ).start()

    def _safe_handle(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            wire = self.handle_datagram(data)
            if wire is not None and self.sock is not None:
                self.sock.sendto(wire, addr)
        except Exception as exc:
            # A bad query must not terminate the authoritative process.
            print(f"[auth-udp] handle error from {addr}: {type(exc).__name__}: {exc}")

    def current_bundle(self) -> tuple[Any, dict[str, Any], int, int]:
        with self.state.lock:
            s = self.state.snapshot()
        phase = s["phase"]
        plan = s.get("plan") or {}
        dnskey_ttl = int(plan.get("dnskey_ttl", DEFAULT_DNSKEY_TTL))
        a_ttl = int(plan.get("a_ttl", DEFAULT_A_TTL))
        sign_time = int(s["first_effective"].get(phase, s["now"]))
        keys = s["keys"]
        if phase != PHASE_ORIGINAL and not keys.get("zsk_new"):
            # Defensive migration; normal /rollover/start creates this key.
            from shared.config import ZSK_FLAGS
            from shared.dnssec import generate_key

            with self.state.lock:
                if not self.state.state["keys"].get("zsk_new"):
                    self.state.state["keys"]["zsk_new"] = generate_key(ZSK_FLAGS)
                    self.state.save()
                keys = self.state.snapshot()["keys"]
        bundle = build_phase_bundle(
            phase,
            dnskey_ttl=dnskey_ttl,
            a_ttl=a_ttl,
            keys=keys,
            sign_time=sign_time,
        )
        cap = int(plan.get("udp_cap", DEFAULT_UDP_CAP))
        return bundle, s, cap, sign_time

    def _handle_host_plane(
        self, query: dns.message.Message, qname: dns.name.Name, qtype: int
    ) -> dns.message.Message | None:
        """Answer pc#### host-plane queries with signed A / NSEC responses.

        Returns None when the query is not part of the host plane so the
        rollover-demo handler can take over.
        """
        if self.host_state is None:
            return None
        if not is_in_zone(qname):
            return None
        view = self.host_state.current_view()
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        response.opt = None

        host_index = parse_host_name(qname)
        if host_index is not None and view.is_enabled_name(qname):
            # Enabled pc#### name. A queries get the signed sample A; other
            # qtypes get a signed NODATA backed by the host's NSEC record.
            if qtype == dns.rdatatype.A:
                response.answer.append(view.a_rrset(qname))
                response.answer.append(view.a_rrsig(qname))
                return response
            response.set_rcode(dns.rcode.NOERROR)
            response.authority.append(view.soa_rrset)
            response.authority.append(view.soa_rrsig)
            response.authority.append(view.nsec_rrset(qname))
            response.authority.append(view.nsec_rrsig(qname))
            return response

        # In-zone but non-existent name: NXDOMAIN with signed SOA and at most
        # two signed NSEC records proving qname and wildcard absence.
        response.set_rcode(dns.rcode.NXDOMAIN)
        proof = view.nsec_proof(qname)
        if proof:
            response.authority.append(view.soa_rrset)
            response.authority.append(view.soa_rrsig)
            for nsec_rrset, nsec_sig in proof:
                response.authority.append(nsec_rrset)
                response.authority.append(nsec_sig)
        return response

    def handle_datagram(self, data: bytes) -> bytes | None:
        query = dns.message.from_wire(data)
        if not query.question:
            return None
        question = query.question[0]
        qname = question.name
        qtype = int(question.rdtype)

        # Host-plane (pc#### publish/NSEC) queries take precedence for in-zone
        # single-label names. The apex and the rollover demo's fixed www owner
        # stay on the rollover handler.
        host_response = None
        if qname != ZONE and qname != OWNER and qname.is_subdomain(ZONE) and len(qname.relativize(ZONE).labels) == 1:
            host_response = self._handle_host_plane(query, qname, qtype)
        if host_response is not None:
            return host_response.to_wire()

        bundle, state_snapshot, cap, _ = self.current_bundle()
        response = dns.message.make_response(query)
        response.flags |= dns.flags.AA
        response.opt = None

        qname_matches_zone = qname == ZONE or qname.is_subdomain(ZONE)
        if qtype == dns.rdatatype.DNSKEY and qname == ZONE:
            response.answer.append(bundle.dnskey_rrset)
            response.answer.append(bundle.dnskey_rrsig_rrset)
        elif qtype == dns.rdatatype.A and qname == OWNER:
            response.answer.append(bundle.a_rrset)
            response.answer.append(bundle.a_rrsig_rrset)
        elif qname_matches_zone:
            # Explicit NODATA for known names/qtypes we do not model; NXDOMAIN
            # for other names would require an SOA, which this demo omits.
            pass
        else:
            response.set_rcode(dns.rcode.NXDOMAIN)

        wire = response.to_wire()
        if len(wire) > cap:
            # Feasibility checks should make this unreachable. Never knowingly
            # send an answer outside the operator's complete-UDP cap.
            response.answer.clear()
            response.flags |= dns.flags.TC
            wire = response.to_wire()
        return wire
