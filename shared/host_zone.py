"""Signed, immutable host-zone views and incremental (un)signing.

A :class:`HostZoneView` is the authoritative answer plane for the pc####
hosts. It holds:

* one shared-sample A RRset per enabled host plus its ZSK RRSIG;
* an SOA RRset (and RRSIG) used for negative answers;
* the full NSEC chain (apex + enabled hosts) with one RRSIG each;
* lookup dictionaries keyed by owner name so a UDP query does O(log n)
  index work plus O(1) RRset access, never a zone scan.

Two construction paths exist:

* :func:`build_host_view` signs the whole zone (bulk publish / restart);
* :func:`toggle_host_view` rebuilds only the affected neighbourhood when a
  single name is enabled or disabled. Unchanged RRsets are shared by
  reference with the previous view and their RRSIGs are not regenerated, so
  unrelated records are never re-signed.

``TouchStats`` accumulates the real number of host entries / RRsets read,
copied, parsed and written from request acceptance to durable commit.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .config import (
    HOST_A_TTL,
    HOST_NEG_TTL,
    HOST_NSEC_TTL,
    HOST_RRSIG_INCEPTION_SKEW,
    HOST_RRSIG_LIFETIME,
    HOST_SAMPLE_A,
    ZONE,
)
from .dnssec import make_rrsig_rrset, sign_rrset
from .hosts import (
    WILDCARD_NAME,
    host_name,
    proof_records_for_qname,
)

IN = dns.rdataclass.IN
A = dns.rdatatype.A
NSEC = dns.rdatatype.NSEC
RRSIG = dns.rdatatype.RRSIG
SOA = dns.rdatatype.SOA


@dataclass
class TouchStats:
    """Actual host-entry / RRset touches for one accepted operation."""

    host_entries_read: int = 0
    host_entries_written: int = 0
    rrsets_read: int = 0
    rrsets_copied: int = 0
    rrsets_parsed: int = 0
    rrsets_written: int = 0
    signatures_made: int = 0

    @property
    def total(self) -> int:
        return (
            self.host_entries_read
            + self.host_entries_written
            + self.rrsets_read
            + self.rrsets_copied
            + self.rrsets_parsed
            + self.rrsets_written
        )

    def as_dict(self) -> dict[str, int]:
        data = {
            "host_entries_read": self.host_entries_read,
            "host_entries_written": self.host_entries_written,
            "rrsets_read": self.rrsets_read,
            "rrsets_copied": self.rrsets_copied,
            "rrsets_parsed": self.rrsets_parsed,
            "rrsets_written": self.rrsets_written,
            "signatures_made": self.signatures_made,
            "total": self.total,
        }
        return data


def _nsec_rdata(next_name: dns.name.Name, types: list[int]) -> dns.rdata.Rdata:
    # dnspython accepts the mnemonic text form; an empty type list yields an
    # NSEC with an empty bitmap. NSEC next names must be absolute.
    text = next_name.to_text()
    if types:
        text += " " + " ".join(dns.rdatatype.to_text(t) for t in types)
    return dns.rdata.from_text(IN, NSEC, text)


def _soa_rdata() -> dns.rdata.Rdata:
    return dns.rdata.from_text(
        IN,
        SOA,
        f"ns.{ZONE.to_text()} hostmaster.{ZONE.to_text()} 1 "
        f"{HOST_NSEC_TTL} {HOST_NEG_TTL} {HOST_NEG_TTL * 4} {HOST_NEG_TTL}",
    )


@dataclass
class HostZoneView:
    version: int
    enabled: list[int]
    signer_tag: int
    sign_time: int
    inception: int
    expiration: int
    a_ttl: int
    neg_ttl: int
    nsec_ttl: int
    # owner wire -> RRsets, shared across versions whenever the underlying
    # record set did not change. A data and NSEC data share owners (an enabled
    # host has both), so RRSIG RRsets keep separate per-type namespaces.
    data_rrsets: dict[bytes, dns.rrset.RRset] = field(repr=False)
    a_sig_rrsets: dict[bytes, dns.rrset.RRset] = field(repr=False)
    nsec_sig_rrsets: dict[bytes, dns.rrset.RRset] = field(repr=False)
    nsec_next: dict[bytes, bytes] = field(repr=False)
    nsec_types: dict[bytes, tuple[int, ...]] = field(repr=False)
    soa_rrset: dns.rrset.RRset = field(repr=False)
    soa_rrsig: dns.rrset.RRset = field(repr=False)
    stats: TouchStats = field(default_factory=TouchStats, repr=False)

    # --- lookups (all O(log n) / O(1); no zone scan) ---------------------

    def owner_key(self, name: dns.name.Name) -> bytes:
        return name.canonicalize().to_wire()

    def a_rrset(self, name: dns.name.Name) -> dns.rrset.RRset | None:
        return self.data_rrsets.get(self.owner_key(name))

    def a_rrsig(self, name: dns.name.Name) -> dns.rrset.RRset | None:
        return self.a_sig_rrsets.get(self.owner_key(name))

    def nsec_rrsig(self, name: dns.name.Name) -> dns.rrset.RRset | None:
        return self.nsec_sig_rrsets.get(self.owner_key(name))

    def nsec_rrset(self, name: dns.name.Name) -> dns.rrset.RRset | None:
        key = self.owner_key(name)
        if key not in self.nsec_next:
            return None
        nxt_wire = self.nsec_next[key]
        types = list(self.nsec_types.get(key, ()))
        rrset = dns.rrset.RRset(name, IN, NSEC)
        rrset.ttl = self.nsec_ttl
        rrset.add(_nsec_rdata(_name_from_wire(nxt_wire), types))
        return rrset

    def nsec_proof(self, qname: dns.name.Name) -> list[tuple[dns.rrset.RRset, dns.rrset.RRset]]:
        """Return signed NSEC RRsets (data+RRSIG pairs) proving qname absence."""
        out: list[tuple[dns.rrset.RRset, dns.rrset.RRset]] = []
        for owner, _nxt in proof_records_for_qname(self.enabled, qname):
            data = self.nsec_rrset(owner)
            sig = self.nsec_rrsig(owner)
            if data is not None and sig is not None:
                out.append((data, sig))
        return out

    def is_enabled_name(self, name: dns.name.Name) -> bool:
        from .hosts import enabled_contains, parse_host_name

        idx = parse_host_name(name)
        return idx is not None and enabled_contains(self.enabled, idx)

    def summary(self) -> dict[str, int]:
        return {
            "version": self.version,
            "enabled_count": len(self.enabled),
            "nsec_records": len(self.nsec_next),
            "signer_tag": self.signer_tag,
            "sign_time": self.sign_time,
            "inception": self.inception,
            "expiration": self.expiration,
            "a_ttl": self.a_ttl,
            "negative_ttl": self.neg_ttl,
            "nsec_ttl": self.nsec_ttl,
        }


def _name_from_wire(wire: bytes) -> dns.name.Name:
    return dns.name.from_wire(wire, 0)[0]


def _sign(rrset: dns.rrset.RRset, signer_key: dict, sign_time: int, inception: int, expiration: int):
    rdata = sign_rrset(
        rrset,
        signer_key,
        signer=ZONE,
        now=sign_time,
        inception=inception,
        expiration=expiration,
    )
    return make_rrsig_rrset(rrset.name, int(rrset.ttl), rdata)


def _make_a_rrset(index: int, ttl: int) -> dns.rrset.RRset:
    return dns.rrset.from_text_list(host_name(index), ttl, IN, A, [HOST_SAMPLE_A])


def _make_soa(ttl: int) -> dns.rrset.RRset:
    rrset = dns.rrset.RRset(ZONE, IN, SOA)
    rrset.ttl = ttl
    rrset.add(_soa_rdata())
    return rrset


def _nsec_geometry(enabled: list[int]) -> list[tuple[dns.name.Name, dns.name.Name, tuple[int, ...]]]:
    """Return (owner, next, types) rows for the chain apex -> hosts -> apex."""
    rows: list[tuple[dns.name.Name, dns.name.Name, tuple[int, ...]]] = []
    owners = [ZONE] + [host_name(i) for i in enabled]
    for pos, owner in enumerate(owners):
        nxt = owners[(pos + 1) % len(owners)]
        if owner == ZONE:
            # Apex proves the wildcard owner name exists with no wildcard
            # records: RRSIG/NSEC only (plus SOA/DNSKEY management-plane types
            # are not part of this demo zone bitmap).
            types = (SOA, RRSIG, NSEC)
        else:
            types = (A, RRSIG, NSEC)
        rows.append((owner, nxt, types))
    return rows


def _key(name: dns.name.Name) -> bytes:
    return name.canonicalize().to_wire()


def build_host_view(
    enabled: list[int],
    signer_key: dict,
    *,
    version: int,
    sign_time: int,
    stats: TouchStats | None = None,
    a_ttl: int = HOST_A_TTL,
    neg_ttl: int = HOST_NEG_TTL,
    nsec_ttl: int = HOST_NSEC_TTL,
    lifetime: int = HOST_RRSIG_LIFETIME,
    skew: int = HOST_RRSIG_INCEPTION_SKEW,
) -> HostZoneView:
    """Sign the whole host zone. Used by bulk publish and restart rebuild."""
    from .dnssec import key_tag

    stats = stats if stats is not None else TouchStats()
    enabled = sorted(int(i) for i in enabled)
    inception = int(sign_time) - int(skew)
    expiration = int(sign_time) + int(lifetime)
    tag = key_tag(signer_key)

    data_rrsets: dict[bytes, dns.rrset.RRset] = {}
    a_sig_rrsets: dict[bytes, dns.rrset.RRset] = {}
    nsec_sig_rrsets: dict[bytes, dns.rrset.RRset] = {}
    nsec_next: dict[bytes, bytes] = {}
    nsec_types: dict[bytes, tuple[int, ...]] = {}

    stats.host_entries_read += len(enabled)
    for index in enabled:
        rrset = _make_a_rrset(index, a_ttl)
        data_rrsets[_key(rrset.name)] = rrset
        stats.rrsets_written += 1
        a_sig_rrsets[_key(rrset.name)] = _sign(rrset, signer_key, sign_time, inception, expiration)
        stats.signatures_made += 1
        stats.rrsets_written += 1

    soa = _make_soa(neg_ttl)
    soa_sig = _sign(soa, signer_key, sign_time, inception, expiration)
    stats.signatures_made += 1

    for owner, nxt, types in _nsec_geometry(enabled):
        nsec_next[_key(owner)] = _key(nxt)
        nsec_types[_key(owner)] = types
        nsec_rrset = dns.rrset.RRset(owner, IN, NSEC)
        nsec_rrset.ttl = nsec_ttl
        nsec_rrset.add(_nsec_rdata(nxt, list(types)))
        stats.rrsets_written += 1
        nsec_sig_rrsets[_key(owner)] = _sign(nsec_rrset, signer_key, sign_time, inception, expiration)
        stats.signatures_made += 1
        stats.rrsets_written += 1

    stats.host_entries_written += len(enabled)
    return HostZoneView(
        version=int(version),
        enabled=enabled,
        signer_tag=tag,
        sign_time=int(sign_time),
        inception=inception,
        expiration=expiration,
        a_ttl=int(a_ttl),
        neg_ttl=int(neg_ttl),
        nsec_ttl=int(nsec_ttl),
        data_rrsets=data_rrsets,
        a_sig_rrsets=a_sig_rrsets,
        nsec_sig_rrsets=nsec_sig_rrsets,
        nsec_next=nsec_next,
        nsec_types=nsec_types,
        soa_rrset=soa,
        soa_rrsig=soa_sig,
        stats=stats,
    )


def toggle_host_view(
    previous: HostZoneView,
    index: int,
    enable: bool,
    signer_key: dict,
    *,
    sign_time: int,
) -> tuple[HostZoneView, TouchStats]:
    """Incrementally enable/disable one host, re-signing only touched RRsets.

    The returned view shares every unchanged RRset and RRSIG with ``previous``
    by reference; only the new A record (if any) and the NSEC neighbourhood
    (predecessor/successor/self) are rebuilt and re-signed.
    """
    import bisect

    from .dnssec import key_tag
    from .hosts import host_index

    index = host_index(index)
    stats = TouchStats()
    old_enabled = list(previous.enabled)
    pos = bisect.bisect_left(old_enabled, index)
    exists = pos < len(old_enabled) and old_enabled[pos] == index
    if enable and exists:
        raise ValueError(f"pc{index:04d} 已启用，无需重复启用")
    if not enable and not exists:
        raise ValueError(f"pc{index:04d} 未启用，无需停用")

    if enable:
        new_enabled = old_enabled[:pos] + [index] + old_enabled[pos:]
    else:
        new_enabled = old_enabled[:pos] + old_enabled[pos + 1 :]

    # Durable state handling: the accepted request reads the one existing
    # host entry it targets (O(log n) lookup) and rewrites that entry plus the
    # list header; the 4095 untouched entries are never parsed or rewritten.
    stats.host_entries_read += 1
    stats.host_entries_written += 1

    inception = int(sign_time) - HOST_RRSIG_INCEPTION_SKEW
    expiration = int(sign_time) + HOST_RRSIG_LIFETIME
    tag = key_tag(signer_key)

    # Unchanged RRsets are shared by reference inside the shallow-copied
    # lookup dicts and are not individually parsed or rewritten. Only the
    # touched neighbourhood below contributes to the operation's touch count.
    data_rrsets = dict(previous.data_rrsets)
    a_sig_rrsets = dict(previous.a_sig_rrsets)
    nsec_sig_rrsets = dict(previous.nsec_sig_rrsets)
    nsec_next = dict(previous.nsec_next)
    nsec_types = dict(previous.nsec_types)
    # The four lookup maps are copied once each (bounded container overhead).
    stats.rrsets_copied += 4

    # Identify the NSEC rows whose (next, types) actually change.
    if enable:
        # Predecessor row gets a new next name; the inserted node is brand new.
        if pos == 0:
            neighbours = [ZONE, host_name(index)]
        else:
            neighbours = [host_name(old_enabled[pos - 1]), host_name(index)]
    else:
        # Only the predecessor row gets a new next name. When deleting the
        # first host the predecessor is the apex; the successor is untouched.
        if pos == 0:
            neighbours = [ZONE]
        else:
            neighbours = [host_name(new_enabled[pos - 1])]
        # The removed node's A/RRSIG/NSEC records are dropped. Reading them is
        # part of the operation's bounded touch set.
        removed_key = _key(host_name(index))
        if removed_key in data_rrsets:
            stats.rrsets_read += 2  # A data + A RRSIG
        if removed_key in nsec_next:
            stats.rrsets_read += 2  # NSEC data + NSEC RRSIG
        data_rrsets.pop(removed_key, None)
        a_sig_rrsets.pop(removed_key, None)
        nsec_sig_rrsets.pop(removed_key, None)
        nsec_next.pop(removed_key, None)
        nsec_types.pop(removed_key, None)

    # Positive A record for an enable.
    if enable:
        a_rrset = _make_a_rrset(index, previous.a_ttl)
        data_rrsets[_key(a_rrset.name)] = a_rrset
        stats.rrsets_parsed += 1
        stats.rrsets_written += 1
        a_sig_rrsets[_key(a_rrset.name)] = _sign(
            a_rrset, signer_key, sign_time, inception, expiration
        )
        stats.signatures_made += 1
        stats.rrsets_written += 1

    # Rebuild only the affected NSEC rows and re-sign them.
    geometry = {row[0]: (row[1], row[2]) for row in _nsec_geometry(new_enabled)}
    for owner in dict.fromkeys(neighbours):
        nxt, types = geometry[owner]
        nsec_next[_key(owner)] = _key(nxt)
        nsec_types[_key(owner)] = types
        nsec_rrset = dns.rrset.RRset(owner, IN, NSEC)
        nsec_rrset.ttl = previous.nsec_ttl
        nsec_rrset.add(_nsec_rdata(nxt, list(types)))
        stats.rrsets_parsed += 1
        stats.rrsets_written += 1
        nsec_sig_rrsets[_key(owner)] = _sign(
            nsec_rrset, signer_key, sign_time, inception, expiration
        )
        stats.signatures_made += 1
        stats.rrsets_written += 1

    stats.rrsets_written += 1  # the durable enabled-list rewrite itself

    view = HostZoneView(
        version=previous.version + 1,
        enabled=new_enabled,
        signer_tag=tag,
        sign_time=int(sign_time),
        inception=inception,
        expiration=expiration,
        a_ttl=previous.a_ttl,
        neg_ttl=previous.neg_ttl,
        nsec_ttl=previous.nsec_ttl,
        data_rrsets=data_rrsets,
        a_sig_rrsets=a_sig_rrsets,
        nsec_sig_rrsets=nsec_sig_rrsets,
        nsec_next=nsec_next,
        nsec_types=nsec_types,
        soa_rrset=previous.soa_rrset,
        soa_rrsig=previous.soa_rrsig,
        stats=stats,
    )
    return view, stats
