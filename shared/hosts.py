"""pc#### host-name plane: name parsing, NSEC chain and proof-coverage math.

The NSEC chain is built over the zone apex plus the currently enabled host
names in DNS canonical order.  With only ``pcNNNN`` single-label names in use
the canonical order is::

    apex -> pc(e_0) -> pc(e_1) -> ... -> pc(e_k-1) -> apex

and the apex NSEC proves wildcard absence: its range starts at the apex (which
sorts immediately before ``*.zone``) and its bitmap omits any wildcard record.

Lookups are pure binary searches over the sorted enabled-index list (plus a
constant number of wire comparisons for non-``pc`` labels); the full zone is
never scanned and no per-query chain construction happens.
"""

from __future__ import annotations

import bisect

import dns.name

from .config import (
    HOST_MAX_INDEX,
    HOST_MIN_INDEX,
    HOST_PREFIX,
    ZONE,
)

WILDCARD_NAME = dns.name.from_text("*", origin=ZONE)
_FIRST_PC_WIRE = dns.name.from_text(
    f"{HOST_PREFIX}{HOST_MIN_INDEX:04d}", origin=ZONE
).canonicalize().to_wire()
_LAST_PC_WIRE = dns.name.from_text(
    f"{HOST_PREFIX}{HOST_MAX_INDEX:04d}", origin=ZONE
).canonicalize().to_wire()


def host_index(index: int) -> int:
    index = int(index)
    if not (HOST_MIN_INDEX <= index <= HOST_MAX_INDEX):
        raise ValueError(
            f"主机序号必须在 {HOST_MIN_INDEX:04d}..{HOST_MAX_INDEX:04d} 之间，收到 {index}"
        )
    return index


def host_label(index: int) -> str:
    return f"{HOST_PREFIX}{host_index(index):04d}"


def host_name(index: int) -> dns.name.Name:
    return dns.name.from_text(host_label(index), origin=ZONE)


def host_name_text(index: int) -> str:
    return host_name(index).to_text()


def parse_host_name(qname: dns.name.Name | str) -> int | None:
    """Return the pc#### index for an in-zone single-label name, else None."""
    if isinstance(qname, str):
        qname = dns.name.from_text(qname)
    if qname == ZONE or not qname.is_subdomain(ZONE):
        return None
    rel = qname.relativize(ZONE)
    if len(rel.labels) != 1:
        return None
    label = rel.labels[0].decode("ascii", "strict")
    prefix = HOST_PREFIX
    if (
        not label.startswith(prefix)
        or len(label) != len(prefix) + 4
        or not label[len(prefix):].isdigit()
    ):
        return None
    index = int(label[len(prefix):])
    if not (HOST_MIN_INDEX <= index <= HOST_MAX_INDEX):
        return None
    return index


def enabled_contains(enabled: list[int], index: int) -> bool:
    idx = bisect.bisect_left(enabled, int(index))
    return idx < len(enabled) and enabled[idx] == int(index)


def nsec_chain_names(enabled: list[int]) -> list[dns.name.Name]:
    """Canonically ordered NSEC owner names: apex then enabled hosts."""
    return [ZONE] + [host_name(i) for i in enabled]


def _apex_gap(enabled: list[int]) -> tuple[dns.name.Name, dns.name.Name]:
    """NSEC row starting at the apex (apex -> first host, or apex -> apex)."""
    return ZONE, host_name(enabled[0]) if enabled else ZONE


def _gap_for_disabled_pc(
    enabled: list[int], index: int
) -> tuple[dns.name.Name, dns.name.Name]:
    idx = bisect.bisect_left(enabled, index)
    if idx == 0:
        return _apex_gap(enabled)
    if idx == len(enabled):
        return host_name(enabled[-1]), ZONE
    return host_name(enabled[idx - 1]), host_name(enabled[idx])


def _gap_for_label(
    enabled: list[int], qname: dns.name.Name
) -> tuple[dns.name.Name, dns.name.Name]:
    """Locate the gap for a non-pc in-zone label via canonical-wire binary search.

    The chain is circular and rooted at the apex, so labels whose wire sorts
    before the apex (shorter first labels) fall into the wrapping gap
    (last enabled node -> apex).
    """
    if not enabled:
        return ZONE, ZONE
    wire = qname.canonicalize().to_wire()
    apex_wire = ZONE.canonicalize().to_wire()
    if wire < apex_wire or wire > _LAST_PC_WIRE:
        # Before the chain root or after the last pc name: wrapping tail gap.
        return host_name(enabled[-1]), ZONE
    if wire < _FIRST_PC_WIRE:
        # Between apex and the first pc name: the apex gap.
        return ZONE, host_name(enabled[0])
    lo, hi = 0, len(enabled)
    while lo < hi:
        mid = (lo + hi) // 2
        if host_name(enabled[mid]).canonicalize().to_wire() < wire:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return ZONE, host_name(enabled[0])
    if lo == len(enabled):
        return host_name(enabled[-1]), ZONE
    return host_name(enabled[lo - 1]), host_name(enabled[lo])


def find_nsec_covering(
    enabled: list[int], qname: dns.name.Name
) -> tuple[dns.name.Name, dns.name.Name] | None:
    """Return the (owner, next) NSEC pair whose range covers *qname*.

    O(log n) on the sorted enabled-index list; never scans the zone. None when
    qname is an enabled host or the apex.
    """
    if qname == ZONE:
        return None
    if not enabled:
        # Single-node closed chain: the apex NSEC points at itself and covers
        # every in-zone gap, including the wildcard.
        return ZONE, ZONE
    index = parse_host_name(qname)
    if index is not None:
        if enabled_contains(enabled, index):
            return None
        return _gap_for_disabled_pc(enabled, index)
    if qname == WILDCARD_NAME:
        return _apex_gap(enabled)
    return _gap_for_label(enabled, qname)


def proof_records_for_qname(
    enabled: list[int], qname: dns.name.Name
) -> list[tuple[dns.name.Name, dns.name.Name]]:
    """At most two NSEC (owner,next) pairs proving qname and wildcard absence.

    The first pair covers the queried name; the apex NSEC is appended when
    different so the resolver can also verify that ``*.zone`` does not exist.
    Duplicate pairs (empty zone / apex gap) collapse to one record.
    """
    covering = find_nsec_covering(enabled, qname)
    if covering is None:
        return []
    pairs: list[tuple[dns.name.Name, dns.name.Name]] = [covering]
    apex_pair = _apex_gap(enabled)
    if apex_pair != covering:
        pairs.append(apex_pair)
    return pairs


def is_in_zone(qname: dns.name.Name) -> bool:
    return qname == ZONE or qname.is_subdomain(ZONE)
