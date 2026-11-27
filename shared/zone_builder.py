from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import dns.rdatatype

from .config import (
    A_ADDRESSES,
    OWNER,
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    PHASE_RETIRED,
    PHASE_SWAPPED,
    ZONE,
)
from .dnssec import (
    make_a_rrset,
    make_dns_message_wire,
    make_dnskey_rrset,
    make_rrsig_rrset,
    sign_rrset,
)


@dataclass
class PhaseBundle:
    phase: str
    dnskey_rrset: Any
    dnskey_rrsig_rrset: Any
    a_rrset: Any
    a_rrsig_rrset: Any
    dnskey_wire: bytes
    a_wire: bytes

    @property
    def dnskey_size(self) -> int:
        return len(self.dnskey_wire)

    @property
    def a_size(self) -> int:
        return len(self.a_wire)

    def size_for(self, qtype: int) -> int:
        if int(qtype) == dns.rdatatype.DNSKEY:
            return self.dnskey_size
        if int(qtype) == dns.rdatatype.A:
            return self.a_size
        return 0


def key_roles_for_phase(phase: str, keys: dict[str, dict]) -> tuple[list[dict], dict, dict]:
    ksk = keys["ksk"]
    old = keys["zsk_old"]
    new = keys["zsk_new"]

    if phase == PHASE_ORIGINAL:
        dnskey_keys = [ksk, old]
        a_signer = old
    elif phase in (PHASE_PREPUBLISHED, PHASE_SWAPPED):
        dnskey_keys = [ksk, old, new]
        a_signer = old if phase == PHASE_PREPUBLISHED else new
    elif phase == PHASE_RETIRED:
        dnskey_keys = [ksk, new]
        a_signer = new
    else:
        raise ValueError(f"unknown phase: {phase}")
    return dnskey_keys, ksk, a_signer


def build_phase_bundle(
    phase: str,
    *,
    dnskey_ttl: int,
    a_ttl: int,
    keys: dict[str, dict],
    sign_time: int,
) -> PhaseBundle:
    dnskey_keys, dnskey_signer, a_signer = key_roles_for_phase(phase, keys)

    dnskey_rrset = make_dnskey_rrset(ZONE, dnskey_ttl, dnskey_keys)
    dnskey_sig = sign_rrset(dnskey_rrset, dnskey_signer, signer=ZONE, now=sign_time)
    dnskey_rrsig_rrset = make_rrsig_rrset(ZONE, dnskey_ttl, dnskey_sig)

    a_rrset = make_a_rrset(OWNER, a_ttl, A_ADDRESSES)
    a_sig = sign_rrset(a_rrset, a_signer, signer=ZONE, now=sign_time)
    a_rrsig_rrset = make_rrsig_rrset(OWNER, a_ttl, a_sig)

    dnskey_wire = make_dns_message_wire(
        ZONE, dns.rdatatype.DNSKEY, [dnskey_rrset, dnskey_rrsig_rrset]
    )
    a_wire = make_dns_message_wire(OWNER, dns.rdatatype.A, [a_rrset, a_rrsig_rrset])

    return PhaseBundle(
        phase=phase,
        dnskey_rrset=dnskey_rrset,
        dnskey_rrsig_rrset=dnskey_rrsig_rrset,
        a_rrset=a_rrset,
        a_rrsig_rrset=a_rrsig_rrset,
        dnskey_wire=dnskey_wire,
        a_wire=a_wire,
    )


def all_phase_sizes(
    *,
    dnskey_ttl: int,
    a_ttl: int,
    keys: dict[str, dict],
    sign_time: int,
) -> dict[str, dict[str, int]]:
    result: dict[str, dict[str, int]] = {}
    for phase in (PHASE_ORIGINAL, PHASE_PREPUBLISHED, PHASE_SWAPPED, PHASE_RETIRED):
        bundle = build_phase_bundle(
            phase,
            dnskey_ttl=dnskey_ttl,
            a_ttl=a_ttl,
            keys=keys,
            sign_time=sign_time,
        )
        result[phase] = {"dnskey": bundle.dnskey_size, "a": bundle.a_size}
    return result
