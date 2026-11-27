from __future__ import annotations

import base64
import hashlib
import os
import struct
import time
from typing import Iterable

import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .config import (
    ALGORITHM_ED25519,
    KSK_FLAGS,
    RRSIG_INCEPTION_SKEW,
    RRSIG_LIFETIME,
    ZONE,
    ZSK_FLAGS,
)

IN = dns.rdataclass.IN


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text)


def fixed_ksk_seed() -> bytes:
    """Return the fixed demo KSK seed.

    The default is deliberately deterministic so every client can ship the
    same trust anchor.  A deployment may override it with KSK_SEED_HEX.
    """
    env = os.environ.get("KSK_SEED_HEX")
    if env:
        seed = bytes.fromhex(env)
        if len(seed) != 32:
            raise ValueError("KSK_SEED_HEX must contain 32 bytes")
        return seed
    return hashlib.sha256(b"intranet-dnssec-rollover-demo/fixed-ksk/v1").digest()


def generate_key(flags: int, seed: bytes | None = None) -> dict:
    if seed is None:
        private = Ed25519PrivateKey.generate()
        seed = private.private_bytes_raw()
    else:
        private = Ed25519PrivateKey.from_private_bytes(seed)
    public = private.public_key().public_bytes_raw()
    return {
        "flags": int(flags),
        "protocol": 3,
        "algorithm": ALGORITHM_ED25519,
        "seed_hex": seed.hex(),
        "public_hex": public.hex(),
    }


def fixed_ksk() -> dict:
    return generate_key(KSK_FLAGS, fixed_ksk_seed())


def private_key(key: dict) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key["seed_hex"]))


def public_key(key_or_rdata: dict | dns.rdata.Rdata) -> Ed25519PublicKey:
    if isinstance(key_or_rdata, dict):
        raw = bytes.fromhex(key_or_rdata["public_hex"])
    else:
        raw = key_or_rdata.key
    return Ed25519PublicKey.from_public_bytes(raw)


def dnskey_rdata(key: dict) -> dns.rdata.Rdata:
    pub = bytes.fromhex(key["public_hex"])
    text = f"{key['flags']} {key.get('protocol', 3)} {key['algorithm']} {b64e(pub)}"
    return dns.rdata.from_text(IN, dns.rdatatype.DNSKEY, text)


def key_tag(key_or_rdata: dict | dns.rdata.Rdata) -> int:
    if isinstance(key_or_rdata, dict):
        wire = struct.pack(
            "!HBB",
            int(key_or_rdata["flags"]),
            int(key_or_rdata.get("protocol", 3)),
            int(key_or_rdata["algorithm"]),
        ) + bytes.fromhex(key_or_rdata["public_hex"])
    else:
        wire = key_or_rdata.to_wire()
    tag = 0
    for i, byte in enumerate(wire):
        tag += byte << 8 if i % 2 == 0 else byte
    tag += (tag >> 16) & 0xFFFF
    return tag & 0xFFFF


def dnskey_text(key: dict) -> str:
    rdata = dnskey_rdata(key)
    return f"{ZONE.to_text()} IN DNSKEY {rdata}"


def trust_anchor_rdata() -> dns.rdata.Rdata:
    """Return the fixed KSK trust anchor as a DNSKEY rdata."""
    return dnskey_rdata(fixed_ksk())


def trust_anchor_info() -> dict:
    key = fixed_ksk()
    return {
        "key_tag": key_tag(key),
        "dnskey": dnskey_text(key),
        "ds_sha256": ds_sha256_text(key),
        "public_hex": key["public_hex"],
    }


def ds_sha256_text(key: dict) -> str:
    owner_wire = ZONE.canonicalize().to_wire()
    digest = hashlib.sha256(owner_wire + dnskey_rdata(key).to_wire()).hexdigest().upper()
    return f"{ZONE.to_text()} IN DS {key_tag(key)} {key['algorithm']} 2 {digest}"


def make_a_rrset(name: dns.name.Name, ttl: int, addresses: Iterable[str]) -> dns.rrset.RRset:
    return dns.rrset.from_text_list(name, int(ttl), IN, dns.rdatatype.A, list(addresses))


def make_dnskey_rrset(
    name: dns.name.Name, ttl: int, keys: Iterable[dict]
) -> dns.rrset.RRset:
    rdatas = [dnskey_rdata(key) for key in keys]
    rrset = dns.rrset.RRset(name, IN, dns.rdatatype.DNSKEY)
    rrset.ttl = int(ttl)
    for rdata in rdatas:
        rrset.add(rdata)
    return rrset


def canonical_rrset_wire(rrset: dns.rrset.RRset, original_ttl: int | None = None) -> bytes:
    """Build the uncompressed, canonically ordered wire used by DNSSEC signing."""
    ttl = int(rrset.ttl if original_ttl is None else original_ttl)
    owner = rrset.name.canonicalize().to_wire()
    records: list[tuple[bytes, bytes]] = []
    for rdata in rrset:
        rdata_wire = rdata.to_wire()
        rr_wire = (
            owner
            + struct.pack("!HHIH", int(rrset.rdtype), int(rrset.rdclass), ttl, len(rdata_wire))
            + rdata_wire
        )
        records.append((rdata_wire, rr_wire))
    records.sort(key=lambda item: item[0])
    return b"".join(rr_wire for _, rr_wire in records)


def rrsig_prefix(
    *,
    type_covered: int,
    algorithm: int,
    labels: int,
    original_ttl: int,
    expiration: int,
    inception: int,
    tag: int,
    signer: dns.name.Name,
) -> bytes:
    return struct.pack(
        "!HBBIIIH",
        int(type_covered),
        int(algorithm),
        int(labels),
        int(original_ttl),
        int(expiration),
        int(inception),
        int(tag),
    ) + signer.canonicalize().to_wire()


def sign_rrset(
    rrset: dns.rrset.RRset,
    signing_key: dict,
    *,
    signer: dns.name.Name = ZONE,
    now: int | None = None,
    inception: int | None = None,
    expiration: int | None = None,
) -> dns.rdata.Rdata:
    now = int(time.time()) if now is None else int(now)
    inception = now - RRSIG_INCEPTION_SKEW if inception is None else int(inception)
    expiration = now + RRSIG_LIFETIME if expiration is None else int(expiration)
    original_ttl = int(rrset.ttl)
    tag = key_tag(signing_key)
    labels = len(rrset.name.labels) - 1
    prefix = rrsig_prefix(
        type_covered=int(rrset.rdtype),
        algorithm=ALGORITHM_ED25519,
        labels=labels,
        original_ttl=original_ttl,
        expiration=expiration,
        inception=inception,
        tag=tag,
        signer=signer,
    )
    signed_data = prefix + canonical_rrset_wire(rrset, original_ttl)
    signature = private_key(signing_key).sign(signed_data)

    covered_text = dns.rdatatype.to_text(rrset.rdtype)
    sig_text = b64e(signature)
    text = (
        f"{covered_text} {ALGORITHM_ED25519} {labels} {original_ttl} "
        f"{expiration} {inception} {tag} {signer.to_text()} {sig_text}"
    )
    return dns.rdata.from_text(IN, dns.rdatatype.RRSIG, text)


def make_rrsig_rrset(
    owner: dns.name.Name, ttl: int, rrsig: dns.rdata.Rdata
) -> dns.rrset.RRset:
    return dns.rrset.from_rdata_list(owner, int(ttl), [rrsig])


def verify_rrsig(
    rrset: dns.rrset.RRset,
    rrsig: dns.rdata.Rdata,
    dnskey: dns.rdata.Rdata,
    now: int,
) -> tuple[bool, str]:
    if int(rrsig.type_covered) != int(rrset.rdtype):
        return False, f"RRSIG covers {rrsig.type_covered}, RRset is {rrset.rdtype}"
    if int(rrsig.algorithm) != ALGORITHM_ED25519 or int(dnskey.algorithm) != ALGORITHM_ED25519:
        return False, "only Ed25519/algorithm 15 is supported"
    if int(rrsig.key_tag) != key_tag(dnskey):
        return False, f"key tag mismatch: RRSIG={rrsig.key_tag}, DNSKEY={key_tag(dnskey)}"

    now = int(now)
    if now < int(rrsig.inception):
        return False, f"signature not yet valid: now={now} inception={rrsig.inception}"
    if now > int(rrsig.expiration):
        return False, f"signature expired: now={now} expiration={rrsig.expiration}"

    prefix = rrsig_prefix(
        type_covered=int(rrsig.type_covered),
        algorithm=int(rrsig.algorithm),
        labels=int(rrsig.labels),
        original_ttl=int(rrsig.original_ttl),
        expiration=int(rrsig.expiration),
        inception=int(rrsig.inception),
        tag=int(rrsig.key_tag),
        signer=rrsig.signer,
    )
    signed_data = prefix + canonical_rrset_wire(rrset, int(rrsig.original_ttl))
    try:
        public_key(dnskey).verify(rrsig.signature, signed_data)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed"
    except Exception as exc:  # malformed key/data
        return False, f"verification error: {type(exc).__name__}: {exc}"
    return True, "Ed25519 signature valid"


def make_dns_message_wire(
    qname: dns.name.Name | str,
    qtype: int | str,
    answer_rrsets: list[dns.rrset.RRset],
    *,
    message_id: int = 0x1234,
) -> bytes:
    if isinstance(qname, str):
        qname = dns.name.from_text(qname)
    if isinstance(qtype, str):
        qtype = dns.rdatatype.from_text(qtype)
    query = dns.message.make_query(qname, qtype, use_edns=False)
    response = dns.message.make_response(query)
    response.id = message_id
    response.flags |= dns.flags.AA
    # Ensure no OPT/EDNS bytes are counted in this minimal UDP demo.
    response.opt = None
    for rrset in answer_rrsets:
        response.answer.append(rrset)
    return response.to_wire()
