from __future__ import annotations

import os
from pathlib import Path

import dns.name

ZONE_TEXT = os.environ.get("DEMO_ZONE", "roll.test.")
OWNER_TEXT = os.environ.get("DEMO_OWNER", f"www.{ZONE_TEXT}")
ZONE = dns.name.from_text(ZONE_TEXT)
OWNER = dns.name.from_text(OWNER_TEXT)

# pc0000 .. pc4095 host-name management plane. Every enabled name shares one
# sample A address; the authoritative NSEC chain is built only over enabled
# names plus the zone apex (and the wildcard owner name for the apex NSEC).
HOST_PREFIX = os.environ.get("DEMO_HOST_PREFIX", "pc")
HOST_MIN_INDEX = int(os.environ.get("DEMO_HOST_MIN", "0"))
HOST_MAX_INDEX = int(os.environ.get("DEMO_HOST_MAX", "4095"))
HOST_SAMPLE_A = os.environ.get("DEMO_HOST_A", "10.30.0.10")

# Cap for a single enable/disable: at most this many host entries / RRsets may
# be read-copied-parsed-written cumulatively from acceptance to durable commit.
SINGLE_TOGGLE_BUDGET = int(os.environ.get("SINGLE_TOGGLE_BUDGET", "64"))

# Host-record TTLs and signature validity (drill-clock seconds). These are
# deliberately separate from the rollover-demo DNSKEY/A TTLs so that negative
# caching and proof expiry can be exercised independently.
HOST_A_TTL = int(os.environ.get("HOST_A_TTL", "30"))
HOST_NEG_TTL = int(os.environ.get("HOST_NEG_TTL", "10"))
HOST_NSEC_TTL = int(os.environ.get("HOST_NSEC_TTL", "20"))
HOST_RRSIG_LIFETIME = int(os.environ.get("HOST_RRSIG_LIFETIME", "120"))
HOST_RRSIG_INCEPTION_SKEW = int(os.environ.get("HOST_RRSIG_SKEW", "1"))

# Twenty same-name A records.
A_ADDRESSES = [f"10.20.{i // 256}.{i % 256 or 256}" for i in range(1, 21)]

ALGORITHM_ED25519 = 15
KSK_FLAGS = 257
ZSK_FLAGS = 256

PHASE_ORIGINAL = "original"
PHASE_PREPUBLISHED = "prepublished"
PHASE_SWAPPED = "swapped"
PHASE_RETIRED = "retired"
PHASES = [
    PHASE_ORIGINAL,
    PHASE_PREPUBLISHED,
    PHASE_SWAPPED,
    PHASE_RETIRED,
]
NEXT_PHASE = {
    PHASE_ORIGINAL: PHASE_PREPUBLISHED,
    PHASE_PREPUBLISHED: PHASE_SWAPPED,
    PHASE_SWAPPED: PHASE_RETIRED,
    PHASE_RETIRED: None,
}
PHASE_LABELS = {
    PHASE_ORIGINAL: "原始阶段：KSK + 旧 ZSK，A 由旧 ZSK 签名",
    PHASE_PREPUBLISHED: "预发布：DNSKEY 增加新 ZSK，A 仍由旧 ZSK 签名",
    PHASE_SWAPPED: "已切换：A/RRSIG 改用新 ZSK，DNSKEY 暂留旧 ZSK",
    PHASE_RETIRED: "已撤旧：DNSKEY 仅保留 KSK + 新 ZSK",
}

# Integer drill-clock boundary margin. At equality a TTL cache is treated as
# expired; one extra second avoids off-by-one disagreements in manual probes.
SAFETY_MARGIN = 1

# Signatures in this drill are deliberately long-lived; rollover timing is
# governed by the drill clock and cache TTLs, not RRSIG expiry.
RRSIG_LIFETIME = 10 * 365 * 24 * 3600
RRSIG_INCEPTION_SKEW = 3600

DEFAULT_DNSKEY_TTL = int(os.environ.get("DEFAULT_DNSKEY_TTL", "30"))
DEFAULT_A_TTL = int(os.environ.get("DEFAULT_A_TTL", "15"))
DEFAULT_UDP_CAP = int(os.environ.get("DEFAULT_UDP_CAP", "512"))
DEFAULT_RETIRE_SECONDS = int(os.environ.get("DEFAULT_RETIRE_SECONDS", "180"))

AUTH_HTTP_URL = os.environ.get("AUTH_HTTP_URL", "http://127.0.0.1:8081")
DNS_SERVER = os.environ.get("DNS_SERVER", "127.0.0.1")
DNS_PORT = int(os.environ.get("DNS_PORT", "5353"))


REPO_ROOT = Path(__file__).resolve().parents[1]


def data_path(env_name: str, local_subdir: str, filename: str) -> str:
    # Containers set e.g. AUTH_DATA_DIR=/data on a named volume. Direct host
    # runs without that environment use a writable directory inside the checkout.
    directory = os.environ.get(env_name) or str(REPO_ROOT / ".data" / local_subdir)
    os.makedirs(directory, exist_ok=True)
    return os.path.join(directory, filename)
