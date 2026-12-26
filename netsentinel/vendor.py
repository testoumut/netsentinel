from functools import lru_cache

try:
    from mac_vendor_lookup import MacLookup
    _mac_lookup = MacLookup()
except Exception:
    _mac_lookup = None

FALLBACK_OUI = {
    "08:00:27": "Oracle VirtualBox",
    "0a:00:27": "Oracle VirtualBox",
    "00:0c:29": "VMware",
    "00:50:56": "VMware",
    "52:54:00": "QEMU / KVM",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
}


def is_locally_administered(mac: str) -> bool:
    """Check if MAC is randomized/locally administered."""
    try:
        first_octet = int(mac.split(":")[0], 16)
        return bool(first_octet & 0x02)
    except Exception:
        return False


@lru_cache(maxsize=512)
def resolve_vendor(mac: str) -> str:
    """Resolve hardware vendor/manufacturer from a MAC address."""
    if not mac or mac == "Unknown":
        return "Unknown"

    mac_clean = mac.lower().strip()
    prefix = mac_clean[:8]

    if prefix in FALLBACK_OUI:
        return FALLBACK_OUI[prefix]

    if _mac_lookup is not None:
        try:
            return _mac_lookup.lookup(mac_clean)
        except Exception:
            pass

    if is_locally_administered(mac_clean):
        return "Randomized / Private MAC"

    return "Unknown Vendor"


def guess_os_from_ttl(ttl: int | None) -> str:
    """Passive OS fingerprinting based on IP TTL value."""
    if ttl is None:
        return "Unknown"
    if ttl <= 64:
        return f"Linux/macOS/Mobile (TTL {ttl})"
    if ttl <= 128:
        return f"Windows (TTL {ttl})"
    return f"Network/Router (TTL {ttl})"
