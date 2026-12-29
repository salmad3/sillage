"""Describe where an address points without contacting it."""

import ipaddress
from functools import lru_cache


def address_scope(addr):
    if not addr or addr in ("*", "0.0.0.0", "::", "::0"):
        return "Any"
    try:
        a = ipaddress.ip_address(addr.split("%")[0].strip("[]"))
        if getattr(a, "ipv4_mapped", None):
            a = a.ipv4_mapped
        if a.is_loopback:
            return "Loopback"
        if a.is_multicast:
            return "Multicast"
        if a.is_link_local:
            return "Link-local"
        if a.is_unspecified:
            return "Any"
        return "Internet" if a.is_global else "Private"
    except ValueError:
        return "Unknown"


# Repeated polls share this cache. Saved runs have a separate lifetime.
classify = lru_cache(maxsize=12000)(address_scope)
