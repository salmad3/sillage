"""Find the route to an address with the messages that ping uses.

A packet carries the number of routers it may pass. The router where that
number runs out reports back, which reveals its address. Nothing is sent to an
address on the local network, and a probe carries no data about the user.
"""

from collections import namedtuple
import ipaddress
import socket

# Refused marks a router that reports the destination as unreachable.
Reply = namedtuple("Reply", "address ms reached refused", defaults=(False,))
Hop = namedtuple("Hop", "address ms")  # Both are None for a router that never answered
Route = namedtuple("Route", "hops reached")

WINDOWS = (range(1, 9), range(9, 17), range(17, 25))  # Most routes end in the first two.
WAIT = 0.9  # Seconds for one round of probes
PROTOCOL_BYTES = 24


def destination(address):
    """Return a public address, or raise ValueError."""
    if not isinstance(address, str) or "%" in address:
        raise ValueError("Choose a public address.")
    found = ipaddress.ip_address(address)
    found = getattr(found, "ipv4_mapped", None) or found
    if not found.is_global or found.is_multicast:
        raise ValueError("Choose a public address.")
    return found


def _own(family):
    """Return the address this computer would use for the internet. Sends nothing."""
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as name:
            name.connect(("192.0.2.1" if family == socket.AF_INET else "2001:db8::1", 9))
            return name.getsockname()[0]
    except OSError:
        return None


def neighbours():
    """Return the public ranges around this computer. IPv6 gives nearby devices public addresses."""
    found = ((_own(socket.AF_INET), 24), (_own(socket.AF_INET6), 64))
    return tuple(ipaddress.ip_network(f"{address.partition('%')[0]}/{size}", strict=False) for address, size in found if address)


def beside(address, networks):
    """Tell whether an address is in one of the given ranges."""
    try:
        found = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(found in network for network in networks)


def origin():
    """Return the address that identifies the current network."""
    return _own(socket.AF_INET) or _own(socket.AF_INET6)


def network():
    """Notice a new adapter or a change to either IP family without tracing."""
    addresses = _own(socket.AF_INET), _own(socket.AF_INET6)
    if not any(addresses):
        return None
    try:
        links = tuple(sorted(socket.if_nameindex()))
    except OSError:
        links = ()
    return addresses, links


def _merge(known, found):
    def best(ttl):
        a, b = known.get(ttl), found.get(ttl)
        if not a or not b:
            return a or b
        first = b if b.reached and not a.reached else a
        return first._replace(ms=min(a.ms, b.ms)) if a.address == b.address else first
    return {ttl: best(ttl) for ttl in {*known, *found}}


def _length(replies):
    """Return the distance to the destination, or to the last router that answered."""
    reached = [ttl for ttl, reply in replies.items() if reply.reached]
    refused = [ttl for ttl, reply in replies.items() if reply.refused]
    return min(reached or refused or [max(replies, default=0)])


def trace(line, target, going=lambda: True):
    """Trace one route. The line sends probes and returns the replies by distance.

    Return None if the caller stops it.
    """
    known = {}
    with line:
        for window in WINDOWS:
            found = line.exchange(window, WAIT)
            known = _merge(known, found)
            if not going():
                return None
            if not found or any(reply.reached or reply.refused for reply in found.values()):
                break
        # One probe can be lost or delayed. A second one settles most of those.
        if known:
            known = _merge(known, line.exchange(range(1, _length(known) + 1), WAIT))
    end = _length(known)
    hops = tuple(Hop(*known[ttl][:2]) if ttl in known else Hop(None, None) for ttl in range(1, end + 1))
    return Route(hops, any(reply.reached for reply in known.values()))
