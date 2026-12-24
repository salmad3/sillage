"""Name the company behind a network in a way people recognize.

A large company runs several networks, and an app moves between them freely.
Counting each as its own place would report changes that mean nothing.
"""

from collections import namedtuple
from functools import lru_cache
import re

import routing

Network = namedtuple("Network", "key name")  # One network, under its registered name
Company = namedtuple("Company", "key name")
UNLISTED = Network("unlisted", "Unlisted network")
LOCAL = Network("local", "Local network")  # All nearby devices count as one place.

# Only companies whose registered names differ between their own networks.
_KNOWN = tuple((Company(key, name), re.compile(pattern, re.I)) for key, name, pattern in (
    ("adobe", "Adobe", r"Adobe (Inc|Systems)\b"),
    ("akamai", "Akamai", r"Akamai (Technologies|International|Connected Cloud)\b"),
    ("alibaba", "Alibaba", r"Alibaba (Cloud\b|\(US\))|(Hangzhou Alibaba|Zhejiang Taobao)\b"),
    ("amazon", "Amazon", r"Amazon(\.com\b| Technologies Inc| Data Services\b|$)"),
    ("apple", "Apple", r"Apple Inc\.?$"),
    ("bytedance", "ByteDance (TikTok)", r"(Bytedance|Byteplus|TikTok)\b"),
    ("cloudflare", "Cloudflare", r"Cloudflare\b"),
    ("contabo", "Contabo", r"Contabo (GmbH|Inc|Asia)\b"),
    ("datacamp", "Datacamp (CDN77)", r"Datacamp Limited$"),
    ("digitalocean", "DigitalOcean", r"DigitalOcean\b"),
    ("facebook", "Meta (Facebook)", r"Facebook,? Inc\b"),
    ("fastly", "Fastly", r"Fastly, Inc\b"),
    ("google", "Google", r"Google,? (LLC|Asia Pacific|Ireland Limited|Cloud EMEA)\b"),
    ("hetzner", "Hetzner", r"Hetzner Online\b"),
    ("huawei", "Huawei Cloud", r"Huawei Clouds?\b"),
    ("ibm", "IBM", r"IBM( Cloud)?$"),
    ("leaseweb", "Leaseweb", r"Leaseweb\b"),
    ("microsoft", "Microsoft", r"Microsoft Corp(oration)?$"),
    ("netflix", "Netflix", r"Netflix (Streaming Services )?Inc\b"),
    ("oracle", "Oracle", r"Oracle (Corporation$|Svenska\b)"),
    ("ovh", "OVH", r"OVH SAS$"),
    ("rackspace", "Rackspace", r"Rackspace\b"),
    ("scaleway", "Scaleway", r"Scaleway SAS$"),
    ("telegram", "Telegram", r"Telegram Messenger\b"),
    ("tencent", "Tencent", r"(Shenzhen )?Tencent\b"),
    ("yandex", "Yandex", r"Yandex\b"),
    ("zoom", "Zoom", r"Zoom (Video|Telcom)\b"),
))
# Registries often put a network's short handle before the company name.
_HANDLE = re.compile(r"^(?=\S*[-_])[A-Z0-9][A-Z0-9_-]*\s+(?:-\s+)?(?=\S)")
_REPEATED = re.compile(r"^(\S+)\s+(?=\1\b)", re.I)
_FIRST = re.compile(r"^\S+\s+(?:-\s+)?")


@lru_cache(maxsize=4096)
def company(key, name):
    """Return the company that runs one network. Only public registry data is cached."""
    if key in (LOCAL.key, UNLISTED.key):
        return Company(key, name)
    # A handle can look like any word, so also try the name without its first one.
    for text in (name, _FIRST.sub("", name)):
        found = next((known for known, pattern in _KNOWN if pattern.match(text)), None)
        if found:
            return found
    plain = _REPEATED.sub("", _HANDLE.sub("", name))
    # Networks registered under the same name belong together.
    return Company("name:" + plain.casefold().rstrip(". "), plain) if plain else Company(key, key.upper())


def lookup(address):
    """Return the network an address belongs to, as registered."""
    operator = routing.lookup(address)
    return Network(f"as{operator['asn']}", operator["name"]) if operator else UNLISTED
