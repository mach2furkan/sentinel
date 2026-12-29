"""Which network addresses may use the panel.

The restriction covers people and API keys, never the agents: a computer must be able to report from
wherever it is. The computer the server runs on is always allowed, which is the way back in when the
list turns out to be wrong.
"""

import ipaddress
from typing import Any

MAX_ENTRIES = 50
REFUSED = "Bu ağ adresinden panele erişim kapalı"


def _address(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        # A link-local address may carry the name of the interface.
        parsed = ipaddress.ip_address(value.strip().split("%", 1)[0])
    except ValueError:
        return None
    return getattr(parsed, "ipv4_mapped", None) or parsed


def normalize(values: list[str]) -> list[str]:
    """The entries in one form, without repetition. ValueError names the first that is not an address or a network."""
    found = []
    for value in values:
        text = value.strip()
        if not text:
            continue
        try:
            found.append(str(ipaddress.ip_network(text, strict=False)))
        except ValueError as exc:
            raise ValueError(f"Geçerli bir adres veya ağ değil: {text}") from exc
    return list(dict.fromkeys(found))


def allowed(address: str, rules: dict[str, Any]) -> bool:
    if not rules["enabled"]:
        return True
    parsed = _address(address)
    if parsed is None:
        return False
    if parsed.is_loopback:
        return True
    return any(
        parsed in network for network in (ipaddress.ip_network(entry) for entry in rules["allowed"])
        if network.version == parsed.version
    )
