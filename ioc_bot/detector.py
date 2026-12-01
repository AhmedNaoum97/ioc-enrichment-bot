import ipaddress
from urllib.parse import urlparse


def normalize_indicator(value: str) -> str:
    """Strip, lowercase, refang, and reduce full URLs to their hostname."""
    value = value.strip().lower()

    # Refang: analysts share IOCs as hxxp://evil[.]com so they can't be clicked.
    if value.startswith("hxxp"):
        value = "http" + value[4:]
    value = value.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")

    # Full URLs are accepted: strip the scheme/port/path and keep the host.
    if "://" in value:
        value = urlparse(value).hostname or ""

    return value


def detect_indicator_type(value: str) -> str:
    """Classify an indicator string as an IP address, hash, domain, or unknown."""
    value = normalize_indicator(value)

    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass  # not an IP - fall through to the next check

    if len(value) in (32, 40, 64) and all(c in "0123456789abcdef" for c in value):
        return "hash"

    if all(c in "abcdefghijklmnopqrstuvwxyz0123456789.-" for c in value) and "." in value:
        return "domain"

    return "unknown"