import ipaddress
import re
from urllib.parse import urlparse

MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)


def refang(ioc: str) -> str:
    """Convert common defanged IOC formats back to queryable strings."""
    cleaned = ioc.strip()
    cleaned = re.sub(r"^hxxps", "https", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp", "http", cleaned, flags=re.IGNORECASE)
    replacements = {
        "[.]": ".",
        "(.)": ".",
        "{.}": ".",
        "[dot]": ".",
        "[://]": "://",
        "[:]": ":",
        "[/]": "/",
        "[@]": "@",
    }
    for old, new in replacements.items():
        cleaned = re.sub(re.escape(old), new, cleaned, flags=re.IGNORECASE)
    return cleaned


def detect_ioc(raw_ioc: str) -> tuple[str, str]:
    """Refang an indicator and return (ioc_type, refanged_value)."""
    ioc = refang(raw_ioc)

    try:
        ip = ipaddress.ip_address(ioc)
        return ("ipv4" if ip.version == 4 else "ipv6"), ioc
    except ValueError:
        pass

    if MD5_RE.match(ioc):
        return "md5", ioc.lower()
    if SHA1_RE.match(ioc):
        return "sha1", ioc.lower()
    if SHA256_RE.match(ioc):
        return "sha256", ioc.lower()

    parsed = urlparse(ioc)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return "url", ioc

    if DOMAIN_RE.match(ioc):
        return "domain", ioc.lower()

    return "unknown", ioc