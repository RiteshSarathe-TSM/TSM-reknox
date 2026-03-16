"""Input validation, domain sanitization, and SSRF protection."""

from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlparse

DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,}$"
)

PRIVATE_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]


class ValidationError(Exception):
    """Raised when input validation fails."""


def sanitize_domain(domain: str) -> str:
    """Strip protocol, path, whitespace and validate a domain string."""
    domain = domain.strip().lower()

    if "://" in domain:
        parsed = urlparse(domain)
        domain = parsed.hostname or parsed.netloc or domain
        domain = domain.split(":")[0]

    domain = domain.rstrip(".")
    domain = domain.lstrip("*.")

    if not domain:
        raise ValidationError("Empty domain provided")

    if len(domain) > 253:
        raise ValidationError(f"Domain too long: {len(domain)} chars (max 253)")

    if not DOMAIN_RE.match(domain):
        try:
            ipaddress.ip_address(domain)
            raise ValidationError(
                f"IP address '{domain}' provided instead of domain. "
                "RekonX enumerates domains, not raw IPs."
            )
        except ValueError:
            pass
        raise ValidationError(
            f"Invalid domain format: '{domain}'. "
            "Expected format: example.com or sub.example.com"
        )

    return domain


def is_private_ip(ip_str: str) -> bool:
    """Check if an IP address falls within private/reserved ranges."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in network for network in PRIVATE_NETWORKS)


def check_ssrf_safe(hostname: str) -> bool:
    """Resolve hostname and verify it doesn't point to private infrastructure."""
    try:
        results = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        for family, _type, _proto, _canonname, sockaddr in results:
            ip = sockaddr[0]
            if is_private_ip(ip):
                return False
    except socket.gaierror:
        pass
    return True


def validate_target(domain: str, *, allow_private: bool = False) -> str:
    """Full validation pipeline for a target domain."""
    domain = sanitize_domain(domain)

    if not allow_private:
        try:
            results = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for _family, _type, _proto, _canonname, sockaddr in results:
                if is_private_ip(sockaddr[0]):
                    raise ValidationError(
                        f"Domain '{domain}' resolves to private IP {sockaddr[0]}. "
                        "Scanning private infrastructure is blocked for safety."
                    )
        except socket.gaierror:
            pass

    return domain


def validate_wordlist_path(path: str) -> str:
    """Ensure wordlist path exists and is a regular file."""
    import os
    real = os.path.realpath(path)
    if not os.path.isfile(real):
        raise ValidationError(f"Wordlist not found: {path}")
    size = os.path.getsize(real)
    if size > 50 * 1024 * 1024:
        raise ValidationError(f"Wordlist too large: {size / 1024 / 1024:.1f}MB (max 50MB)")
    return real
