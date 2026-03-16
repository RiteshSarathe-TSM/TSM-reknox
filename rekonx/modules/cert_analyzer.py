"""TLS certificate analyzer -- extracts cert details, chain info, and expiry."""

from __future__ import annotations

import asyncio
import ssl
import socket
from datetime import datetime, timezone
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    from rekonx.core.config import RekonXConfig


def _get_cert_info(hostname: str, port: int = 443, timeout: int = 5) -> dict[str, Any]:
    """Synchronously fetch and parse TLS certificate information."""
    result: dict[str, Any] = {
        "hostname": hostname,
        "port": port,
        "error": None,
        "subject": None,
        "issuer": None,
        "serial": None,
        "version": None,
        "not_before": None,
        "not_after": None,
        "expired": None,
        "days_until_expiry": None,
        "san": [],
        "protocol": None,
    }

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                result["protocol"] = ssock.version()
                cert = ssock.getpeercert(binary_form=False)
                cert_bin = ssock.getpeercert(binary_form=True)

                if not cert and cert_bin:
                    result["error"] = "Binary cert only (unverified)"
                    return result
                if not cert:
                    result["error"] = "No certificate returned"
                    return result

                subject = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                result["subject"] = subject
                result["issuer"] = issuer
                result["serial"] = cert.get("serialNumber")
                result["version"] = cert.get("version")

                not_before = cert.get("notBefore")
                not_after = cert.get("notAfter")
                if not_before:
                    result["not_before"] = not_before
                if not_after:
                    result["not_after"] = not_after
                    try:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        expiry = expiry.replace(tzinfo=timezone.utc)
                        now = datetime.now(timezone.utc)
                        delta = expiry - now
                        result["expired"] = delta.total_seconds() < 0
                        result["days_until_expiry"] = delta.days
                    except ValueError:
                        pass

                san_entries = []
                for ext_type, ext_val in cert.get("subjectAltName", ()):
                    san_entries.append(f"{ext_type}:{ext_val}")
                result["san"] = san_entries

    except ssl.SSLError as e:
        result["error"] = f"SSL: {str(e)[:100]}"
    except socket.timeout:
        result["error"] = "Connection timeout"
    except ConnectionRefusedError:
        result["error"] = "Connection refused"
    except OSError as e:
        result["error"] = str(e)[:100]

    return result


async def analyze_certificates(
    hostnames: list[str],
    config: RekonXConfig,
    port: int = 443,
) -> dict[str, dict[str, Any]]:
    loop = asyncio.get_event_loop()
    results: dict[str, dict[str, Any]] = {}

    for host in hostnames:
        try:
            info = await loop.run_in_executor(
                None, _get_cert_info, host, port, config.request_timeout
            )
            results[host] = info
        except Exception as e:
            results[host] = {"hostname": host, "error": str(e)[:100]}

    return results
