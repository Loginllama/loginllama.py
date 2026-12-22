import re
from typing import Any, Dict, Optional, Union

IpSource = Union[str, Dict[str, Any]]

NAMED_HEADERS = {
    "cloudflare": "CF-Connecting-IP",
    "vercel": "X-Real-IP",
    "fly": "Fly-Client-IP",
}


class IPExtractor:
    """
    Extracts the client IP from a request. The integrator chooses the source,
    because only they know which proxy header a visitor cannot forge.
    The default is the TCP peer address.
    """

    @staticmethod
    def extract(request: Any, ip_source: IpSource = "socket") -> Optional[str]:
        """
        Args:
            request: Django/Flask/FastAPI request object
            ip_source: "socket" (default), "cloudflare", "vercel", "fly",
                {"header": name} or {"trusted_proxies": n}

        Returns:
            IP address or None
        """
        if not request:
            return None

        if ip_source == "socket":
            return IPExtractor._get_direct_ip(request)

        if isinstance(ip_source, str):
            return IPExtractor._from_header(request, NAMED_HEADERS[ip_source])

        if "header" in ip_source:
            return IPExtractor._from_header(request, ip_source["header"])

        return IPExtractor._from_trusted_proxies(request, ip_source["trusted_proxies"])

    @staticmethod
    def _from_header(request: Any, name: str) -> Optional[str]:
        value = (IPExtractor._get_header(request, name) or "").strip()
        return value if IPExtractor._is_valid_ip(value) else None

    @staticmethod
    def _from_trusted_proxies(request: Any, trusted_proxies: int) -> Optional[str]:
        """
        Walk X-Forwarded-For from the right. Each trusted proxy appends the
        address it saw, so the entry left of the trusted hops is the client.
        Entries further left are visitor-controlled and never read.
        """
        header = IPExtractor._get_header(request, "X-Forwarded-For")
        if not header or trusted_proxies < 1:
            return None
        chain = [ip.strip() for ip in header.split(",")]
        if trusted_proxies > len(chain):
            return None
        ip = chain[-trusted_proxies]
        return ip if IPExtractor._is_valid_ip(ip) else None

    @staticmethod
    def _is_valid_ip(ip: str) -> bool:
        """Validate IPv4 or IPv6 address format"""
        # IPv4 validation
        ipv4_pattern = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
        if ipv4_pattern.match(ip):
            parts = ip.split(".")
            return all(0 <= int(part) <= 255 for part in parts)

        # IPv6 validation (simplified)
        ipv6_pattern = re.compile(r"^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$")
        return bool(ipv6_pattern.match(ip))

    @staticmethod
    def _get_header(request: Any, name: str) -> Optional[str]:
        """Get header from request (framework-agnostic)"""
        # Django: META dict with HTTP_ prefix
        if hasattr(request, "META"):
            http_name = f"HTTP_{name.upper().replace('-', '_')}"
            return request.META.get(http_name)

        # Flask/FastAPI: headers dict
        if hasattr(request, "headers"):
            return request.headers.get(name)

        return None

    @staticmethod
    def _get_direct_ip(request: Any) -> Optional[str]:
        """Get direct connection IP"""
        # Django: META['REMOTE_ADDR']
        if hasattr(request, "META"):
            return request.META.get("REMOTE_ADDR")

        # Flask: environ['REMOTE_ADDR']
        if hasattr(request, "environ"):
            return request.environ.get("REMOTE_ADDR")

        # FastAPI: client.host
        if hasattr(request, "client") and request.client:
            return request.client.host

        # Generic: remote_addr attribute
        if hasattr(request, "remote_addr"):
            return request.remote_addr

        return None
