"""Paranoia-grade defence-in-depth middleware and helpers.

timetravel is an external-facing Wireshark-in-browser console for system
administration. Because it exposes live server network telemetry over HTTP(S),
every request passes through strict IP allowlist, proxy-header validation,
and restrictive security header enforcement.
"""
import hashlib
import ipaddress
import logging
import secrets
from pathlib import Path

from django.conf import settings
from django.http import JsonResponse

logger = logging.getLogger('api')


def load_or_create_token(path: Path) -> str:
    """Return a persistent secret token, generating it on first run."""
    path = Path(path)
    try:
        existing = path.read_text(encoding='utf-8').strip()
        if len(existing) >= 32:
            return existing
    except (OSError, UnicodeDecodeError):
        pass

    token = secrets.token_urlsafe(48)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token, encoding='utf-8')
    try:
        path.chmod(0o600)
    except (OSError, NotImplementedError):
        pass
    return token


def normalize_ip(address: str) -> str:
    """Strip brackets, ports, and IPv6 zone IDs from an IP string."""
    if not address:
        return ''
    addr = address.strip().strip('[]').split('%', 1)[0]
    try:
        return str(ipaddress.ip_address(addr))
    except ValueError:
        return ''


def is_loopback(address: str) -> bool:
    norm = normalize_ip(address)
    if not norm:
        return False
    return ipaddress.ip_address(norm).is_loopback


def get_client_ip(request, trust_proxy: bool = False) -> str:
    """Extract the client IP safely.

    Only honors X-Real-IP / X-Forwarded-For when `trust_proxy` is enabled AND
    the direct TCP peer (REMOTE_ADDR) is loopback (i.e., a local Caddy/Nginx
    reverse proxy on the same host).
    """
    remote = normalize_ip(request.META.get('REMOTE_ADDR', ''))
    if trust_proxy and remote and is_loopback(remote):
        real_ip = normalize_ip(request.META.get('HTTP_X_REAL_IP', ''))
        if real_ip:
            return real_ip
        xff = request.META.get('HTTP_X_FORWARDED_FOR', '')
        if xff:
            first = normalize_ip(xff.split(',')[0])
            if first:
                return first
    return remote or '0.0.0.0'  # nosec B104


def ip_prefix(ip_str: str) -> str:
    """Return /24 for IPv4 or /64 for IPv6 for resilient session binding."""
    norm = normalize_ip(ip_str)
    if not norm:
        return ''
    addr = ipaddress.ip_address(norm)
    if addr.version == 4:
        return str(ipaddress.ip_network(f'{norm}/24', strict=False))
    return str(ipaddress.ip_network(f'{norm}/64', strict=False))


def ua_fingerprint(request) -> str:
    """Short SHA-256 digest of the User-Agent header."""
    ua = (request.META.get('HTTP_USER_AGENT') or '')[:512]
    return hashlib.sha256(ua.encode('utf-8', errors='replace')).hexdigest()[:16]


def ip_in_allowlist(ip_str: str, allowlist_csv: str) -> bool:
    """Check if `ip_str` matches any CIDR/IP in `allowlist_csv`. Empty = allow all."""
    entries = [e.strip() for e in (allowlist_csv or '').split(',') if e.strip()]
    if not entries:
        return True
    norm = normalize_ip(ip_str)
    if not norm:
        return False
    addr = ipaddress.ip_address(norm)
    # Always allow loopback for local healthchecks/admin recovery
    if addr.is_loopback:
        return True
    for entry in entries:
        try:
            net = ipaddress.ip_network(entry, strict=False)
            if addr in net:
                return True
        except ValueError:
            continue
    return False


class ParanoiaFirewallMiddleware:
    """Enforce IP allowlist and proxy-header sanity before any view runs."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Lazy import to avoid AppRegistryNotReady at import time
        from api.models import ParanoiaSettings

        try:
            cfg = ParanoiaSettings.get_solo()
            trust_proxy = cfg.trust_proxy_headers or getattr(settings, 'TRUST_PROXY_HEADERS', False)
            allowlist = cfg.ip_allowlist
        except Exception:
            logger.error('Firewall policy unavailable')
            return JsonResponse({'status': 'error', 'error': 'Security policy unavailable.'}, status=503)

        remote = normalize_ip(request.META.get('REMOTE_ADDR', ''))
        # Reject spoofed forwarding headers if the direct peer is NOT loopback
        if not trust_proxy and remote and not is_loopback(remote):
            for hdr in ('HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP', 'HTTP_FORWARDED'):
                if request.META.get(hdr):
                    logger.warning('Blocked spoofed proxy header %s from %s', hdr, remote)
                    return JsonResponse(
                        {'status': 'error', 'error': 'Unexpected proxy headers rejected by paranoia policy.'},
                        status=403,
                    )

        client_ip = get_client_ip(request, trust_proxy=trust_proxy)
        if allowlist and not ip_in_allowlist(client_ip, allowlist):
            logger.warning('Blocked IP %s not in allowlist', client_ip)
            return JsonResponse(
                {'status': 'error', 'error': 'Client IP is not in the configured allowlist.'},
                status=403,
            )

        request.paranoia_client_ip = client_ip
        return self.get_response(request)


class SecurityHeadersMiddleware:
    """Attach strict CSP, anti-framing, and cache-control headers."""

    CSP = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        response.setdefault('X-Content-Type-Options', 'nosniff')
        response.setdefault('Referrer-Policy', 'no-referrer')
        response.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
        response.setdefault('Cross-Origin-Resource-Policy', 'same-site')
        response.setdefault('X-Frame-Options', 'DENY')
        response.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
        response.setdefault('Content-Security-Policy', self.CSP)
        if request.path.startswith('/api/'):
            response.setdefault('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
            response.setdefault('Pragma', 'no-cache')
        return response
