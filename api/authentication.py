"""Paranoia authentication and session-binding enforcement."""
import hmac
import time

from django.conf import settings
from rest_framework.authentication import SessionAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import BasePermission

from backend.security import ip_prefix, ua_fingerprint
from .models import AdminAccount, ParanoiaSettings, log_audit


class CsrfSessionAuthentication(SessionAuthentication):
    """SessionAuthentication that enforces CSRF on unsafe methods."""

    def authenticate(self, request):
        # Rely on Django's session middleware; DRF's default expects a Django
        # auth User on request._request.user, whereas we track AdminAccount in
        # request.session['admin_username'].
        user = getattr(request._request, 'user', None)
        if request.method not in ('GET', 'HEAD', 'OPTIONS', 'TRACE'):
            self.enforce_csrf(request)
        return (user, None)


class ParanoiaAuthPermission(BasePermission):
    """Require an authenticated, non-expired, IP/UA-bound admin session."""

    message = 'Authentication required. Please sign in.'

    def has_permission(self, request, view):
        cfg = ParanoiaSettings.get_solo()

        # Optional CLI automation token (disabled by default)
        if getattr(settings, 'ALLOW_CLI_TOKEN', False):
            token = (request.headers.get('X-API-Token') or '').strip()
            expected = getattr(settings, 'API_TOKEN', '')
            if token and expected and hmac.compare_digest(token, expected):
                return True

        if not cfg.enforce_auth and not getattr(view, 'requires_admin', False):
            return True
        return self.valid_session(request, cfg)

    @staticmethod
    def valid_session(request, cfg, *, refresh=True):
        sess = request.session
        if not sess.get('admin_authenticated'):
            return False

        now = time.time()
        last = float(sess.get('last_activity', 0))
        timeout_sec = max(1, cfg.idle_timeout_minutes) * 60
        if cfg.idle_auto_lock and (not last or now - last >= timeout_sec):
            username = sess.get('admin_username', 'admin')
            sess.flush()
            log_audit(
                'warning', 'auth', 'Session auto-locked due to inactivity',
                actor=username, client_ip=getattr(request, 'paranoia_client_ip', ''),
            )
            raise AuthenticationFailed('Session locked due to inactivity. Please sign in again.')

        # Session IP-prefix & User-Agent binding
        if cfg.session_ip_ua_binding:
            client_ip = getattr(request, 'paranoia_client_ip', '') or request.META.get('REMOTE_ADDR', '')
            cur_prefix = ip_prefix(client_ip)
            cur_ua = ua_fingerprint(request)
            bound_prefix = sess.get('ip_prefix', '')
            bound_ua = sess.get('ua_hash', '')
            if (bound_prefix and cur_prefix != bound_prefix) or (bound_ua and cur_ua != bound_ua):
                username = sess.get('admin_username', 'admin')
                sess.flush()
                log_audit(
                    'critical',
                    'security',
                    'Session terminated: IP/User-Agent binding mismatch',
                    actor=username,
                    client_ip=client_ip,
                    detail=f'expected={bound_prefix}/{bound_ua}, got={cur_prefix}/{cur_ua}',
                )
                raise AuthenticationFailed('Session terminated by paranoia binding policy.')

        # Verify admin account still exists
        username = sess.get('admin_username')
        if not username or not AdminAccount.objects.filter(username=username).exists():
            sess.flush()
            return False

        if refresh and request.headers.get('X-Passive-Poll') != '1' and now - last >= 5:
            sess['last_activity'] = now
        return True
