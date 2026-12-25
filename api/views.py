"""REST API views for timetravel Wireshark-in-browser console."""
import ipaddress
import logging
import shutil
import socket
import time
from datetime import timedelta

import psutil
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import RequestDataTooBig
from django.db import transaction
from django.db.models import F
from django.http import HttpResponse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework import status
from rest_framework.exceptions import AuthenticationFailed, ParseError
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView, exception_handler as drf_exception_handler

from backend.security import ip_prefix, ua_fingerprint
from .authentication import ParanoiaAuthPermission
from .capture import capture_engine, list_interfaces
from .dissector import build_pcap_bytes
from .filters import compile_display_filter
from .models import AdminAccount, AuditEvent, LoginAttempt, ParanoiaSettings, log_audit
from .totp import generate_totp_secret, get_totp_uri, verify_totp

logger = logging.getLogger('api')
_START_TIME = time.time()


def api_exception_handler(exc, context):
    if isinstance(exc, RequestDataTooBig):
        return Response({'status': 'error', 'error': 'Request body too large.'}, status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE)
    response = drf_exception_handler(exc, context)
    if response is not None:
        detail = response.data.get('detail') if isinstance(response.data, dict) else response.data
        return Response({'status': 'error', 'error': str(detail or 'Request failed.')}, status=response.status_code)
    logger.error('Unhandled API error (%s)', type(exc).__name__)
    return Response({'status': 'error', 'error': 'Internal server error.'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


def _string(request, key):
    if not isinstance(request.data, dict) or not isinstance(request.data.get(key, ''), str):
        raise ParseError(f'{key} must be a string.')
    return request.data.get(key, '')


def _client_ip(request) -> str:
    return getattr(request, 'paranoia_client_ip', '') or request.META.get('REMOTE_ADDR', '')


def _actor(request) -> str:
    return request.session.get('admin_username') or 'anonymous'


def _paranoia_summary(cfg: ParanoiaSettings) -> dict:
    flags = [
        cfg.enforce_auth,
        cfg.require_totp_if_configured,
        cfg.idle_auto_lock,
        cfg.session_ip_ua_binding,
        cfg.bruteforce_lockout,
        cfg.exclude_management_traffic,
        cfg.redact_payloads,
        cfg.memory_only_buffer,
        cfg.disable_pcap_export,
        cfg.strict_bpf_validation,
        cfg.disable_promiscuous_mode,
        cfg.mask_process_names,
    ]
    active = sum(1 for f in flags if f)
    return {'active': active, 'total': len(flags), 'all_on': active == len(flags)}


@method_decorator(ensure_csrf_cookie, name='dispatch')
class HealthView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'read'

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        return Response({
            'status': 'ok',
            'service': 'timetravel',
            'uptime': round(time.time() - _START_TIME, 1),
            'enforce_auth': cfg.enforce_auth,
            'needs_setup': not AdminAccount.objects.exists(),
            'paranoia': _paranoia_summary(cfg),
            'tools': {
                'tcpdump': bool(shutil.which('tcpdump')),
                'tshark': bool(shutil.which('tshark')),
            },
        })


@method_decorator(ensure_csrf_cookie, name='dispatch')
class AuthStatusView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'read'

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        needs_setup = not AdminAccount.objects.exists()
        try:
            authenticated = ParanoiaAuthPermission.valid_session(request, cfg, refresh=False)
        except AuthenticationFailed:
            authenticated = False
        username = request.session.get('admin_username', '') if authenticated else ''
        totp_enabled = False
        if username:
            acc = AdminAccount.objects.filter(username=username).first()
            totp_enabled = bool(acc and acc.totp_enabled)
        return Response({
            'authenticated': authenticated if cfg.enforce_auth else True,
            'session_authenticated': authenticated,
            'username': username or ('paranoia-off' if not cfg.enforce_auth else ''),
            'totp_enabled': totp_enabled,
            'enforce_auth': cfg.enforce_auth,
            'needs_setup': needs_setup,
            'paranoia': _paranoia_summary(cfg),
        })


class AuthSetupView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'

    def post(self, request):
        if AdminAccount.objects.exists():
            return Response({'status': 'error', 'error': 'Administrator account already initialized.'}, status=403)
        username = (_string(request, 'username') or 'admin').strip()[:64]
        password = _string(request, 'password')
        if not username or len(username) < 3:
            return Response({'status': 'error', 'error': 'Username must be at least 3 characters.'}, status=400)
        if len(password) < 12:
            return Response({'status': 'error', 'error': 'Paranoia policy requires a password of at least 12 characters.'}, status=400)

        acc = AdminAccount.objects.create(username=username, password_hash=make_password(password))
        ip = _client_ip(request)
        _establish_session(request, acc.username, ip)
        log_audit('info', 'auth', f'Initial admin account "{acc.username}" created via web setup', actor=acc.username, client_ip=ip)
        return Response({'status': 'ok', 'username': acc.username})


def _establish_session(request, username: str, client_ip: str):
    request.session.cycle_key()
    request.session['admin_authenticated'] = True
    request.session['admin_username'] = username
    request.session['last_activity'] = time.time()
    request.session['ip_prefix'] = ip_prefix(client_ip)
    request.session['ua_hash'] = ua_fingerprint(request)


def _record_failure(attempt, cfg, now):
    # Increment in the database so concurrent failures cannot overwrite each other.
    with transaction.atomic():
        attempts = LoginAttempt.objects.filter(pk=attempt.pk)
        attempts.update(failed_count=F('failed_count') + 1, last_attempt=now)
        if cfg.bruteforce_lockout:
            attempts.filter(failed_count__gte=max(1, cfg.max_login_attempts)).update(
                locked_until=now + timedelta(minutes=max(1, cfg.lockout_minutes)),
            )


class AuthLoginView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'

    def post(self, request):
        cfg = ParanoiaSettings.get_solo()
        ip = _client_ip(request)
        attempt, _ = LoginAttempt.objects.get_or_create(ip_address=ip)

        now = timezone.now()
        if attempt.locked_until and attempt.locked_until <= now:
            LoginAttempt.objects.filter(pk=attempt.pk, locked_until__lte=now).update(
                failed_count=0, locked_until=None,
            )
            attempt.refresh_from_db()
        if cfg.bruteforce_lockout and attempt.locked_until and now < attempt.locked_until:
            log_audit('warning', 'auth', 'Blocked login attempt from locked-out IP', client_ip=ip)
            return Response(
                {'status': 'error', 'error': 'Too many failed login attempts. Account temporarily locked.'},
                status=429,
            )

        username = _string(request, 'username').strip()
        password = _string(request, 'password')
        totp_code = _string(request, 'totp_code').strip()

        acc = AdminAccount.objects.filter(username=username).first()
        if not acc or not check_password(password, acc.password_hash):
            _record_failure(attempt, cfg, now)
            log_audit('warning', 'auth', f'Failed login for "{username or "<empty>"}"', actor=username or 'unknown', client_ip=ip)
            return Response({'status': 'error', 'error': 'Invalid credentials.'}, status=401)

        if acc.totp_enabled and cfg.require_totp_if_configured:
            if not totp_code:
                return Response({'status': 'totp_required', 'error': 'Two-factor authentication code required.'}, status=401)
            if not verify_totp(acc.totp_secret, totp_code):
                _record_failure(attempt, cfg, now)
                log_audit('warning', 'auth', f'Invalid TOTP code for "{acc.username}"', actor=acc.username, client_ip=ip)
                return Response({'status': 'error', 'error': 'Invalid two-factor authentication code.'}, status=401)

        attempt.failed_count = 0
        attempt.locked_until = None
        attempt.save()
        acc.last_login_at = timezone.now()
        acc.save(update_fields=['last_login_at'])

        _establish_session(request, acc.username, ip)
        log_audit('info', 'auth', f'Admin "{acc.username}" signed in', actor=acc.username, client_ip=ip)
        return Response({'status': 'ok', 'username': acc.username, 'totp_enabled': acc.totp_enabled})


class AuthLogoutView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'

    def post(self, request):
        actor = _actor(request)
        ip = _client_ip(request)
        request.session.flush()
        log_audit('info', 'auth', 'Admin signed out', actor=actor, client_ip=ip)
        return Response({'status': 'ok'})


class DashboardView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        io = psutil.net_io_counters()
        mem = psutil.virtual_memory()
        try:
            conns = psutil.net_connections(kind='inet')
            established = sum(1 for c in conns if c.status == 'ESTABLISHED')
            listening = sum(1 for c in conns if c.status == 'LISTEN')
        except (psutil.AccessDenied, OSError, RuntimeError):
            established = None
            listening = None

        events = [e.to_dict() for e in AuditEvent.objects.all()[:12]]
        return Response({
            'uptime': round(time.time() - _START_TIME, 1),
            'cpu': psutil.cpu_percent(interval=None),
            'cpu_cores': psutil.cpu_count(logical=True),
            'memory': round(mem.used / (1024 ** 3), 2),
            'memory_total': round(mem.total / (1024 ** 3), 2),
            'memory_percent': mem.percent,
            'net_recv_mb': round(io.bytes_recv / (1024 ** 2), 2) if io else None,
            'net_sent_mb': round(io.bytes_sent / (1024 ** 2), 2) if io else None,
            'packets_recv': getattr(io, 'packets_recv', None),
            'packets_sent': getattr(io, 'packets_sent', None),
            'established_connections': established,
            'listening_ports': listening,
            'capture': capture_engine.status(),
            'paranoia': _paranoia_summary(cfg),
            'analytics': capture_engine.analytics(),
            'events': events,
        })


class InterfacesView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        return Response({'interfaces': list_interfaces()})


class SocketsView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        rows = []
        restricted = False
        try:
            conns = psutil.net_connections(kind='inet')
            for c in conns[:300]:
                proc_name = ''
                pid_val = c.pid
                if cfg.mask_process_names:
                    proc_name = '[MASKED BY PARANOIA]'
                    pid_val = None
                elif c.pid:
                    try:
                        proc_name = psutil.Process(c.pid).name()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        proc_name = ''
                rows.append({
                    'proto': 'TCP' if c.type == socket.SOCK_STREAM else 'UDP',
                    'local_ip': c.laddr.ip if c.laddr else '',
                    'local_port': c.laddr.port if c.laddr else None,
                    'remote_ip': c.raddr.ip if c.raddr else '',
                    'remote_port': c.raddr.port if c.raddr else None,
                    'status': c.status,
                    'pid': pid_val,
                    'process': proc_name,
                })
        except (psutil.AccessDenied, OSError, RuntimeError):
            restricted = True
        return Response({'sockets': rows, 'restricted': restricted, 'masked': cfg.mask_process_names})


class CaptureStatusView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        return Response(capture_engine.status())


class CaptureStartView(APIView):
    throttle_scope = 'capture'

    def post(self, request):
        interface = _string(request, 'interface').strip()
        bpf_filter = _string(request, 'bpf_filter').strip()
        try:
            capture_engine.start(interface, bpf_filter, actor=_actor(request), client_ip=_client_ip(request))
        except ValueError as exc:
            return Response({'status': 'error', 'error': str(exc)}, status=400)
        return Response(capture_engine.status())


class CaptureStopView(APIView):
    throttle_scope = 'capture'

    def post(self, request):
        capture_engine.stop(actor=_actor(request), client_ip=_client_ip(request))
        return Response(capture_engine.status())


class CapturePauseView(APIView):
    throttle_scope = 'capture'

    def post(self, request):
        if not isinstance(request.data, dict) or not isinstance(request.data.get('paused', True), bool):
            raise ParseError('paused must be a JSON boolean.')
        paused = request.data.get('paused', True)
        capture_engine.set_paused(paused)
        return Response(capture_engine.status())


class CaptureClearView(APIView):
    throttle_scope = 'capture'

    def post(self, request):
        capture_engine.clear(actor=_actor(request), client_ip=_client_ip(request))
        return Response(capture_engine.status())


class CapturePacketsView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        display_filter = request.query_params.get('filter', '')
        try:
            offset = max(0, int(request.query_params.get('offset', 0)))
            limit = max(1, min(500, int(request.query_params.get('limit', 200))))
        except ValueError:
            return Response({'status': 'error', 'error': 'Invalid pagination parameters.'}, status=400)
        try:
            data = capture_engine.query_packets(
                display_filter=display_filter, offset=offset, limit=limit,
                latest=request.query_params.get('latest') == '1',
            )
        except ValueError as exc:
            return Response({'status': 'error', 'error': f'Invalid display filter: {exc}'}, status=400)
        return Response(data)


class CaptureFilterValidateView(APIView):
    throttle_scope = 'read'

    def post(self, request):
        expr = _string(request, 'filter')
        try:
            compile_display_filter(expr)
            return Response({'valid': True})
        except ValueError as exc:
            return Response({'valid': False, 'error': str(exc)})


class CapturePacketDetailView(APIView):
    throttle_scope = 'read'

    def get(self, request, number: int):
        pkt = capture_engine.get_packet(number)
        if not pkt:
            return Response({'status': 'error', 'error': 'Packet not found in ring buffer.'}, status=404)
        return Response(pkt)


class CaptureStreamView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        stream_id = (request.query_params.get('stream_id') or '').strip()
        if not stream_id:
            return Response({'status': 'error', 'error': 'stream_id is required.'}, status=400)
        return Response({'stream_id': stream_id, 'segments': capture_engine.follow_stream(stream_id)})


class CaptureExportPcapView(APIView):
    throttle_scope = 'capture'

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        if cfg.disable_pcap_export:
            log_audit(
                'warning',
                'export',
                'Blocked PCAP export attempt (Paranoia Mode)',
                actor=_actor(request),
                client_ip=_client_ip(request),
            )
            return Response(
                {'status': 'error', 'error': 'PCAP export is disabled by Paranoia Mode. Turn off "Disable PCAP Export" in Settings to allow downloads.'},
                status=403,
            )
        packets = capture_engine.get_all_packets()
        try:
            raw = build_pcap_bytes(packets)
        except ValueError as exc:
            return Response({'status': 'error', 'error': str(exc)}, status=409)
        log_audit('info', 'export', f'Exported {len(packets)} packets to PCAP', actor=_actor(request), client_ip=_client_ip(request))
        resp = HttpResponse(raw, content_type='application/vnd.tcpdump.pcap')
        resp['Content-Disposition'] = 'attachment; filename="timetravel-capture.pcap"'
        return resp


class AnalyticsView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        return Response(capture_engine.analytics())


class ParanoiaSettingsView(APIView):
    requires_admin = True
    throttle_scope = 'settings'

    BOOL_FIELDS = (
        'enforce_auth', 'require_totp_if_configured', 'idle_auto_lock',
        'session_ip_ua_binding', 'bruteforce_lockout', 'exclude_management_traffic',
        'redact_payloads', 'memory_only_buffer', 'disable_pcap_export',
        'strict_bpf_validation', 'disable_promiscuous_mode', 'mask_process_names',
        'trust_proxy_headers',
    )

    def get(self, request):
        cfg = ParanoiaSettings.get_solo()
        data = cfg.to_dict()
        data['paranoia'] = _paranoia_summary(cfg)
        return Response(data)

    def put(self, request):
        cfg = ParanoiaSettings.get_solo()
        if not isinstance(request.data, dict):
            raise ParseError('Settings must be a JSON object.')
        changes = {}
        for field in self.BOOL_FIELDS:
            if field in request.data:
                raw_value = request.data[field]
                if not isinstance(raw_value, bool):
                    return Response({'status': 'error', 'error': f'{field} must be a JSON boolean.'}, status=400)
                new_val = raw_value
                if getattr(cfg, field) != new_val:
                    setattr(cfg, field, new_val)
                    changes[field] = f'{field}={new_val}'

        if 'ip_allowlist' in request.data:
            raw_list = _string(request, 'ip_allowlist').strip()
            for entry in [e.strip() for e in raw_list.split(',') if e.strip()]:
                try:
                    ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    return Response({'status': 'error', 'error': f'Invalid CIDR/IP in allowlist: "{entry}"'}, status=400)
            if cfg.ip_allowlist != raw_list:
                cfg.ip_allowlist = raw_list
                changes['ip_allowlist'] = 'ip_allowlist updated'

        int_bounds = {
            'idle_timeout_minutes': (1, 1440),
            'max_login_attempts': (1, 50),
            'lockout_minutes': (1, 1440),
            'ring_buffer_size': (100, 20000),
            'max_capture_seconds': (10, 86400),
            'management_port': (1, 65535),
        }
        for field, (lo, hi) in int_bounds.items():
            if field in request.data:
                if isinstance(request.data[field], (bool, float)):
                    return Response({'status': 'error', 'error': f'Invalid integer for {field}.'}, status=400)
                try:
                    val = int(request.data[field])
                except (TypeError, ValueError):
                    return Response({'status': 'error', 'error': f'Invalid integer for {field}.'}, status=400)
                if not (lo <= val <= hi):
                    return Response({'status': 'error', 'error': f'{field} must be between {lo} and {hi}.'}, status=400)
                if getattr(cfg, field) != val:
                    setattr(cfg, field, val)
                    changes[field] = f'{field}={val}'

        restart = False
        if changes:
            restart = capture_engine.save_settings(cfg, set(changes), actor=_actor(request), client_ip=_client_ip(request))
            log_audit(
                'warning' if any('=False' in c for c in changes.values()) else 'info',
                'settings',
                'Updated Paranoia Settings',
                actor=_actor(request),
                client_ip=_client_ip(request),
                detail=', '.join(changes.values()),
            )
        data = cfg.to_dict()
        if restart:
            data['capture_stopped'] = True
        data['paranoia'] = _paranoia_summary(cfg)
        return Response(data)


class ChangePasswordView(APIView):
    requires_admin = True
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        cur = _string(request, 'current_password')
        new = _string(request, 'new_password')
        if not check_password(cur, acc.password_hash):
            return Response({'status': 'error', 'error': 'Current password is incorrect.'}, status=401)
        if len(new) < 12:
            return Response({'status': 'error', 'error': 'New password must be at least 12 characters.'}, status=400)
        acc.password_hash = make_password(new)
        acc.save(update_fields=['password_hash'])
        log_audit('info', 'auth', 'Administrator password changed', actor=acc.username, client_ip=_client_ip(request))
        return Response({'status': 'ok'})


class TotpSetupView(APIView):
    requires_admin = True
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        if acc.totp_enabled:
            return Response({'status': 'error', 'error': 'Disable the current factor before setup.'}, status=409)
        secret = generate_totp_secret()
        acc.totp_secret = secret
        acc.totp_enabled = False
        acc.save(update_fields=['totp_secret', 'totp_enabled'])
        return Response({'secret': secret, 'otpauth_uri': get_totp_uri(secret, acc.username)})


class TotpEnableView(APIView):
    requires_admin = True
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc or not acc.totp_secret:
            return Response({'status': 'error', 'error': 'Run TOTP setup first.'}, status=400)
        code = _string(request, 'code').strip()
        if not verify_totp(acc.totp_secret, code):
            return Response({'status': 'error', 'error': 'Invalid 6-digit verification code.'}, status=400)
        acc.totp_enabled = True
        acc.save(update_fields=['totp_enabled'])
        log_audit('info', 'security', 'Enabled TOTP two-factor authentication', actor=acc.username, client_ip=_client_ip(request))
        return Response({'status': 'ok', 'totp_enabled': True})


class TotpDisableView(APIView):
    requires_admin = True
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        password = _string(request, 'password')
        if not check_password(password, acc.password_hash):
            return Response({'status': 'error', 'error': 'Password verification failed.'}, status=401)
        acc.totp_enabled = False
        acc.totp_secret = ''
        acc.save(update_fields=['totp_enabled', 'totp_secret'])
        log_audit('warning', 'security', 'Disabled TOTP two-factor authentication', actor=acc.username, client_ip=_client_ip(request))
        return Response({'status': 'ok', 'totp_enabled': False})


class AuditLogView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        try:
            limit = max(1, min(200, int(request.query_params.get('limit', 50))))
        except ValueError:
            limit = 50
        events = [e.to_dict() for e in AuditEvent.objects.all()[:limit]]
        return Response({'events': events})
