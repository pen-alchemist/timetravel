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
from django.http import HttpResponse
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import ensure_csrf_cookie
from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView, exception_handler as drf_exception_handler

from backend.security import ip_prefix, ua_fingerprint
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
    logger.exception('Unhandled API error')
    return Response({'status': 'error', 'error': 'Internal server error.'}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)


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
        authenticated = bool(request.session.get('admin_authenticated'))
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
        username = (request.data.get('username') or 'admin').strip()[:64]
        password = request.data.get('password') or ''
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


class AuthLoginView(APIView):
    permission_classes = [AllowAny]
    throttle_scope = 'auth'

    def post(self, request):
        cfg = ParanoiaSettings.get_solo()
        ip = _client_ip(request)
        attempt, _ = LoginAttempt.objects.get_or_create(ip_address=ip)

        if cfg.bruteforce_lockout and attempt.is_locked():
            log_audit('warning', 'auth', 'Blocked login attempt from locked-out IP', client_ip=ip)
            return Response(
                {'status': 'error', 'error': 'Too many failed login attempts. Account temporarily locked.'},
                status=429,
            )

        username = (request.data.get('username') or '').strip()
        password = request.data.get('password') or ''
        totp_code = (request.data.get('totp_code') or '').strip()

        acc = AdminAccount.objects.filter(username=username).first()
        if not acc or not check_password(password, acc.password_hash):
            attempt.failed_count += 1
            attempt.last_attempt = timezone.now()
            if cfg.bruteforce_lockout and attempt.failed_count >= max(1, cfg.max_login_attempts):
                attempt.locked_until = timezone.now() + timedelta(minutes=max(1, cfg.lockout_minutes))
            attempt.save()
            log_audit('warning', 'auth', f'Failed login for "{username or "<empty>"}"', actor=username or 'unknown', client_ip=ip)
            return Response({'status': 'error', 'error': 'Invalid credentials.'}, status=401)

        if acc.totp_enabled and cfg.require_totp_if_configured:
            if not totp_code:
                return Response({'status': 'totp_required', 'error': 'Two-factor authentication code required.'}, status=401)
            if not verify_totp(acc.totp_secret, totp_code):
                attempt.failed_count += 1
                attempt.last_attempt = timezone.now()
                attempt.save()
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
            'net_recv_mb': round(io.bytes_recv / (1024 ** 2), 2),
            'net_sent_mb': round(io.bytes_sent / (1024 ** 2), 2),
            'packets_recv': io.packets_recv,
            'packets_sent': io.packets_sent,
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
        interface = (request.data.get('interface') or '').strip()
        bpf_filter = (request.data.get('bpf_filter') or '').strip()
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
        paused = bool(request.data.get('paused', True))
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
            data = capture_engine.query_packets(display_filter=display_filter, offset=offset, limit=limit)
        except ValueError as exc:
            return Response({'status': 'error', 'error': f'Invalid display filter: {exc}'}, status=400)
        return Response(data)


class CaptureFilterValidateView(APIView):
    throttle_scope = 'read'

    def post(self, request):
        expr = request.data.get('filter', '')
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
        raw = build_pcap_bytes(packets)
        log_audit('info', 'export', f'Exported {len(packets)} packets to PCAP', actor=_actor(request), client_ip=_client_ip(request))
        resp = HttpResponse(raw, content_type='application/vnd.tcpdump.pcap')
        resp['Content-Disposition'] = 'attachment; filename="timetravel-capture.pcap"'
        return resp


class AnalyticsView(APIView):
    throttle_scope = 'read'

    def get(self, request):
        return Response(capture_engine.analytics())


class ParanoiaSettingsView(APIView):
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
        changes = []
        for field in self.BOOL_FIELDS:
            if field in request.data:
                raw_value = request.data[field]
                if not isinstance(raw_value, bool):
                    return Response({'status': 'error', 'error': f'{field} must be a JSON boolean.'}, status=400)
                new_val = raw_value
                if getattr(cfg, field) != new_val:
                    setattr(cfg, field, new_val)
                    changes.append(f'{field}={new_val}')

        if 'ip_allowlist' in request.data:
            raw_list = str(request.data['ip_allowlist'] or '').strip()
            for entry in [e.strip() for e in raw_list.split(',') if e.strip()]:
                try:
                    ipaddress.ip_network(entry, strict=False)
                except ValueError:
                    return Response({'status': 'error', 'error': f'Invalid CIDR/IP in allowlist: "{entry}"'}, status=400)
            if cfg.ip_allowlist != raw_list:
                cfg.ip_allowlist = raw_list
                changes.append('ip_allowlist updated')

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
                if isinstance(request.data[field], bool):
                    return Response({'status': 'error', 'error': f'Invalid integer for {field}.'}, status=400)
                try:
                    val = int(request.data[field])
                except (TypeError, ValueError):
                    return Response({'status': 'error', 'error': f'Invalid integer for {field}.'}, status=400)
                if not (lo <= val <= hi):
                    return Response({'status': 'error', 'error': f'{field} must be between {lo} and {hi}.'}, status=400)
                if getattr(cfg, field) != val:
                    setattr(cfg, field, val)
                    changes.append(f'{field}={val}')

        cfg.save()
        if changes:
            log_audit(
                'warning' if any('=False' in c for c in changes) else 'info',
                'settings',
                'Updated Paranoia Settings',
                actor=_actor(request),
                client_ip=_client_ip(request),
                detail=', '.join(changes),
            )
        data = cfg.to_dict()
        data['paranoia'] = _paranoia_summary(cfg)
        return Response(data)


class ChangePasswordView(APIView):
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        cur = request.data.get('current_password') or ''
        new = request.data.get('new_password') or ''
        if not check_password(cur, acc.password_hash):
            return Response({'status': 'error', 'error': 'Current password is incorrect.'}, status=401)
        if len(new) < 12:
            return Response({'status': 'error', 'error': 'New password must be at least 12 characters.'}, status=400)
        acc.password_hash = make_password(new)
        acc.save(update_fields=['password_hash'])
        log_audit('info', 'auth', 'Administrator password changed', actor=acc.username, client_ip=_client_ip(request))
        return Response({'status': 'ok'})


class TotpSetupView(APIView):
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        secret = generate_totp_secret()
        acc.totp_secret = secret
        acc.totp_enabled = False
        acc.save(update_fields=['totp_secret', 'totp_enabled'])
        return Response({'secret': secret, 'otpauth_uri': get_totp_uri(secret, acc.username)})


class TotpEnableView(APIView):
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc or not acc.totp_secret:
            return Response({'status': 'error', 'error': 'Run TOTP setup first.'}, status=400)
        code = (request.data.get('code') or '').strip()
        if not verify_totp(acc.totp_secret, code):
            return Response({'status': 'error', 'error': 'Invalid 6-digit verification code.'}, status=400)
        acc.totp_enabled = True
        acc.save(update_fields=['totp_enabled'])
        log_audit('info', 'security', 'Enabled TOTP two-factor authentication', actor=acc.username, client_ip=_client_ip(request))
        return Response({'status': 'ok', 'totp_enabled': True})


class TotpDisableView(APIView):
    throttle_scope = 'settings'

    def post(self, request):
        username = _actor(request)
        acc = AdminAccount.objects.filter(username=username).first() or AdminAccount.objects.first()
        if not acc:
            return Response({'status': 'error', 'error': 'No administrator account exists.'}, status=404)
        password = request.data.get('password') or ''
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
