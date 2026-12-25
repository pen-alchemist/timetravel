"""Behavioral checks at the session, settings and capture boundaries."""
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

import allure
import pytest
from django.contrib.sessions.models import Session
from django.utils import timezone
from rest_framework.test import APIClient

from api.models import AdminAccount, AuditEvent, LoginAttempt, ParanoiaSettings
from api.totp import _totp_at

pytestmark = [pytest.mark.security, pytest.mark.security_dynamic, pytest.mark.django_db,
              allure.feature('Paranoia controls')]

CONTROLS = (
    'enforce_auth', 'require_totp_if_configured', 'idle_auto_lock',
    'session_ip_ua_binding', 'bruteforce_lockout', 'exclude_management_traffic',
    'redact_payloads', 'memory_only_buffer', 'disable_pcap_export',
    'strict_bpf_validation', 'disable_promiscuous_mode', 'mask_process_names',
)


def update(client, **patch):
    response = client.put('/api/settings/', patch, format='json')
    assert response.status_code == 200
    return response.json()


def test_fresh_install_and_independent_switches(db, admin_credentials):
    assert not ParanoiaSettings.objects.exists()
    client = APIClient()
    assert client.post('/api/auth/setup/', admin_credentials, format='json').status_code == 200
    original = client.get('/api/settings/').json()
    assert all(original[key] is True for key in CONTROLS)
    assert (original['idle_timeout_minutes'], original['max_login_attempts'], original['lockout_minutes']) == (15, 5, 15)
    for key in CONTROLS:
        for enabled in (False, True):
            changed = update(client, **{key: enabled})
            persisted = ParanoiaSettings.objects.get().to_dict()
            reread = client.get('/api/settings/').json()
            assert changed == reread
            assert changed['paranoia']['active'] == 11 + enabled
            for other in CONTROLS:
                assert persisted[other] is changed[other] is (enabled or other != key)
            event = AuditEvent.objects.filter(category='settings').first()
            assert (event.actor, event.detail) == (admin_credentials['username'], f'{key}={enabled}')


@pytest.mark.parametrize('path', ['/api/auth/status/', '/api/capture/status/'])
def test_exact_idle_boundary_purges_session(authenticated_api_client, path):
    client = authenticated_api_client
    before = client.session
    with patch('api.authentication.time') as clock:
        clock.time.return_value = before['last_activity'] + 899
        assert client.get('/api/capture/status/', HTTP_X_PASSIVE_POLL='1').status_code == 200
        clock.time.return_value += 1
        response = client.get(path)
    if path == '/api/auth/status/':
        assert response.json()['session_authenticated'] is False
    else:
        assert response.status_code == 403
    assert not Session.objects.filter(session_key=before.session_key).exists()
    assert AuditEvent.objects.filter(message__contains='auto-locked').count() == 1


def test_idle_toggle_and_active_refresh(authenticated_api_client):
    client = authenticated_api_client
    update(client, idle_auto_lock=False)
    with patch('api.authentication.time') as clock:
        clock.time.return_value = client.session['last_activity'] + 901
        assert client.get('/api/capture/status/').status_code == 200
        update(client, idle_auto_lock=True)
        assert client.get('/api/capture/status/').status_code == 200
        clock.time.return_value += 899
        assert client.get('/api/capture/status/').status_code == 200
        assert client.session['last_activity'] == clock.time.return_value


@pytest.mark.parametrize('change', [dict(REMOTE_ADDR='192.0.3.1'), dict(HTTP_USER_AGENT='changed')])
def test_status_enforces_binding(db, admin_credentials, change):
    client = APIClient()
    client.post('/api/auth/setup/', admin_credentials, format='json', REMOTE_ADDR='192.0.2.1')
    assert client.get('/api/auth/status/', REMOTE_ADDR='192.0.2.22').json()['session_authenticated']
    key = client.session.session_key
    assert not client.get('/api/auth/status/', **{'REMOTE_ADDR': '192.0.2.2', **change}).json()['session_authenticated']
    assert not Session.objects.filter(session_key=key).exists()
    assert AuditEvent.objects.filter(message__contains='binding mismatch').count() == 1


def test_optional_telemetry_preserves_account_controls(authenticated_api_client):
    client = authenticated_api_client
    update(client, enforce_auth=False, session_ip_ua_binding=False)
    guest = APIClient()
    assert guest.get('/api/capture/status/').status_code == 200
    assert guest.get('/api/dashboard/').status_code == 200
    assert guest.get('/api/capture/export/').status_code == 403
    assert guest.put('/api/settings/', {'disable_pcap_export': False}, format='json').status_code == 403
    assert guest.post('/api/settings/totp/setup/').status_code == 403
    assert client.get('/api/settings/', HTTP_USER_AGENT='changed').status_code == 200
    update(client, enforce_auth=True)
    assert guest.get('/api/capture/status/').status_code == 403


def _configure_totp(client):
    secret = client.post('/api/settings/totp/setup/').json()['secret']
    code = _totp_at(secret, 100)
    with patch('api.totp.time', SimpleNamespace(time=lambda: 3000)):
        assert client.post('/api/settings/totp/enable/', {'code': code}, format='json').status_code == 200
    return code


def test_repeated_totp_setup_preserves_factor(authenticated_api_client):
    client = authenticated_api_client
    _configure_totp(client)
    original = AdminAccount.objects.get()
    assert client.post('/api/settings/totp/setup/').status_code == 409
    current = AdminAccount.objects.get()
    assert current.totp_enabled and current.totp_secret == original.totp_secret


@pytest.mark.parametrize('factor', ['password', 'totp'])
def test_five_failures_and_new_window(authenticated_api_client, admin_credentials, factor):
    client = authenticated_api_client
    good = {**admin_credentials, 'totp_code': _configure_totp(client)}
    bad = {**good, 'totp_code' if factor == 'totp' else 'password': 'invalid'}
    client.post('/api/auth/logout/')
    now = timezone.now()

    def login(data):
        return client.post('/api/auth/login/', data, format='json').status_code

    with patch('api.views.timezone', SimpleNamespace(now=lambda: now)), \
            patch('api.totp.time', SimpleNamespace(time=lambda: 3000)):
        for count in range(1, 6):
            assert login(bad) == 401
            assert LoginAttempt.objects.get().failed_count == count
        assert login(good) == 429
        now += timedelta(minutes=15)
        assert login(bad) == 401
        assert LoginAttempt.objects.get().failed_count == 1
        assert login(good) == 200
        assert LoginAttempt.objects.get().failed_count == 0


def test_lockout_and_second_factor_opt_out(authenticated_api_client, admin_credentials):
    client = authenticated_api_client
    _configure_totp(client)
    update(client, require_totp_if_configured=False, bruteforce_lockout=False)
    client.post('/api/auth/logout/')
    for _ in range(6):
        assert client.post('/api/auth/login/', {}, format='json').status_code == 401
    assert client.post('/api/auth/login/', admin_credentials, format='json').status_code == 200
    assert AdminAccount.objects.get().totp_enabled


def test_blocked_export_audited_and_read_only_log(authenticated_api_client, admin_credentials):
    client = authenticated_api_client
    assert client.get('/api/capture/export/').status_code == 403
    event = AuditEvent.objects.get(category='export')
    assert event.actor == admin_credentials['username']
    assert event.level == 'warning' and 'Blocked PCAP' in event.message
    assert client.delete('/api/audit/').status_code == 405
    assert client.put('/api/audit/', {}, format='json').status_code == 405
    assert client.get('/api/audit/').json()['events'][0] == event.to_dict()


def test_rejected_request_has_protective_headers():
    response = APIClient().get('/api/health/', REMOTE_ADDR='192.0.2.1', HTTP_X_REAL_IP='192.0.2.2')
    assert response.status_code == 403
    assert 'no-store' in response.get('Cache-Control', '')
    assert "frame-ancestors 'none'" in response.get('Content-Security-Policy', '')


def test_console_port_on_first_use(settings):
    settings.TIMETRAVEL_PORT = 8443
    assert ParanoiaSettings.get_solo().management_port == 8443


@pytest.mark.parametrize('path,data', [
    ('capture/start', {'interface': 123}),
    ('capture/pause', {'paused': 'false'}),
    ('auth/login', {'username': 123}),
    ('settings/totp/enable', {'code': 123}),
])
def test_bad_input_is_a_client_error(authenticated_api_client, path, data):
    assert authenticated_api_client.post(f'/api/{path}/', data, format='json').status_code == 400


def test_firewall_policy_failure_denies_request(authenticated_api_client):
    from django.db import OperationalError

    with patch.object(ParanoiaSettings, 'get_solo', side_effect=OperationalError):
        response = authenticated_api_client.get('/api/capture/status/')
    assert response.status_code == 503
    assert 'running' not in response.json()


def test_audit_sink_failure_is_visible_without_details(caplog):
    from api.models import log_audit

    with patch('api.models.AuditEvent.objects.create', side_effect=RuntimeError('test-marker')):
        log_audit('info', 'system', 'test-marker')
    assert 'audit' in caplog.text.lower()
    assert 'test-marker' not in caplog.text


def test_rejected_settings_do_not_change_any_flag(authenticated_api_client):
    client = authenticated_api_client
    for patch_data in ({'management_port': 8000.5}, {'ip_allowlist': False}, {'ring_buffer_size': 20}):
        response = client.put('/api/settings/', {'disable_pcap_export': False, **patch_data}, format='json')
        assert response.status_code == 400
        assert ParanoiaSettings.get_solo().disable_pcap_export
        assert not AuditEvent.objects.filter(category='settings').exists()
