import socket
import struct
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from api.capture import capture_engine
from api.models import AdminAccount, AuditEvent, LoginAttempt, ParanoiaSettings
from api.totp import _totp_at
from rest_framework.test import APIClient


pytestmark = [pytest.mark.api, pytest.mark.django_db]


@pytest.fixture
def client():
    return APIClient()


def test_health_and_auth_status_contract(client):
    health = client.get('/api/health/')
    status = client.get('/api/auth/status/')

    assert health.status_code == 200
    assert health.json()['paranoia'] == {'active': 12, 'total': 12, 'all_on': True}
    assert set(health.json()['tools']) == {'tcpdump', 'tshark'}
    assert status.json() == {
        'authenticated': False,
        'session_authenticated': False,
        'username': '',
        'totp_enabled': False,
        'enforce_auth': True,
        'needs_setup': True,
        'paranoia': {'active': 12, 'total': 12, 'all_on': True},
    }


def test_auth_status_when_enforcement_is_disabled(client, paranoia_defaults):
    paranoia_defaults.enforce_auth = False
    paranoia_defaults.save()
    response = client.get('/api/auth/status/')
    assert response.json()['authenticated'] is True
    assert response.json()['session_authenticated'] is False
    assert response.json()['username'] == 'paranoia-off'


@pytest.mark.parametrize('payload,error', [
    ({'username': 'ab', 'password': 'ParanoiaPassword123!'}, 'Username'),
    ({'username': 'admin', 'password': 'short'}, 'at least 12'),
])
def test_setup_rejects_invalid_credentials(client, payload, error):
    response = client.post('/api/auth/setup/', data=payload, format='json')
    assert response.status_code == 400
    assert error in response.json()['error']
    assert AdminAccount.objects.count() == 0


def test_setup_defaults_username_and_returns_auth_status(client):
    response = client.post('/api/auth/setup/', data={'password': 'ParanoiaPassword123!'}, format='json')
    assert response.status_code == 200
    assert response.json()['username'] == 'admin'
    status = client.get('/api/auth/status/').json()
    assert status['authenticated'] is True
    assert status['session_authenticated'] is True
    assert status['needs_setup'] is False


def test_login_rejects_bad_credentials_and_accepts_valid_credentials(client, admin_credentials):
    client.post('/api/auth/setup/', data=admin_credentials, format='json')
    client.post('/api/auth/logout/')

    bad = client.post('/api/auth/login/', data={**admin_credentials, 'password': 'incorrect-password'}, format='json')
    assert bad.status_code == 401
    assert bad.json()['error'] == 'Invalid credentials.'
    attempt = LoginAttempt.objects.get()
    assert attempt.failed_count == 1

    good = client.post('/api/auth/login/', data=admin_credentials, format='json')
    assert good.status_code == 200
    assert good.json()['username'] == admin_credentials['username']
    attempt.refresh_from_db()
    assert attempt.failed_count == 0
    assert AdminAccount.objects.get().last_login_at is not None


def test_bruteforce_lockout_blocks_even_valid_password(client, admin_credentials):
    client.post('/api/auth/setup/', data=admin_credentials, format='json')
    client.post('/api/auth/logout/')
    for _ in range(5):
        response = client.post('/api/auth/login/', data={**admin_credentials, 'password': 'wrong-password'}, format='json')
        assert response.status_code == 401

    locked = client.post('/api/auth/login/', data=admin_credentials, format='json')
    assert locked.status_code == 429
    assert LoginAttempt.objects.get().is_locked() is True


def test_expired_bruteforce_lockout_allows_login(client, admin_credentials):
    from django.utils import timezone
    from datetime import timedelta

    client.post('/api/auth/setup/', data=admin_credentials, format='json')
    client.post('/api/auth/logout/')
    LoginAttempt.objects.create(
        ip_address='127.0.0.1', failed_count=5,
        locked_until=timezone.now() - timedelta(seconds=1),
    )
    assert client.post('/api/auth/login/', data=admin_credentials, format='json').status_code == 200


def test_dashboard_contract_and_restricted_socket_metrics(authenticated_api_client):
    memory = SimpleNamespace(used=1024 ** 3, total=4 * 1024 ** 3, percent=25.0)
    io = SimpleNamespace(bytes_recv=1024 ** 2, bytes_sent=2 * 1024 ** 2, packets_recv=10, packets_sent=20)
    with patch('api.views.psutil.virtual_memory', return_value=memory), \
            patch('api.views.psutil.net_io_counters', return_value=io), \
            patch('api.views.psutil.cpu_percent', return_value=12.5), \
            patch('api.views.psutil.cpu_count', return_value=8), \
            patch('api.views.psutil.net_connections', side_effect=psutil.AccessDenied()):
        response = authenticated_api_client.get('/api/dashboard/')

    data = response.json()
    assert response.status_code == 200
    assert data['cpu'] == 12.5
    assert data['cpu_cores'] == 8
    assert data['memory'] == 1.0
    assert data['memory_total'] == 4.0
    assert data['established_connections'] is None
    assert data['listening_ports'] is None
    assert set(data['capture']) >= {'running', 'packet_count', 'tools'}
    assert data['paranoia']['all_on'] is True


def test_dashboard_counts_socket_states(authenticated_api_client):
    connections = [SimpleNamespace(status='ESTABLISHED'), SimpleNamespace(status='LISTEN'), SimpleNamespace(status='TIME_WAIT')]
    with patch('api.views.psutil.net_connections', return_value=connections):
        data = authenticated_api_client.get('/api/dashboard/').json()
    assert data['established_connections'] == 1
    assert data['listening_ports'] == 1


def test_interfaces_contract(authenticated_api_client):
    address = SimpleNamespace(family=socket.AF_INET, address='192.0.2.1')
    stats = SimpleNamespace(isup=True, speed=1000, mtu=1500)
    io = SimpleNamespace(bytes_sent=1, bytes_recv=2, packets_sent=3, packets_recv=4, errin=5, dropin=6)
    with patch('api.capture.psutil.net_if_addrs', return_value={'test0': [address]}), \
            patch('api.capture.psutil.net_if_stats', return_value={'test0': stats}), \
            patch('api.capture.psutil.net_io_counters', return_value={'test0': io}):
        response = authenticated_api_client.get('/api/interfaces/')
    assert response.json()['interfaces'] == [{
        'name': 'test0', 'is_up': True, 'speed_mbps': 1000, 'mtu': 1500,
        'ipv4': ['192.0.2.1'], 'ipv6': [], 'mac': '', 'bytes_sent': 1,
        'bytes_recv': 2, 'packets_sent': 3, 'packets_recv': 4, 'errin': 5, 'dropin': 6,
    }]


def test_sockets_masking_and_unmasking(authenticated_api_client, paranoia_defaults):
    conn = SimpleNamespace(
        type=socket.SOCK_STREAM, pid=123,
        laddr=SimpleNamespace(ip='127.0.0.1', port=8000),
        raddr=SimpleNamespace(ip='127.0.0.1', port=50000), status='ESTABLISHED',
    )
    with patch('api.views.psutil.net_connections', return_value=[conn]):
        masked = authenticated_api_client.get('/api/sockets/').json()
    assert masked['masked'] is True
    assert masked['sockets'][0]['pid'] is None
    assert masked['sockets'][0]['process'] == '[MASKED BY PARANOIA]'

    paranoia_defaults.mask_process_names = False
    paranoia_defaults.save()
    with patch('api.views.psutil.net_connections', return_value=[conn]), \
            patch('api.views.psutil.Process') as process:
        process.return_value.name.return_value = 'python'
        unmasked = authenticated_api_client.get('/api/sockets/').json()
    assert unmasked['sockets'][0]['pid'] == 123
    assert unmasked['sockets'][0]['process'] == 'python'


def test_sockets_reports_os_restrictions(authenticated_api_client):
    with patch('api.views.psutil.net_connections', side_effect=RuntimeError('restricted')):
        response = authenticated_api_client.get('/api/sockets/')
    assert response.status_code == 200
    assert response.json() == {'sockets': [], 'restricted': True, 'masked': True}


@pytest.mark.parametrize('payload,error', [
    ({'interface': 'does-not-exist', 'bpf_filter': ''}, 'Unknown network interface'),
    ({'interface': 'any', 'bpf_filter': 'tcp;id'}, 'forbidden shell characters'),
])
def test_capture_start_validation(authenticated_api_client, payload, error):
    response = authenticated_api_client.post('/api/capture/start/', data=payload, format='json')
    assert response.status_code == 400
    assert error in response.json()['error']
    assert capture_engine.status()['running'] is False


@pytest.mark.parametrize('query', ['offset=nope', 'limit=nope'])
def test_capture_packet_pagination_validation(authenticated_api_client, query):
    response = authenticated_api_client.get(f'/api/capture/packets/?{query}')
    assert response.status_code == 400
    assert response.json()['error'] == 'Invalid pagination parameters.'


def test_capture_packet_filter_detail_stream_and_pagination(authenticated_api_client, sample_http_frame):
    capture_engine._running = True
    capture_engine._started_at = time.time()
    capture_engine._append_packet(sample_http_frame, time.time(), redact=True)

    invalid = authenticated_api_client.get('/api/capture/packets/?filter=(http')
    assert invalid.status_code == 400
    assert 'Invalid display filter' in invalid.json()['error']

    packets = authenticated_api_client.get('/api/capture/packets/?filter=http&offset=0&limit=1').json()
    assert packets['total'] == 1
    number = packets['packets'][0]['no']
    detail = authenticated_api_client.get(f'/api/capture/packets/{number}/')
    assert detail.status_code == 200
    assert detail.json()['redacted'] is True
    assert authenticated_api_client.get('/api/capture/packets/999999/').status_code == 404

    stream_id = detail.json()['stream_id']
    stream = authenticated_api_client.get(f'/api/capture/stream/?stream_id={stream_id}')
    assert stream.status_code == 200
    assert len(stream.json()['segments']) == 1
    assert authenticated_api_client.get('/api/capture/stream/').status_code == 400


def test_capture_pause_only_changes_running_capture(authenticated_api_client):
    response = authenticated_api_client.post('/api/capture/pause/', data={'paused': True}, format='json')
    assert response.status_code == 200
    assert response.json()['paused'] is False


def test_capture_filter_validation_and_analytics_empty(authenticated_api_client):
    valid = authenticated_api_client.post('/api/capture/filter/validate/', data={'filter': ''}, format='json')
    invalid = authenticated_api_client.post('/api/capture/filter/validate/', data={'filter': 'tcp and'}, format='json')
    analytics = authenticated_api_client.get('/api/analytics/')
    assert valid.json() == {'valid': True}
    assert invalid.json()['valid'] is False
    assert invalid.json()['error']
    assert analytics.json()['total_packets'] == 0


def test_pcap_export_policy_and_headers(authenticated_api_client, paranoia_defaults):
    blocked = authenticated_api_client.get('/api/capture/export/')
    assert blocked.status_code == 403
    assert AuditEvent.objects.filter(category='export', level='warning').exists()

    paranoia_defaults.disable_pcap_export = False
    paranoia_defaults.save()
    exported = authenticated_api_client.get('/api/capture/export/')
    assert exported.status_code == 200
    assert exported.content.startswith(struct.pack('<I', 0xA1B2C3D4))
    assert exported['Content-Type'] == 'application/vnd.tcpdump.pcap'
    assert exported['Content-Disposition'] == 'attachment; filename="timetravel-capture.pcap"'


def test_settings_get_and_update_all_controls(authenticated_api_client):
    original = authenticated_api_client.get('/api/settings/').json()
    assert original['paranoia']['all_on'] is True

    response = authenticated_api_client.put('/api/settings/', data={
        'redact_payloads': False,
        'trust_proxy_headers': True,
        'ip_allowlist': '192.0.2.0/24, 2001:db8::/32',
        'idle_timeout_minutes': 30,
        'max_login_attempts': 3,
        'lockout_minutes': 20,
        'ring_buffer_size': 1000,
        'max_capture_seconds': 60,
        'management_port': 8443,
    }, format='json')
    data = response.json()
    assert response.status_code == 200
    assert data['redact_payloads'] is False
    assert data['trust_proxy_headers'] is True
    assert data['paranoia'] == {'active': 11, 'total': 12, 'all_on': False}
    assert data['idle_timeout_minutes'] == 30
    assert data['ring_buffer_size'] == 1000
    assert AuditEvent.objects.filter(category='settings', level='warning').exists()


@pytest.mark.parametrize('field,invalid', [
    ('idle_timeout_minutes', 0), ('idle_timeout_minutes', 1441),
    ('max_login_attempts', 0), ('max_login_attempts', 51),
    ('lockout_minutes', 0), ('lockout_minutes', 1441),
    ('ring_buffer_size', 99), ('ring_buffer_size', 20001),
    ('max_capture_seconds', 9), ('max_capture_seconds', 86401),
    ('management_port', 0), ('management_port', 65536),
    ('management_port', 'not-an-integer'),
])
def test_settings_integer_boundaries(authenticated_api_client, field, invalid):
    response = authenticated_api_client.put('/api/settings/', data={field: invalid}, format='json')
    assert response.status_code == 400
    assert field in response.json()['error']


def test_settings_noop_does_not_create_audit_event(authenticated_api_client):
    AuditEvent.objects.all().delete()
    response = authenticated_api_client.put('/api/settings/', data={'redact_payloads': True}, format='json')
    assert response.status_code == 200
    assert AuditEvent.objects.count() == 0


def test_password_change_validation_and_reauthentication(authenticated_api_client, admin_credentials):
    wrong = authenticated_api_client.post('/api/settings/password/', data={
        'current_password': 'wrong-password', 'new_password': 'New-Password-123!',
    }, format='json')
    short = authenticated_api_client.post('/api/settings/password/', data={
        'current_password': admin_credentials['password'], 'new_password': 'short',
    }, format='json')
    assert wrong.status_code == 401
    assert short.status_code == 400

    changed = authenticated_api_client.post('/api/settings/password/', data={
        'current_password': admin_credentials['password'], 'new_password': 'New-Password-123!',
    }, format='json')
    assert changed.status_code == 200
    authenticated_api_client.post('/api/auth/logout/')
    assert authenticated_api_client.post('/api/auth/login/', data={
        'username': admin_credentials['username'], 'password': 'New-Password-123!',
    }, format='json').status_code == 200


def test_totp_full_lifecycle_and_validation(authenticated_api_client, admin_credentials, monkeypatch):
    monkeypatch.setattr('api.totp.time', SimpleNamespace(time=lambda: 3000))
    enable_without_setup = authenticated_api_client.post('/api/settings/totp/enable/', data={'code': '123456'}, format='json')
    assert enable_without_setup.status_code == 400

    setup = authenticated_api_client.post('/api/settings/totp/setup/')
    assert setup.status_code == 200
    secret = setup.json()['secret']
    assert setup.json()['otpauth_uri'].startswith('otpauth://totp/')
    assert AdminAccount.objects.get().totp_enabled is False

    allowed = {_totp_at(secret, counter) for counter in (99, 100, 101)}
    wrong = next(f'{n:06}' for n in range(4) if f'{n:06}' not in allowed)
    invalid = authenticated_api_client.post('/api/settings/totp/enable/', data={'code': wrong}, format='json')
    assert invalid.status_code == 400
    code = _totp_at(secret, 100)
    enabled = authenticated_api_client.post('/api/settings/totp/enable/', data={'code': code}, format='json')
    assert enabled.status_code == 200
    assert authenticated_api_client.get('/api/auth/status/').json()['totp_enabled'] is True

    wrong_password = authenticated_api_client.post('/api/settings/totp/disable/', data={'password': 'wrong'}, format='json')
    assert wrong_password.status_code == 401
    disabled = authenticated_api_client.post('/api/settings/totp/disable/', data={
        'password': admin_credentials['password'],
    }, format='json')
    assert disabled.status_code == 200
    account = AdminAccount.objects.get()
    assert account.totp_enabled is False
    assert account.totp_secret == ''


def test_audit_limit_validation_and_order(authenticated_api_client):
    AuditEvent.objects.all().delete()
    for index in range(3):
        AuditEvent.objects.create(message=f'event-{index}')
    invalid = authenticated_api_client.get('/api/audit/?limit=invalid')
    capped = authenticated_api_client.get('/api/audit/?limit=2')
    assert invalid.status_code == 200
    assert len(invalid.json()['events']) == 3
    assert [event['message'] for event in capped.json()['events']] == ['event-2', 'event-1']


def test_reused_number_has_new_identity(authenticated_api_client, sample_http_frame, sample_dns_frame):
    client = authenticated_api_client
    capture_engine._running = True
    for frame in (sample_http_frame, sample_dns_frame):
        client.post('/api/capture/clear/')
        capture_engine._append_packet(frame, 100, redact=True)
        row = client.get('/api/capture/packets/').json()['packets'][0]
        detail = client.get('/api/capture/packets/1/').json()
        assert row['packet_id'] == detail['packet_id']
        if frame == sample_http_frame:
            previous = row['packet_id']
        else:
            assert row['packet_id'] != previous


def test_partial_interface_data_and_refresh(authenticated_api_client):
    addresses = [SimpleNamespace(family=socket.AF_INET6, address=f'2001:db8::{i}') for i in range(3)]
    with patch('api.capture.psutil.net_if_addrs', return_value={'test0': addresses}), \
            patch('api.capture.psutil.net_io_counters', side_effect=[
                {'test0': SimpleNamespace(bytes_recv=123)}, {'test0': SimpleNamespace(bytes_recv=456)},
            ]):
        for rx in (123, 456):
            result = authenticated_api_client.get('/api/interfaces/')
            assert result.status_code == 200
            nic = result.json()['interfaces'][0]
            assert nic['ipv6'] == [a.address for a in addresses]
            assert nic['bytes_recv'] == rx
            assert nic['mtu'] is None and nic['is_up'] is None


def test_unavailable_network_counters(authenticated_api_client):
    with patch('api.views.psutil.net_io_counters', return_value=None):
        response = authenticated_api_client.get('/api/dashboard/')
    assert response.status_code == 200
    assert response.json()['packets_sent'] is None


def test_latest_filtered_page_keeps_pagination_contract(authenticated_api_client, sample_http_frame, sample_dns_frame):
    client = authenticated_api_client
    capture_engine.clear()
    capture_engine._running = True
    for frame in (sample_http_frame, sample_dns_frame, sample_http_frame, sample_http_frame, sample_dns_frame):
        capture_engine._append_packet(frame, 1, redact=True)
    url = '/api/capture/packets/?filter=http&limit=2'
    assert [r['no'] for r in client.get(url).json()['packets']] == [1, 3]
    latest = client.get(url + '&latest=1').json()
    assert [r['no'] for r in latest['packets']] == [3, 4]
    assert (latest['total'], latest['buffered']) == (3, 5)
