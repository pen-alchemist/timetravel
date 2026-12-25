import time
from unittest.mock import MagicMock, patch

import pytest
from rest_framework.exceptions import AuthenticationFailed

from api.authentication import ParanoiaAuthPermission
from api.models import AdminAccount
from api.totp import _totp_at, generate_totp_secret, get_totp_uri, verify_totp
from backend.security import ParanoiaFirewallMiddleware, get_client_ip, ip_in_allowlist, load_or_create_token, normalize_ip, ua_fingerprint


pytestmark = pytest.mark.unit


@pytest.mark.parametrize('raw,expected', [
    ('', ''),
    (None, ''),
    (' 192.0.2.1 ', '192.0.2.1'),
    ('[2001:db8::1]', '2001:db8::1'),
    ('192.0.2.1:80', ''),
    ('not-an-ip', ''),
])
def test_normalize_ip_cases(raw, expected):
    assert normalize_ip(raw) == expected


def test_proxy_headers_require_loopback_peer(rf):
    forwarded = rf.get('/', REMOTE_ADDR='192.0.2.10', HTTP_X_FORWARDED_FOR='198.51.100.1, 192.0.2.10')
    assert get_client_ip(forwarded, trust_proxy=True) == '192.0.2.10'

    loopback = rf.get('/', REMOTE_ADDR='::1', HTTP_X_FORWARDED_FOR=' 198.51.100.1, 192.0.2.10')
    assert get_client_ip(loopback, trust_proxy=True) == '198.51.100.1'

    malformed = rf.get('/', REMOTE_ADDR='127.0.0.1', HTTP_X_REAL_IP='bad', HTTP_X_FORWARDED_FOR='also-bad')
    assert get_client_ip(malformed, trust_proxy=True) == '127.0.0.1'
    assert get_client_ip(rf.get('/', REMOTE_ADDR='bad')) == '0.0.0.0'


def test_allowlist_ipv6_and_invalid_inputs():
    assert ip_in_allowlist('2001:db8::1', '2001:db8::/32') is True
    assert ip_in_allowlist('2001:db9::1', '2001:db8::/32') is False
    assert ip_in_allowlist('invalid', '192.0.2.0/24') is False
    assert ip_in_allowlist('192.0.2.1', ', ,') is True


def test_user_agent_fingerprint_is_stable_bounded_and_sensitive(rf):
    first = rf.get('/', HTTP_USER_AGENT='Agent/1.0')
    same = rf.get('/', HTTP_USER_AGENT='Agent/1.0')
    different = rf.get('/', HTTP_USER_AGENT='Agent/2.0')
    empty = rf.get('/')
    assert ua_fingerprint(first) == ua_fingerprint(same)
    assert ua_fingerprint(first) != ua_fingerprint(different)
    assert len(ua_fingerprint(empty)) == 16


def test_short_or_unreadable_token_is_replaced(tmp_path):
    path = tmp_path / 'secret'
    path.write_text('too-short', encoding='utf-8')
    token = load_or_create_token(path)
    assert len(token) >= 32
    assert path.read_text(encoding='utf-8') == token

    with patch('pathlib.Path.read_text', side_effect=OSError('denied')):
        replacement = load_or_create_token(tmp_path / 'other')
    assert len(replacement) >= 32


def test_totp_rfc6238_vector_and_window(monkeypatch):
    monkeypatch.setattr('api.totp.time', MagicMock(time=lambda: 60))
    secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    assert _totp_at(secret, 1, digits=8) == '94287082'
    counter = 2
    previous = _totp_at(secret, counter - 1)
    spaced = f'{previous[:3]} {previous[3:]}'
    assert verify_totp(secret, spaced, window=1) is True
    assert verify_totp(secret, previous, window=0) is False
    assert verify_totp(secret, '１２３４５６') is False
    assert verify_totp(secret, '12345') is False
    assert len(generate_totp_secret(32)) == 52


def test_totp_uri_percent_encodes_account_and_issuer():
    uri = get_totp_uri('SECRET', 'admin@example.com', issuer='time travel')
    assert uri.startswith('otpauth://totp/time%20travel%3Aadmin%40example.com?')
    assert 'issuer=time%20travel' in uri


@pytest.mark.django_db
def test_firewall_allows_valid_request_and_sets_client_ip(rf, paranoia_defaults):
    request = rf.get('/api/health/', REMOTE_ADDR='127.0.0.1')
    response = HttpResponse = MagicMock(status_code=200)
    middleware = ParanoiaFirewallMiddleware(lambda req: response)
    assert middleware(request) is response
    assert request.paranoia_client_ip == '127.0.0.1'


@pytest.mark.django_db
def test_firewall_trusted_proxy_uses_forwarded_ip_for_allowlist(rf, paranoia_defaults):
    paranoia_defaults.trust_proxy_headers = True
    paranoia_defaults.ip_allowlist = '192.0.2.0/24'
    paranoia_defaults.save()
    request = rf.get('/', REMOTE_ADDR='127.0.0.1', HTTP_X_FORWARDED_FOR='198.51.100.5')
    response = ParanoiaFirewallMiddleware(lambda _req: MagicMock(status_code=200))(request)
    assert response.status_code == 403


def _session(**overrides):
    data = {
        'admin_authenticated': True,
        'admin_username': 'admin',
        'last_activity': time.time(),
        'ip_prefix': '192.0.2.0/24',
        'ua_hash': 'bound-agent',
    }
    data.update(overrides)
    session = MagicMock()
    session.get.side_effect = data.get
    return session


@pytest.mark.django_db
@pytest.mark.parametrize('client_ip,user_agent', [
    ('192.0.3.1', 'agent'),
    ('192.0.2.1', 'different-agent'),
])
def test_permission_rejects_session_binding_changes(rf, paranoia_defaults, client_ip, user_agent):
    AdminAccount.objects.create(username='admin', password_hash='hash')
    request = rf.get('/api/dashboard/', REMOTE_ADDR=client_ip, HTTP_USER_AGENT=user_agent)
    request.paranoia_client_ip = client_ip
    request.session = _session()
    with patch('api.authentication.ip_prefix', return_value='192.0.3.0/24' if client_ip.endswith('3.1') else '192.0.2.0/24'), \
            patch('api.authentication.ua_fingerprint', return_value='bound-agent' if user_agent == 'agent' else 'different'):
        with pytest.raises(AuthenticationFailed, match='binding policy'):
            ParanoiaAuthPermission().has_permission(request, None)
    request.session.flush.assert_called_once_with()


@pytest.mark.django_db
def test_permission_rejects_deleted_account(rf, paranoia_defaults):
    request = rf.get('/api/dashboard/', REMOTE_ADDR='192.0.2.1', HTTP_USER_AGENT='agent')
    request.session = _session(ip_prefix='', ua_hash='')
    assert ParanoiaAuthPermission().has_permission(request, None) is False
    request.session.flush.assert_called_once_with()


@pytest.mark.django_db
def test_permission_cli_token_requires_opt_in_and_exact_match(rf, paranoia_defaults, settings):
    settings.ALLOW_CLI_TOKEN = True
    settings.API_TOKEN = 'expected-token'
    request = rf.get('/api/dashboard/', HTTP_X_API_TOKEN='wrong-token')
    request.session = _session(admin_authenticated=False)
    permission = ParanoiaAuthPermission()
    assert permission.has_permission(request, None) is False

    request = rf.get('/api/dashboard/', HTTP_X_API_TOKEN='expected-token')
    request.session = _session(admin_authenticated=False)
    assert permission.has_permission(request, None) is True


@pytest.mark.django_db
def test_permission_throttles_last_activity_writes(rf, paranoia_defaults):
    AdminAccount.objects.create(username='admin', password_hash='hash')
    permission = ParanoiaAuthPermission()

    recent_req = rf.get('/api/dashboard/', REMOTE_ADDR='192.0.2.1', HTTP_USER_AGENT='agent')
    recent_req.paranoia_client_ip = '192.0.2.1'
    recent_req.session = _session(last_activity=time.time() - 1, ip_prefix='', ua_hash='')
    assert permission.has_permission(recent_req, None) is True
    recent_req.session.__setitem__.assert_not_called()

    stale_req = rf.get('/api/dashboard/', REMOTE_ADDR='192.0.2.1', HTTP_USER_AGENT='agent')
    stale_req.paranoia_client_ip = '192.0.2.1'
    stale_req.session = _session(last_activity=time.time() - 10, ip_prefix='', ua_hash='')
    assert permission.has_permission(stale_req, None) is True
    stale_req.session.__setitem__.assert_called_once()
    assert stale_req.session.__setitem__.call_args.args[0] == 'last_activity'
