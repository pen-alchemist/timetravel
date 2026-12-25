import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock

import allure
import pytest
from django.core.management import call_command
from rest_framework.exceptions import AuthenticationFailed

from api.authentication import ParanoiaAuthPermission
from api.models import AdminAccount
from api.totp import _totp_at, generate_totp_secret, get_totp_uri, verify_totp
from backend.security import (
    ParanoiaFirewallMiddleware,
    SecurityHeadersMiddleware,
    get_client_ip,
    ip_in_allowlist,
    ip_prefix,
    is_loopback,
    load_or_create_token,
    normalize_ip,
    ua_fingerprint,
)


@allure.epic('Paranoia Security')
@allure.feature('Tokens & IP Helpers')
@pytest.mark.unit
def test_load_or_create_token():
    with tempfile.TemporaryDirectory() as tmp:
        tok_path = Path(tmp) / 'sub' / 'api_token'
        t1 = load_or_create_token(tok_path)
        t2 = load_or_create_token(tok_path)
        assert t1 == t2
        assert len(t1) >= 32


@allure.epic('Paranoia Security')
@allure.feature('Tokens & IP Helpers')
@pytest.mark.unit
def test_ip_helpers_and_allowlist():
    assert normalize_ip('[::1]:8000') == ''
    assert normalize_ip('fe80::1%eth0') == 'fe80::1'
    assert is_loopback('127.0.0.1') is True
    assert is_loopback('8.8.8.8') is False
    assert ip_prefix('192.168.10.42') == '192.168.10.0/24'
    assert ip_prefix('2001:db8::1') == '2001:db8::/64'

    assert ip_in_allowlist('203.0.113.5', '') is True
    assert ip_in_allowlist('127.0.0.1', '10.0.0.0/8') is True
    assert ip_in_allowlist('10.1.2.3', '10.0.0.0/8') is True
    assert ip_in_allowlist('8.8.8.8', '10.0.0.0/8, invalid-cidr') is False


@allure.epic('Paranoia Security')
@allure.feature('Middleware')
@pytest.mark.unit
def test_get_client_ip_and_ua_fingerprint(rf):
    req = rf.get('/', REMOTE_ADDR='127.0.0.1', HTTP_X_REAL_IP='203.0.113.9', HTTP_USER_AGENT='TestAgent/1.0')
    assert get_client_ip(req, trust_proxy=False) == '127.0.0.1'
    assert get_client_ip(req, trust_proxy=True) == '203.0.113.9'
    assert len(ua_fingerprint(req)) == 16


@allure.epic('Paranoia Security')
@allure.feature('Middleware')
@pytest.mark.unit
@pytest.mark.django_db
def test_paranoia_firewall_and_headers_middleware(rf, paranoia_defaults):
    mw = ParanoiaFirewallMiddleware(lambda r: MagicMock(status_code=200))
    spoofed = rf.get('/api/health/', REMOTE_ADDR='203.0.113.5', HTTP_X_FORWARDED_FOR='127.0.0.1')
    assert mw(spoofed).status_code == 403

    paranoia_defaults.ip_allowlist = '10.0.0.0/8'
    paranoia_defaults.save()
    blocked = rf.get('/api/health/', REMOTE_ADDR='203.0.113.5')
    assert mw(blocked).status_code == 403

    sec_mw = SecurityHeadersMiddleware(lambda r: MagicMock(setdefault=MagicMock()))
    res = sec_mw(rf.get('/api/health/'))
    res.setdefault.assert_any_call('X-Frame-Options', 'DENY')
    res.setdefault.assert_any_call('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')


@allure.epic('Paranoia Security')
@allure.feature('TOTP 2FA')
@pytest.mark.unit
def test_totp_edge_cases():
    secret = generate_totp_secret()
    assert 'otpauth://totp/' in get_totp_uri(secret, 'admin')
    now_code = _totp_at(secret, int(time.time()) // 30)
    assert verify_totp(secret, now_code) is True
    assert verify_totp('', now_code) is False
    assert verify_totp(secret, 'abcdef') is False


@allure.epic('Paranoia Security')
@allure.feature('Session Binding & Idle Lock')
@pytest.mark.unit
@pytest.mark.django_db
def test_permission_idle_lock_and_auth_toggle(rf, paranoia_defaults):
    call_command('init_admin', username='admin', password='super-secret-password-123', port=8000)
    perm = ParanoiaAuthPermission()
    req = rf.get('/api/dashboard/', REMOTE_ADDR='10.0.0.5', HTTP_USER_AGENT='BrowserA')
    req.paranoia_client_ip = '10.0.0.5'
    req.session = MagicMock()
    data = {'admin_authenticated': True, 'admin_username': 'admin', 'last_activity': time.time() - 3600}
    req.session.get = data.get

    with pytest.raises(AuthenticationFailed, match='inactivity'):
        perm.has_permission(req, None)

    paranoia_defaults.enforce_auth = False
    paranoia_defaults.save()
    assert perm.has_permission(req, None) is True
    assert AdminAccount.objects.filter(username='admin').exists()
