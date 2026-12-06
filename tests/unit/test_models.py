from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone

from api.models import AdminAccount, AuditEvent, LoginAttempt, ParanoiaSettings, log_audit


pytestmark = pytest.mark.unit


@pytest.mark.django_db
def test_paranoia_defaults_and_serialization(paranoia_defaults):
    cfg = ParanoiaSettings.get_solo()

    assert cfg.pk == paranoia_defaults.pk == 1
    assert ParanoiaSettings.get_solo().pk == 1
    data = cfg.to_dict()
    assert sum(data[name] for name in (
        'enforce_auth', 'require_totp_if_configured', 'idle_auto_lock',
        'session_ip_ua_binding', 'bruteforce_lockout', 'exclude_management_traffic',
        'redact_payloads', 'memory_only_buffer', 'disable_pcap_export',
        'strict_bpf_validation', 'disable_promiscuous_mode', 'mask_process_names',
    )) == 12
    assert data['trust_proxy_headers'] is False
    assert data['updated_at'] is not None
    assert data['ring_buffer_size'] == 2000


@pytest.mark.django_db
def test_paranoia_updated_at_is_null_before_save():
    cfg = ParanoiaSettings()
    assert cfg.to_dict()['updated_at'] is None


@pytest.mark.django_db
@pytest.mark.parametrize('delta,expected', [
    (timedelta(minutes=5), True),
    (timedelta(minutes=-5), False),
    (None, False),
])
def test_login_attempt_lock_state(delta, expected):
    attempt = LoginAttempt.objects.create(
        ip_address=f'192.0.2.{LoginAttempt.objects.count() + 1}',
        locked_until=timezone.now() + delta if delta is not None else None,
    )
    assert attempt.is_locked() is expected


@pytest.mark.django_db
def test_admin_and_audit_serialization():
    account = AdminAccount.objects.create(username='admin', password_hash='not-a-real-hash')
    event = AuditEvent.objects.create(
        level='critical', category='security', actor='admin', client_ip='192.0.2.1',
        message='Session ended', detail='User-Agent changed',
    )

    assert str(account) == 'admin'
    assert event.to_dict() == {
        'id': event.id,
        'timestamp': event.timestamp.isoformat(),
        'level': 'critical',
        'category': 'security',
        'actor': 'admin',
        'client_ip': '192.0.2.1',
        'message': 'Session ended',
        'detail': 'User-Agent changed',
    }


@pytest.mark.django_db
def test_log_audit_truncates_fields_and_uses_fallback_actor():
    log_audit(
        'i' * 30, 'c' * 50, 'm' * 300,
        actor='', client_ip='x' * 80, detail='d' * 2100,
    )
    event = AuditEvent.objects.get()
    assert len(event.level) == 16
    assert len(event.category) == 32
    assert event.actor == 'system'
    assert len(event.client_ip) == 64
    assert len(event.message) == 256
    assert len(event.detail) == 2000


@pytest.mark.unit
def test_log_audit_does_not_crash_before_database_is_available():
    with patch('api.models.AuditEvent.objects.create', side_effect=RuntimeError('database unavailable')):
        assert log_audit('info', 'system', 'boot') is None
