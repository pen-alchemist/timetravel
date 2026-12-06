from datetime import timedelta

import pytest
from django.utils import timezone

from api.models import LoginAttempt


pytestmark = [pytest.mark.e2e, pytest.mark.django_db(transaction=True)]


def test_lockout_recovery_and_session_binding_journey(api_session, admin_credentials):
    base = api_session.base_url
    api_session.get(f'{base}/api/health/')
    assert api_session.post(
        f'{base}/api/auth/setup/', json=admin_credentials, headers=api_session.csrf_headers(),
    ).status_code == 200
    assert api_session.put(
        f'{base}/api/settings/', json={'max_login_attempts': 3}, headers=api_session.csrf_headers(),
    ).status_code == 200
    api_session.post(f'{base}/api/auth/logout/', headers=api_session.csrf_headers())

    for _ in range(3):
        response = api_session.post(
            f'{base}/api/auth/login/',
            json={**admin_credentials, 'password': 'wrong-password'},
            headers=api_session.csrf_headers(),
        )
        assert response.status_code == 401
    assert api_session.post(
        f'{base}/api/auth/login/', json=admin_credentials, headers=api_session.csrf_headers(),
    ).status_code == 429

    attempt = LoginAttempt.objects.get(ip_address='127.0.0.1')
    attempt.locked_until = timezone.now() - timedelta(seconds=1)
    attempt.save(update_fields=['locked_until'])
    assert api_session.post(
        f'{base}/api/auth/login/', json=admin_credentials, headers=api_session.csrf_headers(),
    ).status_code == 200

    original_agent = api_session.headers.get('User-Agent', '')
    api_session.headers.update({'User-Agent': 'Attacker-Controlled-Agent/1.0'})
    hijacked = api_session.get(f'{base}/api/dashboard/')
    assert hijacked.status_code in (401, 403)
    assert api_session.get(f'{base}/api/auth/status/').json()['session_authenticated'] is False

    api_session.headers.update({'User-Agent': original_agent})
    api_session.get(f'{base}/api/health/')
    assert api_session.post(
        f'{base}/api/auth/login/', json=admin_credentials, headers=api_session.csrf_headers(),
    ).status_code == 200
    events = api_session.get(f'{base}/api/audit/?limit=100').json()['events']
    assert any('binding mismatch' in event['message'] for event in events)
