"""API integration tests using the `requests` library against a live Django server."""
from unittest.mock import patch

import allure
import pytest


@allure.epic('REST API')
@allure.feature('Auth, Capture & Paranoia Contract')
@allure.severity(allure.severity_level.CRITICAL)
@pytest.mark.api
@pytest.mark.django_db(transaction=True)
def test_full_http_api_contract_with_requests(api_session, admin_credentials):
    base = api_session.base_url

    with allure.step('Verify health endpoint and unauthenticated access denial'):
        r = api_session.get(f'{base}/api/health/')
        assert r.status_code == 200
        assert r.json()['service'] == 'timetravel'
        assert r.json()['needs_setup'] is True

        assert api_session.get(f'{base}/api/dashboard/').status_code in (401, 403)
        assert api_session.get(f'{base}/api/interfaces/').status_code in (401, 403)
        assert api_session.get(f'{base}/api/sockets/').status_code in (401, 403)

    with allure.step('Initialize admin account and reject duplicate setup'):
        setup_resp = api_session.post(
            f'{base}/api/auth/setup/',
            json=admin_credentials,
            headers=api_session.csrf_headers(),
        )
        assert setup_resp.status_code == 200
        assert setup_resp.json()['username'] == admin_credentials['username']

        dup = api_session.post(
            f'{base}/api/auth/setup/',
            json={'username': 'other', 'password': 'ParanoiaPassword123!'},
            headers=api_session.csrf_headers(),
        )
        assert dup.status_code == 403

    with allure.step('Verify authenticated dashboard, interfaces, and masked sockets'):
        assert api_session.get(f'{base}/api/dashboard/').status_code == 200
        assert api_session.get(f'{base}/api/interfaces/').status_code == 200
        sock_r = api_session.get(f'{base}/api/sockets/')
        assert sock_r.status_code == 200
        assert sock_r.json()['masked'] is True

    with allure.step('Exercise capture start, filter validation, pause, stop, and clear'):
        with patch('api.capture.shutil.which', return_value=None):
            st = api_session.post(
                f'{base}/api/capture/start/',
                json={'interface': 'any', 'bpf_filter': 'tcp'},
                headers=api_session.csrf_headers(),
            )
            assert st.status_code == 200
            assert st.json()['running'] is True

            assert api_session.post(
                f'{base}/api/capture/filter/validate/',
                json={'filter': 'tcp and frame.len > 20'},
                headers=api_session.csrf_headers(),
            ).json()['valid'] is True

            assert api_session.post(
                f'{base}/api/capture/filter/validate/',
                json={'filter': '(tcp'},
                headers=api_session.csrf_headers(),
            ).json()['valid'] is False

            assert api_session.get(f'{base}/api/capture/packets/', params={'filter': 'tcp'}).status_code == 200
            assert api_session.post(f'{base}/api/capture/pause/', json={'paused': True}, headers=api_session.csrf_headers()).status_code == 200
            assert api_session.post(f'{base}/api/capture/stop/', headers=api_session.csrf_headers()).status_code == 200
            assert api_session.post(f'{base}/api/capture/clear/', headers=api_session.csrf_headers()).status_code == 200

    with allure.step('Verify paranoia settings input validation and audit log'):
        assert api_session.put(
            f'{base}/api/settings/',
            json={'ip_allowlist': 'not-a-cidr'},
            headers=api_session.csrf_headers(),
        ).status_code == 400
        assert api_session.put(
            f'{base}/api/settings/',
            json={'idle_timeout_minutes': 99999},
            headers=api_session.csrf_headers(),
        ).status_code == 400

        audit = api_session.get(f'{base}/api/audit/')
        assert audit.status_code == 200
        assert len(audit.json()['events']) > 0

    with allure.step('Logout and verify session is invalidated'):
        assert api_session.post(f'{base}/api/auth/logout/', headers=api_session.csrf_headers()).status_code == 200
        assert api_session.get(f'{base}/api/dashboard/').status_code in (401, 403)
