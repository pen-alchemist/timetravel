"""End-to-End workflow tests covering auth + 2FA + live capture + filtering + export + audit."""
import struct
import time
from unittest.mock import patch

import allure
import pytest

from api.capture import capture_engine
from api.totp import _totp_at


@allure.epic('End-to-End')
@allure.feature('Full Admin Security & Wireshark Journey')
@allure.severity(allure.severity_level.BLOCKER)
@pytest.mark.e2e
@pytest.mark.django_db(transaction=True)
def test_complete_admin_security_and_capture_journey(api_session, admin_credentials, sample_http_frame):
    base = api_session.base_url

    with allure.step('Setup initial administrator account'):
        api_session.get(f'{base}/api/health/')
        r = api_session.post(
            f'{base}/api/auth/setup/',
            json=admin_credentials,
            headers=api_session.csrf_headers(),
        )
        assert r.status_code == 200

    with allure.step('Enable TOTP two-factor authentication'):
        totp_res = api_session.post(f'{base}/api/settings/totp/setup/', headers=api_session.csrf_headers())
        assert totp_res.status_code == 200
        secret = totp_res.json()['secret']
        code = _totp_at(secret, int(time.time()) // 30)
        en = api_session.post(f'{base}/api/settings/totp/enable/', json={'code': code}, headers=api_session.csrf_headers())
        assert en.status_code == 200
        assert en.json()['totp_enabled'] is True

    with allure.step('Logout and re-authenticate with password + TOTP'):
        api_session.post(f'{base}/api/auth/logout/', headers=api_session.csrf_headers())
        api_session.get(f'{base}/api/health/')
        need_totp = api_session.post(
            f'{base}/api/auth/login/',
            json=admin_credentials,
            headers=api_session.csrf_headers(),
        )
        assert need_totp.status_code == 401
        assert need_totp.json()['status'] == 'totp_required'

        login_ok = api_session.post(
            f'{base}/api/auth/login/',
            json={
                **admin_credentials,
                'totp_code': _totp_at(secret, int(time.time()) // 30),
            },
            headers=api_session.csrf_headers(),
        )
        assert login_ok.status_code == 200

    with allure.step('Capture packet, inspect redacted payload, and follow stream'):
        with patch('api.capture.shutil.which', return_value=None):
            start_r = api_session.post(
                f'{base}/api/capture/start/',
                json={'interface': 'any', 'bpf_filter': 'tcp'},
                headers=api_session.csrf_headers(),
            )
            assert start_r.status_code == 200

            capture_engine._append_packet(sample_http_frame, time.time(), redact=True)
            pkts = api_session.get(f'{base}/api/capture/packets/', params={'filter': 'http'}).json()
            assert pkts['total'] == 1
            pkt_no = pkts['packets'][0]['no']

            detail = api_session.get(f'{base}/api/capture/packets/{pkt_no}/').json()
            assert detail['redacted'] is True
            assert 'secretval' not in detail['payload_preview']

            stream = api_session.get(f'{base}/api/capture/stream/', params={'stream_id': detail['stream_id']}).json()
            assert len(stream['segments']) == 1
            segment = stream['segments'][0]
            assert segment['no'] == pkt_no and segment['redacted']
            assert 'srv.local' in segment['text'] and 'secretval' not in segment['text']

            with allure.step('Verify PCAP export blocked in Paranoia Mode, then allow via settings'):
                blocked = api_session.get(f'{base}/api/capture/export/')
                assert blocked.status_code == 403

                api_session.put(
                    f'{base}/api/settings/',
                    json={'disable_pcap_export': False},
                    headers=api_session.csrf_headers(),
                )
                exported = api_session.get(f'{base}/api/capture/export/')
                assert exported.status_code == 200
                assert exported.content.startswith(struct.pack('<I', 0xA1B2C3D4))

            api_session.post(f'{base}/api/capture/stop/', headers=api_session.csrf_headers())

    with allure.step('Change password and verify security audit log'):
        pw_chg = api_session.post(
            f'{base}/api/settings/password/',
            json={'current_password': admin_credentials['password'], 'new_password': 'New-Paranoia-Password-2026!'},
            headers=api_session.csrf_headers(),
        )
        assert pw_chg.status_code == 200

        audit = api_session.get(f'{base}/api/audit/', params={'limit': 50}).json()
        messages = ' | '.join(e['message'] for e in audit['events'])
        assert 'Enabled TOTP' in messages
        assert 'Exported' in messages
        assert 'password changed' in messages
