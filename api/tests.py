"""Comprehensive tests for timetravel paranoia security, dissector, filters, and API."""
import struct
import time

from django.test import TestCase
from rest_framework.test import APIClient

from api.dissector import build_pcap_bytes, dissect_raw_packet
from api.filters import compile_display_filter, validate_bpf_filter
from api.models import AdminAccount, ParanoiaSettings
from api.totp import _totp_at, generate_totp_secret, verify_totp


def _build_http_tcp_frame(src_ip='10.0.0.5', dst_ip='10.0.0.10', sport=54321, dport=80, payload=b''):
    import socket
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    tcp = struct.pack('!HHIIHHHH', sport, dport, 100, 200, (5 << 12) | 0x18, 65535, 0, 0)
    total = 20 + len(tcp) + len(payload)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 1, 0, 64, 6, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    return eth + ip + tcp + payload


class ParanoiaDefaultsAndAuthTests(TestCase):
    def setUp(self):
        self.client = APIClient()

    def test_all_paranoia_settings_on_by_default(self):
        cfg = ParanoiaSettings.get_solo()
        for field in (
            'enforce_auth', 'require_totp_if_configured', 'idle_auto_lock',
            'session_ip_ua_binding', 'bruteforce_lockout', 'exclude_management_traffic',
            'redact_payloads', 'memory_only_buffer', 'disable_pcap_export',
            'strict_bpf_validation', 'disable_promiscuous_mode', 'mask_process_names',
        ):
            self.assertTrue(getattr(cfg, field), f'{field} must default to True')

    def test_unauthenticated_api_is_blocked(self):
        for path in ('/api/dashboard/', '/api/capture/packets/', '/api/settings/', '/api/audit/'):
            resp = self.client.get(path)
            self.assertIn(resp.status_code, (401, 403), f'{path} should reject unauthenticated access')

    def test_setup_login_and_paranoia_toggle(self):
        # Setup requires >= 12 char password
        bad = self.client.post('/api/auth/setup/', {'username': 'admin', 'password': 'short'}, format='json')
        self.assertEqual(bad.status_code, 400)

        ok = self.client.post('/api/auth/setup/', {'username': 'admin', 'password': 'correct-horse-battery-staple'}, format='json')
        self.assertEqual(ok.status_code, 200)
        self.assertTrue(AdminAccount.objects.filter(username='admin').exists())

        # Authenticated dashboard works
        dash = self.client.get('/api/dashboard/')
        self.assertEqual(dash.status_code, 200)

        # PCAP export blocked by default
        exp = self.client.get('/api/capture/export/')
        self.assertEqual(exp.status_code, 403)

        # Turn off disable_pcap_export in settings
        upd = self.client.put('/api/settings/', {'disable_pcap_export': False}, format='json')
        self.assertEqual(upd.status_code, 200)
        self.assertFalse(upd.json()['disable_pcap_export'])

        exp2 = self.client.get('/api/capture/export/')
        self.assertEqual(exp2.status_code, 200)
        self.assertEqual(exp2['Content-Type'], 'application/vnd.tcpdump.pcap')

    def test_bruteforce_lockout(self):
        self.client.post('/api/auth/setup/', {'username': 'admin', 'password': 'very-strong-password-123'}, format='json')
        self.client.post('/api/auth/logout/')

        for _ in range(5):
            r = self.client.post('/api/auth/login/', {'username': 'admin', 'password': 'wrong-password'}, format='json')
            self.assertEqual(r.status_code, 401)

        locked = self.client.post('/api/auth/login/', {'username': 'admin', 'password': 'very-strong-password-123'}, format='json')
        self.assertEqual(locked.status_code, 429)

    def test_totp_2fa_flow(self):
        secret = generate_totp_secret()
        code = _totp_at(secret, int(time.time()) // 30)
        self.assertTrue(verify_totp(secret, code))
        self.assertFalse(verify_totp(secret, '000000'))


class DissectorAndFilterTests(TestCase):
    def test_http_dissection_and_redaction(self):
        raw = _build_http_tcp_frame(
            payload=b'GET /admin HTTP/1.1\r\nHost: server.local\r\nAuthorization: Bearer topsecret123\r\n\r\n'
        )
        pkt = dissect_raw_packet(raw, 1700000000.0, 1, redact=True)
        self.assertEqual(pkt['protocol'], 'HTTP')
        self.assertTrue(pkt['redacted'])
        self.assertNotIn('topsecret123', pkt['payload_preview'])
        self.assertIn('[REDACTED]', pkt['payload_preview'])

        pcap = build_pcap_bytes([pkt])
        self.assertTrue(pcap.startswith(struct.pack('<I', 0xA1B2C3D4)))

    def test_display_filter_evaluator(self):
        raw = _build_http_tcp_frame(src_ip='192.168.1.50', dst_ip='10.0.0.1', sport=55555, dport=80, payload=b'GET /api HTTP/1.1\r\nHost: srv\r\n\r\n')
        pkt = dissect_raw_packet(raw, 1700000000.0, 1, redact=True)

        self.assertTrue(compile_display_filter('http')(pkt))
        self.assertTrue(compile_display_filter('tcp and ip.src == 192.168.1.50')(pkt))
        self.assertTrue(compile_display_filter('tcp.port == 80 and not dns')(pkt))
        self.assertFalse(compile_display_filter('udp or dns')(pkt))
        self.assertTrue(compile_display_filter('frame.len > 40')(pkt))

        with self.assertRaises(ValueError):
            compile_display_filter('(tcp')

    def test_bpf_validation(self):
        self.assertTrue(validate_bpf_filter('tcp port 443 and not host 10.0.0.1', strict=True)[0])
        self.assertFalse(validate_bpf_filter('tcp; rm -rf /', strict=True)[0])
        self.assertFalse(validate_bpf_filter('-w /tmp/out.pcap', strict=True)[0])
