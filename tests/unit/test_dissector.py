import struct

import allure
import pytest

from api.dissector import build_pcap_bytes, dissect_raw_packet, redact_sensitive_bytes


@allure.epic('Packet Engine')
@allure.feature('Dissector & Redaction')
@pytest.mark.unit
def test_redaction_patterns():
    with allure.step('Redact Authorization, Cookie, form password, and JSON token'):
        raw = b'Authorization: Bearer abc123\r\nCookie: sid=xyz\r\npassword=hunter2&user=a\r\n{"token":"tok99"}'
        cleaned, redacted = redact_sensitive_bytes(raw)
        assert redacted is True
        assert b'abc123' not in cleaned
        assert b'xyz' not in cleaned
        assert b'hunter2' not in cleaned
        assert b'tok99' not in cleaned
        assert b'[REDACTED]' in cleaned

    with allure.step('Empty payload returns unchanged'):
        clean_none, was_red = redact_sensitive_bytes(b'')
        assert was_red is False
        assert clean_none == b''


@allure.epic('Packet Engine')
@allure.feature('Dissector & Redaction')
@pytest.mark.unit
def test_http_and_pcap_serialization(sample_http_frame):
    with allure.step('Dissect HTTP/TCP frame with paranoia redaction'):
        pkt = dissect_raw_packet(sample_http_frame, 1700000000.5, 1, time_rel=0.5, redact=True)
        assert pkt['protocol'] == 'HTTP'
        assert pkt['redacted'] is True
        assert pkt['src'] == '192.168.1.10'
        assert pkt['dst'] == '10.0.0.20'
        assert 'PSH' in pkt['flags']
        assert 'ACK' in pkt['flags']

    with allure.step('Serialize dissected packet to libpcap binary'):
        pcap = build_pcap_bytes([pkt])
        assert pcap.startswith(struct.pack('<I', 0xA1B2C3D4))
        assert len(pcap) > 40


@allure.epic('Packet Engine')
@allure.feature('Dissector & Redaction')
@pytest.mark.unit
def test_dns_dissection(sample_dns_frame):
    pkt = dissect_raw_packet(sample_dns_frame, 1700000001.0, 2, redact=True)
    assert pkt['protocol'] == 'DNS'
    assert 'api.example.com' in pkt['info']


@allure.epic('Packet Engine')
@allure.feature('Dissector & Redaction')
@pytest.mark.unit
def test_tls_dissection_with_sni(sample_tls_frame):
    pkt = dissect_raw_packet(sample_tls_frame, 1700000002.0, 3, redact=True)
    assert pkt['protocol'] == 'TLS'
    assert 'Client Hello' in pkt['info']


@allure.epic('Packet Engine')
@allure.feature('Dissector & Redaction')
@pytest.mark.unit
def test_icmp_arp_and_ipv6_dissection(sample_icmp_frame, sample_arp_frame, sample_ipv6_frame):
    pkt_icmp = dissect_raw_packet(sample_icmp_frame, 1.0, 4)
    assert pkt_icmp['protocol'] == 'ICMP'
    assert 'Echo (ping) request' in pkt_icmp['info']

    pkt_arp = dissect_raw_packet(sample_arp_frame, 2.0, 5)
    assert pkt_arp['protocol'] == 'ARP'
    assert 'Who has 10.0.0.2' in pkt_arp['info']

    pkt_v6 = dissect_raw_packet(sample_ipv6_frame, 3.0, 6)
    assert pkt_v6['protocol'] == 'TCP'
    assert pkt_v6['src'] == '::1'
