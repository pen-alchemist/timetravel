import base64
import struct

import pytest

from api.dissector import _parse_dns, _parse_http, _parse_tls, build_pcap_bytes, dissect_raw_packet, redact_sensitive_bytes
from tests.conftest import build_eth, build_ipv4, build_tcp, build_udp


pytestmark = pytest.mark.unit


@pytest.mark.parametrize('raw', [
    b'', b'abc', b'\x00' * 13, b'\x00' * 14,
    build_eth(0x0800) + b'\x45',
    build_eth(0x86DD) + b'\x60' * 39,
    build_eth(0x0806) + b'\x00' * 27,
])
def test_dissector_handles_truncated_frames(raw):
    packet = dissect_raw_packet(raw, 1.25, 7)
    assert packet['no'] == 7
    assert packet['length'] == len(raw)
    assert base64.b64decode(packet['raw_b64']) == raw


def test_dissector_without_ethernet_header(sample_http_frame):
    raw_ip = sample_http_frame[14:]
    packet = dissect_raw_packet(raw_ip, 1.0, 1, has_ethernet=False)
    assert packet['protocol'] == 'HTTP'
    assert packet['src'] == '192.168.1.10'
    assert len(packet['layers']) == 4


def test_unknown_ethertype_and_protocol_are_preserved():
    unknown_eth = dissect_raw_packet(build_eth(0x1234) + b'payload', 1.0, 1)
    unknown_ip = dissect_raw_packet(build_eth() + build_ipv4('1.1.1.1', '2.2.2.2', 99, b'x'), 1.0, 2)
    assert unknown_eth['protocol'] == 'RAW'
    assert unknown_eth['layers'][1]['fields']['eth.type'] == '0x1234'
    assert unknown_ip['protocol'] == 'IP-99'


def test_ipv4_options_and_all_tcp_flags():
    ip_header = bytearray(build_ipv4('192.0.2.1', '192.0.2.2', 6, b'')[:20])
    ip_header[0] = 0x46
    ip_header[2:4] = struct.pack('!H', 24 + 20 + len(b'body'))
    raw = build_eth() + bytes(ip_header) + b'\x01\x01\x01\x01' + build_tcp(10, 20, 0x3F, b'body')
    packet = dissect_raw_packet(raw, 1.0, 1)
    ip_layer = packet['layers'][2]
    assert ip_layer['fields']['ip.hdr_len'] == 24
    assert packet['flags'] == ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG']
    assert packet['payload_preview'] == 'body'


def test_arp_reply_and_dns_response_fields(sample_arp_frame):
    reply = bytearray(sample_arp_frame)
    reply[20:22] = struct.pack('!H', 2)
    packet = dissect_raw_packet(bytes(reply), 1.0, 1)
    assert 'is at' in packet['info']
    assert packet['layers'][-1]['fields']['arp.opcode'] == 'Reply'

    dns = _parse_dns(b'\x12\x34\x81\x80\x00\x01\x00\x02\x00\x03\x00\x04\x00\x00\x1c\x00\x01')
    assert dns['kind'] == 'Response'
    assert dns['qname'] == '<root>'
    assert dns['qtype'] == 'AAAA'
    assert (dns['answers'], dns['authority'], dns['additional']) == (2, 3, 4)


@pytest.mark.parametrize('payload', [b'', b'\x00' * 11, b'\x00' * 12 + b'\x03ab'])
def test_dns_parser_tolerates_invalid_or_truncated_names(payload):
    result = _parse_dns(payload)
    if len(payload) < 12:
        assert result is None
    else:
        assert result['qname'] in ('ab', '<root>')


@pytest.mark.parametrize('payload,expected_type', [
    (b'\x14\x03\x03\x00\x00', 'Change Cipher Spec'),
    (b'\x15\x03\x01\x00\x00', 'Alert'),
    (b'\x17\x03\x04\x00\x00', 'Application Data'),
    (b'\x16\x03\x03\x00\x04\x02\x00\x00\x00', 'Handshake'),
])
def test_tls_record_types(payload, expected_type):
    result = _parse_tls(payload)
    assert result['content_type'] == expected_type


@pytest.mark.parametrize('payload', [b'', b'GET', b'\x16\x04\x03\x00\x00', b'\x16\x03\x07\x00\x00'])
def test_tls_parser_rejects_invalid_records(payload):
    assert _parse_tls(payload) is None


def test_http_response_lowercase_host_and_non_http():
    response = _parse_http(b'HTTP/1.1 204 No Content\r\nhost: example.com\r\nX-Test: value\r\n\r\n')
    assert response['host'] == 'example.com'
    assert response['first_line'] == 'HTTP/1.1 204 No Content'
    assert _parse_http(b'random payload') is None


def test_redaction_can_be_disabled(sample_http_frame):
    packet = dissect_raw_packet(sample_http_frame, 1.0, 1, redact=False)
    assert packet['redacted'] is False
    assert 'secretval' in packet['payload_preview']
    assert b'secretval' in base64.b64decode(packet['raw_b64'])


@pytest.mark.parametrize('raw,secret', [
    (b'X-API-Key: very-secret\r\n', b'very-secret'),
    (b'X-Auth-Token: very-secret\r\n', b'very-secret'),
    (b'X-CSRFToken: very-secret\r\n', b'very-secret'),
    (b'access_token=very-secret', b'very-secret'),
    (b'{"api_key":"very-secret"}', b'very-secret'),
])
def test_all_supported_secrets_are_redacted(raw, secret):
    cleaned, changed = redact_sensitive_bytes(raw)
    assert changed is True
    assert secret not in cleaned


def test_udp_and_empty_stream_properties():
    packet = dissect_raw_packet(
        build_eth() + build_ipv4('10.0.0.2', '10.0.0.1', 17, build_udp(53, 53000, b'abc')),
        2.0, 9,
    )
    assert packet['protocol'] == 'UDP'
    assert packet['stream_id'] == 'udp:10.0.0.1:53000-10.0.0.2:53'
    assert packet['payload_preview'] == 'abc'


def test_pcap_serializer_empty_and_fractional_timestamps(sample_http_frame):
    assert len(build_pcap_bytes([])) == 24
    packet = dissect_raw_packet(sample_http_frame, 1700000000.125, 1)
    output = build_pcap_bytes([packet])
    sec, usec, captured, original = struct.unpack('<IIII', output[24:40])
    assert sec == 1700000000
    assert abs(usec - 125000) <= 1
    assert captured == original == len(output) - 40
