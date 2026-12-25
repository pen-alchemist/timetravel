"""Frame-level invariants shared by the inspector, stream and export APIs."""
import base64
import struct

import allure
import pytest

from api.dissector import build_pcap_bytes, dissect_raw_packet
from api.filters import compile_display_filter
from tests.conftest import build_eth, build_ipv4, build_tcp, build_udp

pytestmark = [pytest.mark.unit, allure.feature('Packet inspection')]


def frame(data, *, seq=100, reverse=False, udp=False):
    a, b = ('192.0.2.1', 5000), ('192.0.2.2', 80)
    if reverse:
        a, b = b, a
    if udp:
        segment = build_udp(a[1], b[1], data)
    else:
        segment = bytearray(build_tcp(a[1], b[1], 0x18, data))
        struct.pack_into('!I', segment, 4, seq)
    return build_eth() + build_ipv4(a[0], b[0], 17 if udp else 6, segment)


@pytest.mark.security
@pytest.mark.parametrize('kind', ['Authorization', 'Cookie', 'Set-Cookie', 'Bearer', 'password', 'json'])
def test_all_packet_surfaces(kind, fresh_capture_engine):
    canary = b'synthetic-marker'
    field = {
        'Authorization': b'Authorization: Digest ' + canary,
        'Cookie': b'Cookie: user=' + canary,
        'Set-Cookie': b'Set-Cookie: id=' + canary,
        'Bearer': b'X-Test: Bearer ' + canary,
        'password': b'X-Test: password=' + canary + b'&user=public',
        'json': b'X-Test: {"password":"quoted\\"' + canary + b'"}',
    }[kind]
    raw = frame(b'GET / HTTP/1.1\r\n' + field + b'\r\nHost: visible.local\r\n\r\n')
    engine = fresh_capture_engine
    engine._running = True
    engine._append_packet(raw, 1, redact=True)
    pkt = engine.get_packet(1)
    stream = engine.follow_stream(pkt['stream_id'])
    for surface in (base64.b64decode(pkt['raw_b64']), str(pkt['layers']).encode(),
                    pkt['payload_preview'].encode(), str(stream).encode(), build_pcap_bytes([pkt])):
        assert bool(canary not in surface and b'visible.local' in surface)
    assert pkt['redacted'] and stream[0]['redacted']
    assert len(base64.b64decode(pkt['raw_b64'])) == pkt['length'] == len(raw)
    assert not dissect_raw_packet(raw, 1, 1, redact=False)['redacted']


def test_tcp_direction_sequence_retransmit_and_long_data(fresh_capture_engine):
    engine = fresh_capture_engine
    engine._running = True
    for raw in (frame(b'world', seq=106), frame(b'hello '), frame(b'world', seq=106),
                frame(b'ld!', seq=109), frame(b'B' * 700, reverse=True)):
        engine._append_packet(raw, 1, redact=True)
    segments = engine.follow_stream(engine.get_packet(1)['stream_id'])
    assert ''.join(s['text'] for s in segments if s['src'].endswith(':5000')) == 'hello world!'
    assert ''.join(s['text'] for s in segments if s['src'].endswith(':80')) == 'B' * 700


def test_udp_boundaries_directions_empty_and_padding(fresh_capture_engine):
    engine = fresh_capture_engine
    engine._running = True
    for i, data in enumerate((b'A', b'A', b'', b'B' * 700)):
        engine._append_packet(frame(data, reverse=i % 2, udp=True) + b'\0' * 6, 1, redact=True)
    segments = engine.follow_stream(engine.get_packet(1)['stream_id'])
    assert [s['text'] for s in segments] == ['A', 'A', '', 'B' * 700]
    assert [s['src'].split(':')[-1] for s in segments] == ['5000', '80', '5000', '80']


def test_dns_query_totals_exclude_replies(sample_dns_frame, fresh_capture_engine):
    reply = bytearray(sample_dns_frame)
    reply[44] |= 0x80
    engine = fresh_capture_engine
    engine._running = True
    for data in (sample_dns_frame, bytes(reply)):
        engine._append_packet(data, 1, redact=True)
    stats = engine.analytics()
    assert stats['dns_queries'] == [{'name': 'api.example.com', 'count': 1}]
    assert stats['protocols'] == [{'protocol': 'DNS', 'packets': 2, 'bytes': 2 * len(reply)}]
    assert stats['conversations'] == [{'pair': '10.0.0.5 <-> 8.8.8.8', 'packets': 2, 'bytes': 2 * len(reply)}]


def test_raw_ipv6_and_mixed_filters(sample_ipv6_frame, sample_dns_frame):
    v6 = dissect_raw_packet(sample_ipv6_frame[14:], 1, 1, has_ethernet=False)
    dns = dissect_raw_packet(sample_dns_frame, 1, 2)
    assert v6['src'] == '::1'
    assert compile_display_filter('ipv6.src==::1 && tcp.port==443')(v6)
    assert not compile_display_filter('ip.src == ::1')(v6)
    assert not compile_display_filter('tcp.port == 53')(dns)
    assert not compile_display_filter('udp.port != 53')(dns)
    assert compile_display_filter('udp.port==53')(dns)


@pytest.mark.parametrize('bad', ['tcp and or', 'tcp or )', 'frame.len > nope', 'frame.len == >',
                                 'tcp.port = 80', 'info contains "unfinished', 'unknown-protocol'])
def test_reject_bad_expression(bad):
    with pytest.raises(ValueError):
        compile_display_filter(bad)


def test_tls_sni_is_decoded(sample_tls_frame):
    packet = dissect_raw_packet(sample_tls_frame, 1, 1)
    assert packet['layers'][-1]['fields']['sni'] == 'srv.local'


def test_noninitial_fragment_is_not_a_transport_header():
    raw = bytearray(frame(b'data'))
    struct.pack_into('!H', raw, 20, 1)
    pkt = dissect_raw_packet(bytes(raw), 1, 1)
    assert pkt['src_port'] is None and not pkt['stream_id']


@pytest.mark.security
def test_split_tcp_credential(fresh_capture_engine):
    engine = fresh_capture_engine
    engine._running = True
    first = b'GET / HTTP/1.1\r\nAuthorization: Bearer start'
    second = b'continuation\r\nHost: visible.local\r\n\r\n'
    engine._append_packet(frame(first), 1, redact=True)
    engine._append_packet(frame(second, seq=100 + len(first)), 2, redact=True)
    packet = engine.get_packet(2)
    raw = base64.b64decode(packet['raw_b64'])
    assert bool(b'continuation' not in raw and b'visible.local' in raw)
    assert packet['redacted']
    segments = engine.follow_stream(packet['stream_id'])
    combined = ''.join(seg['text'] for seg in segments)
    assert bool('continuation' not in combined and 'visible.local' in combined)


def test_pcap_link_type_preserved_and_mixing_refused(sample_ipv6_frame):
    cooked = dissect_raw_packet(sample_ipv6_frame[14:], 1, 1, has_ethernet=False)
    eth = dissect_raw_packet(sample_ipv6_frame, 1, 2)
    assert struct.unpack_from('<I', build_pcap_bytes([cooked]), 20)[0] == 101
    with pytest.raises(ValueError):
        build_pcap_bytes([cooked, eth])


def test_tcp_interleaved_turns(fresh_capture_engine):
    engine = fresh_capture_engine
    engine._running = True
    for i, data in enumerate((b'one', b'two', b'three', b'four')):
        engine._append_packet(frame(data, seq=100 if i < 2 else 103, reverse=i % 2), i, redact=True)
    stream = engine.follow_stream(engine.get_packet(1)['stream_id'])
    assert [s['no'] for s in stream] == [1, 2, 3, 4]
    assert [s['text'] for s in stream] == ['one', 'two', 'three', 'four']
