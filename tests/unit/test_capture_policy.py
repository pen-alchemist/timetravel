"""Feed the actual adapters via in-memory sockets, subprocesses and PCAPs."""
import base64
import io
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import allure
import pytest

from api.capture import capture_engine
from api.dissector import build_pcap_bytes
from api.models import AuditEvent
from tests.conftest import build_eth, build_ipv4, build_tcp, build_udp

pytestmark = [pytest.mark.unit, pytest.mark.django_db, allure.feature('Capture policy')]


def _frames():
    return [
        build_eth() + build_ipv4('192.0.2.1', '192.0.2.2', proto, build(src, dst, *args))
        for proto, build, args in [(6, build_tcp, (0x18, b'x')), (17, build_udp, (b'y',))]
        for src, dst in [(8000, 1234), (1234, 8000), (1234, 42)]
    ]


@pytest.mark.security
@pytest.mark.parametrize('excluded', [True, False])
def test_raw_socket_policy(fresh_capture_engine, paranoia_defaults, excluded):
    paranoia_defaults.exclude_management_traffic = excluded
    engine = fresh_capture_engine
    engine._running = True
    sock = MagicMock()
    source = iter(_frames())

    def receive(size):
        raw = next(source, None)
        if raw is None:
            engine._stop_event.set()
            raise socket.timeout
        return raw, None

    sock.recvfrom.side_effect = receive
    with patch('api.capture.socket.socket', return_value=sock), patch('api.capture.socket.AF_PACKET', 17, create=True):
        engine._run_af_packet('test0', paranoia_defaults, time.time() + 2)
    sock.setsockopt.assert_not_called()
    sock.close.assert_called_once()
    expected = [42, 42] if excluded else [1234, 8000, 42] * 2
    assert [p['dst_port'] for p in engine.get_all_packets()] == expected
    assert engine.status()['total_seen'] == len(expected)


@pytest.mark.security
@pytest.mark.parametrize('link', [1, 113, 276])
@pytest.mark.parametrize('restricted', [True, False])
def test_piped_capture_contract(fresh_capture_engine, paranoia_defaults, link, restricted):
    cfg = paranoia_defaults
    cfg.disable_promiscuous_mode = restricted
    engine = fresh_capture_engine
    engine._running = True
    header = struct.pack('>IHHIIII', 0xA1B23C4D, 2, 4, 0, 0, 65535, link)
    stream = io.BytesIO()
    stream.write(header)
    for raw in _frames():
        if link == 113:
            raw = bytes(14) + raw[12:]
        elif link == 276:
            raw = raw[12:14] + bytes(18) + raw[14:]
        stream.write(struct.pack('>IIII', 7, 500000000, len(raw), len(raw)) + raw)
    stream.seek(0)
    proc = MagicMock(stdout=stream)
    with patch('api.capture.subprocess.Popen', return_value=proc) as popen:
        assert engine._run_tcpdump('tcpdump', 'any', 'not port 8000', cfg, time.time() + 3)
    cmd = popen.call_args.args[0]
    assert ('-p' in cmd) is restricted
    assert cmd[cmd.index('-w') + 1] == '-' and popen.call_args.kwargs['shell'] is False
    assert [(p['dst_port'], p['timestamp']) for p in engine.get_all_packets()] == [(42, 7.5)] * 2
    assert stream.closed


def test_bind_failure_closes_socket(fresh_capture_engine, paranoia_defaults):
    sock = MagicMock()
    sock.bind.side_effect = OSError
    with patch('api.capture.socket.socket', return_value=sock), patch('api.capture.socket.AF_PACKET', 17, create=True):
        assert not fresh_capture_engine._run_af_packet('test0', paranoia_defaults, time.time() + 1)
    sock.close.assert_called_once()


def test_start_failure_rolls_back(fresh_capture_engine):
    engine = fresh_capture_engine
    with patch('api.capture.threading.Thread.start', side_effect=RuntimeError):
        with pytest.raises(RuntimeError):
            engine.start('any', '')
    assert not engine.status()['running']
    assert not AuditEvent.objects.filter(message__startswith='Started').exists()


def test_duplicate_actions_restart_and_readers(fresh_capture_engine, sample_http_frame):
    engine = fresh_capture_engine
    ready = threading.Event()

    def adapter(iface, cfg, deadline):
        ready.set()
        engine._stop_event.wait(5)
        return True

    with patch.object(engine, '_run_af_packet', side_effect=adapter), patch('api.capture.socket.AF_PACKET', 17, create=True):
        engine.start('any', 'tcp', actor='operator')
        assert ready.wait(2)
        worker = engine._thread
        engine.start('any', 'tcp', actor='operator')
        assert engine._thread is worker
        with ThreadPoolExecutor(max_workers=4) as pool:
            writes, reads = [], []
            for i in range(120):
                writes.append(pool.submit(engine._append_packet, sample_http_frame, i, redact=True))
                if i % 12 == 0:
                    reads.append(pool.submit(engine.query_packets, 'http'))
            for task in writes:
                task.result()
            for task in reads:
                snapshot = task.result()
                assert [p['no'] for p in snapshot['packets']] == list(range(1, snapshot['total'] + 1))
        assert engine.status()['total_seen'] == 120
        engine.start('any', 'udp', actor='operator')
        assert not worker.is_alive()
        engine.stop(actor='operator')
        engine.stop(actor='operator')
        events = AuditEvent.objects.filter(category='capture')
        assert events.count() == 4 and all(e.actor == 'operator' for e in events)


def test_failed_worker_leaves_stopped_state(fresh_capture_engine, paranoia_defaults):
    engine = fresh_capture_engine
    engine._running = True
    with patch.object(engine, '_run_fallback_telemetry', side_effect=RuntimeError):
        engine._run_loop('any', '', paranoia_defaults)
    assert not engine.status()['running']
    assert AuditEvent.objects.filter(category='capture', level='error').exists()


@pytest.mark.security
@pytest.mark.api
def test_live_privacy_and_resize(authenticated_api_client, sample_http_frame):
    client = authenticated_api_client

    def change(**values):
        assert client.put('/api/settings/', values, format='json').status_code == 200

    change(redact_payloads=False, exclude_management_traffic=False)
    assert client.post('/api/capture/start/', {'interface': 'any'}, format='json').status_code == 200
    capture_engine._append_packet(sample_http_frame, 1, redact=False)
    capture_engine._append_packet(_frames()[0], 2, redact=False)
    original = capture_engine.query_packets('http')['packets'][0]
    assert not original['redacted']
    change(redact_payloads=True, ring_buffer_size=100)
    assert capture_engine.status()['buffer_capacity'] == 100
    capture_engine._append_packet(sample_http_frame, 3, redact=False)
    rows = capture_engine.query_packets('http')['packets']
    assert len(rows) == 2 and all(r['redacted'] for r in rows)
    for row in rows:
        pkt = capture_engine.get_packet(row['no'])
        assert bool(b'secretval' not in base64.b64decode(pkt['raw_b64']))
    change(exclude_management_traffic=True)
    assert not capture_engine.query_packets('tcp.port == 8000')['packets']


@pytest.mark.security
@pytest.mark.parametrize('enabled', [True, False])
def test_ring_and_export_are_in_memory(fresh_capture_engine, sample_http_frame, paranoia_defaults, enabled):
    paranoia_defaults.memory_only_buffer = enabled
    paranoia_defaults.save()
    engine = fresh_capture_engine
    with patch('api.capture.socket.AF_PACKET', 17, create=True), \
            patch.object(engine, '_run_af_packet', side_effect=lambda *args: engine._stop_event.wait(5)):
        engine.start('any', '')
        assert engine._policy.memory_only_buffer is enabled
        _check_memory_storage(engine, sample_http_frame)
        engine.stop()


def _check_memory_storage(engine, sample_http_frame):
    with patch('builtins.open', side_effect=AssertionError), patch('io.open', side_effect=AssertionError), \
            patch('os.open', side_effect=AssertionError):
        engine._append_packet(sample_http_frame, 1, redact=True)
        assert len(build_pcap_bytes(engine.get_all_packets())) == 40 + len(sample_http_frame)


def test_fallback_never_broadens_capture(fresh_capture_engine, sample_dns_frame, sample_http_frame):
    engine = fresh_capture_engine
    with patch('api.capture.socket.AF_PACKET', 17, create=True):
        engine.start('any', 'tcp')
        engine._append_packet(sample_dns_frame, 1, redact=True)
        engine._append_packet(sample_http_frame, 2, redact=True)
        assert not engine.query_packets('udp')['packets']
        assert engine.query_packets('http')['total'] == 1
        engine.stop()
        with pytest.raises(ValueError, match='tcpdump'):
            engine.start('any', 'tcp port 443')


@pytest.mark.security
def test_ipv6_console_and_extensions(fresh_capture_engine, paranoia_defaults):
    engine = fresh_capture_engine
    engine._running = True
    for port in (8000, 443):
        for extension in (True, False):
            tcp = build_tcp(5555, port, 0x10, b'')
            payload = (bytes([6]) + bytes(7) if extension else b'') + tcp
            header = struct.pack('!IHBB', 0x60000000, len(payload), 60 if extension else 6, 48)
            raw = build_eth(0x86DD) + header + bytes(32) + payload
            engine._append_packet(raw, 1, redact=True, cfg=paranoia_defaults)
    assert [p['dst_port'] for p in engine.get_all_packets()] == [443, 443]


def test_socket_read_failure_closes_and_audits_once(fresh_capture_engine, paranoia_defaults):
    engine = fresh_capture_engine
    engine._running = True
    sock = MagicMock()
    sock.recvfrom.side_effect = OSError('synthetic read failure')
    with patch('api.capture.socket.socket', return_value=sock), patch('api.capture.socket.AF_PACKET', 17, create=True):
        engine._run_loop('test0', '', paranoia_defaults)
    sock.close.assert_called_once()
    assert not engine.status()['running']
    event = AuditEvent.objects.get(category='capture')
    assert event.level == 'error' and event.actor == 'system'
