import collections
import socket
import time
from unittest.mock import MagicMock, patch

import pytest

from api.capture import CaptureEngine


pytestmark = pytest.mark.unit


def _running_engine(engine):
    engine._running = True
    engine._started_at = 100.0
    return engine


@pytest.mark.django_db
def test_start_defaults_and_buffer_capacity(fresh_capture_engine, paranoia_defaults):
    paranoia_defaults.ring_buffer_size = 100
    paranoia_defaults.exclude_management_traffic = False
    paranoia_defaults.save()
    with patch('api.capture.list_interfaces', return_value=[]), patch('api.capture.threading.Thread') as thread:
        thread.return_value.start = MagicMock()
        fresh_capture_engine.start('', '')

    status = fresh_capture_engine.status()
    assert status['interface'] == 'any'
    assert status['buffer_capacity'] == 100
    assert status['effective_bpf'] == ''
    assert status['running'] is True
    thread.return_value.start.assert_called_once_with()


@pytest.mark.django_db
def test_start_without_management_exclusion(fresh_capture_engine, paranoia_defaults):
    paranoia_defaults.exclude_management_traffic = False
    paranoia_defaults.strict_bpf_validation = False
    paranoia_defaults.save()
    with patch('api.capture.list_interfaces', return_value=[{'name': 'test0'}]), \
            patch('api.capture.shutil.which', return_value='/usr/bin/tcpdump'), patch('api.capture.threading.Thread'):
        fresh_capture_engine.start('test0', 'custom-expression')
    assert fresh_capture_engine.status()['effective_bpf'] == 'custom-expression'


def test_append_packet_honors_running_paused_and_ring_limit(fresh_capture_engine, sample_http_frame):
    engine = _running_engine(fresh_capture_engine)
    engine._buffer = collections.deque(maxlen=100)
    for index in range(105):
        engine._append_packet(sample_http_frame, 101.0 + index, redact=True)
    assert engine.status()['packet_count'] == 100
    assert engine.status()['total_seen'] == 105
    assert engine.query_packets()['packets'][0]['no'] == 6

    engine.set_paused(True)
    engine._append_packet(sample_http_frame, 300.0, redact=True)
    assert engine.status()['total_seen'] == 105
    engine.set_paused(False)
    engine._running = False
    engine._append_packet(sample_http_frame, 300.0, redact=True)
    assert engine.status()['total_seen'] == 105


def test_query_pagination_and_stream_edge_cases(fresh_capture_engine, sample_http_frame):
    engine = _running_engine(fresh_capture_engine)
    for index in range(3):
        engine._append_packet(sample_http_frame, 100.0 + index, redact=True)

    result = engine.query_packets('http', offset=1, limit=1)
    assert result['total'] == 3
    assert result['buffered'] == 3
    assert [p['no'] for p in result['packets']] == [2]
    assert 'raw_b64' not in result['packets'][0]
    assert engine.get_packet(999) is None
    assert engine.follow_stream('') == []
    assert engine.follow_stream('unknown') == []
    assert engine.get_all_packets()[-1]['no'] == 3


def test_analytics_empty_and_dns_http_buckets(fresh_capture_engine, sample_http_frame, sample_dns_frame):
    empty = fresh_capture_engine.analytics()
    assert empty['total_packets'] == 0
    assert empty['length_distribution'] == {'0-64': 0, '65-256': 0, '257-1024': 0, '1025+': 0}

    engine = _running_engine(fresh_capture_engine)
    engine._append_packet(sample_http_frame, 101.0, redact=True)
    engine._append_packet(sample_dns_frame, 102.0, redact=True)
    engine._append_packet(b'x' * 1500, 103.0, redact=True)
    stats = engine.analytics()
    assert stats['total_packets'] == 3
    assert stats['total_bytes'] == sum(p['length'] for p in engine.get_all_packets())
    assert {p['protocol'] for p in stats['protocols']} == {'HTTP', 'DNS', 'RAW'}
    assert stats['http_hosts'] == [{'host': 'srv.local', 'count': 1}]
    assert stats['dns_queries'] == [{'name': 'api.example.com', 'count': 1}]
    assert stats['length_distribution']['1025+'] == 1
    assert len(stats['conversations']) == 3


def test_stop_terminates_process_and_clear_resets_counter(fresh_capture_engine):
    engine = _running_engine(fresh_capture_engine)
    process = MagicMock()
    engine._proc = process
    engine._counter = 4
    engine._buffer.append({'no': 4})

    with patch('api.capture.log_audit'):
        engine.stop(actor='tester', client_ip='192.0.2.1')
        engine.clear()

    process.terminate.assert_called_once_with()
    process.wait.assert_called_once_with(timeout=2)
    assert engine._proc is None
    assert engine.status()['running'] is False
    assert engine.status()['packet_count'] == 0
    assert engine.status()['total_seen'] == 0


def test_stop_waits_for_worker_thread(fresh_capture_engine):
    engine = _running_engine(fresh_capture_engine)
    worker = MagicMock()
    worker.is_alive.return_value = True
    worker.__ne__.return_value = True
    engine._thread = worker
    with patch('api.capture.log_audit'):
        engine.stop()
    worker.join.assert_called_once_with(timeout=2)


def test_stop_kills_unresponsive_process(fresh_capture_engine):
    engine = _running_engine(fresh_capture_engine)
    process = MagicMock()
    process.wait.side_effect = TimeoutError('timeout')
    engine._proc = process
    with patch('api.capture.log_audit'):
        engine.stop()
    process.kill.assert_called_once_with()


@pytest.mark.django_db
def test_tcpdump_uses_safe_arguments_and_promiscuous_flag(fresh_capture_engine, paranoia_defaults):
    paranoia_defaults.disable_promiscuous_mode = True
    engine = fresh_capture_engine
    engine._running = True
    process = MagicMock()
    process.stdout.read.return_value = b''
    with patch('api.capture.subprocess.Popen', return_value=process) as popen:
        assert engine._run_tcpdump('/usr/bin/tcpdump', 'any', 'tcp', paranoia_defaults, time.time() + 1) is False
    args, kwargs = popen.call_args
    assert args[0] == ['/usr/bin/tcpdump', '-i', 'any', '-U', '-n', '-s', '0', '-w', '-', '-p', 'tcp']
    assert kwargs['shell'] is False
    assert set(kwargs['env']) == {'PATH'}


@pytest.mark.django_db
def test_tcpdump_oserror_falls_back(fresh_capture_engine, paranoia_defaults):
    with patch('api.capture.subprocess.Popen', side_effect=OSError('missing')):
        assert fresh_capture_engine._run_tcpdump('tcpdump', 'any', '', paranoia_defaults, time.time() + 1) is False


@pytest.mark.django_db
def test_run_loop_falls_back_when_tcpdump_exits_early(fresh_capture_engine, paranoia_defaults):
    engine = _running_engine(fresh_capture_engine)
    process = MagicMock()
    process.stdout.read.return_value = b''
    observed = {}

    def fake_fallback(_cfg, _deadline):
        observed['running'] = engine._running
        observed['stop_set'] = engine._stop_event.is_set()
        engine._running = False
        engine._stop_event.set()

    with patch('api.capture.shutil.which', return_value='/usr/bin/tcpdump'), \
            patch('api.capture.subprocess.Popen', return_value=process), \
            patch.object(engine, '_run_af_packet', return_value=False), \
            patch.object(engine, '_run_fallback_telemetry', side_effect=fake_fallback) as fallback:
        engine._run_loop('any', '', paranoia_defaults)

    fallback.assert_called_once()
    assert observed == {'running': True, 'stop_set': False}
    process.terminate.assert_called_once_with()


@pytest.mark.django_db
def test_af_packet_socket_branch(fresh_capture_engine, paranoia_defaults, sample_http_frame):
    sock = MagicMock()
    sock.recvfrom.side_effect = [(sample_http_frame, None), socket.timeout(), KeyboardInterrupt()]
    engine = fresh_capture_engine
    engine._running = True
    engine._started_at = time.time()
    with patch('api.capture.socket.socket', return_value=sock), patch('api.capture.socket.AF_PACKET', 17, create=True):
        with pytest.raises(KeyboardInterrupt):
            engine._run_af_packet('any', paranoia_defaults, time.time() + 5)
    sock.close.assert_called_once_with()
    assert engine.status()['packet_count'] == 1


@pytest.mark.django_db
def test_fallback_telemetry_skips_management_and_ipv6(fresh_capture_engine, paranoia_defaults):
    tcp = MagicMock(
        type=socket.SOCK_STREAM,
        laddr=MagicMock(ip='127.0.0.1', port=12345),
        raddr=MagicMock(ip='127.0.0.1', port=80),
    )
    management = MagicMock(
        type=socket.SOCK_STREAM,
        laddr=MagicMock(ip='127.0.0.1', port=8000),
        raddr=MagicMock(ip='127.0.0.1', port=50000),
    )
    ipv6 = MagicMock(
        type=socket.SOCK_STREAM,
        laddr=MagicMock(ip='::1', port=12345),
        raddr=MagicMock(ip='::1', port=80),
    )
    engine = _running_engine(fresh_capture_engine)

    def finish_poll(_timeout):
        engine._stop_event.set()

    with patch('api.capture.psutil.net_connections', return_value=[management, ipv6, tcp]), \
            patch.object(engine._stop_event, 'wait', side_effect=finish_poll):
        engine._run_fallback_telemetry(paranoia_defaults, time.time() + 2)
    packets = engine.get_all_packets()
    assert len(packets) == 1
    assert (packets[0]['src_port'], packets[0]['dst_port']) == (12345, 80)
    assert packets[0]['protocol'] == 'HTTP' and packets[0]['redacted']
