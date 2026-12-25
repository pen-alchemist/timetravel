import io
import time
from unittest.mock import MagicMock, patch

import allure
import pytest

from api.capture import _synth_ethernet_ipv4_tcp, _synth_ethernet_ipv4_udp, list_interfaces
from api.dissector import build_pcap_bytes, dissect_raw_packet


@allure.epic('Packet Engine')
@allure.feature('Capture Engine')
@pytest.mark.unit
def test_list_interfaces():
    ifaces = list_interfaces()
    assert isinstance(ifaces, list)
    assert [i['name'] for i in ifaces] == ['test0']
    assert (ifaces[0]['bytes_recv'], ifaces[0]['bytes_sent']) == (2048, 1024)
    with patch('api.capture.psutil.net_if_addrs', return_value={}):
        assert list_interfaces() == []


@allure.epic('Packet Engine')
@allure.feature('Capture Engine')
@pytest.mark.unit
@pytest.mark.django_db
def test_engine_lifecycle_packets_stream_and_analytics(fresh_capture_engine, paranoia_defaults, sample_http_frame):
    ifaces = list_interfaces()
    iface = ifaces[0]['name']

    with pytest.raises(ValueError):
        fresh_capture_engine.start(iface, 'tcp; rm -rf /')
    with pytest.raises(ValueError):
        fresh_capture_engine.start('nonexistent-nic-99', '')

    with patch('api.capture.shutil.which', return_value=None):
        fresh_capture_engine.start(iface, 'tcp')
        st = fresh_capture_engine.status()
        assert st['running'] is True
        assert 'not port 8000' in st['effective_bpf']

        fresh_capture_engine._append_packet(sample_http_frame, time.time(), redact=True)
        fresh_capture_engine.set_paused(True)
        assert fresh_capture_engine.status()['paused'] is True

        res = fresh_capture_engine.query_packets('http', 0, 50)
        assert res['total'] == 1
        pkt_no = res['packets'][0]['no']
        detail = fresh_capture_engine.get_packet(pkt_no)
        assert detail is not None
        stream = fresh_capture_engine.follow_stream(detail['stream_id'])
        assert len(stream) == 1
        assert stream[0]['redacted'] and 'srv.local' in stream[0]['text']
        assert fresh_capture_engine.analytics()['total_packets'] >= 1

        fresh_capture_engine.clear()
        assert fresh_capture_engine.status()['packet_count'] == 0
        fresh_capture_engine.stop()
        assert fresh_capture_engine.status()['running'] is False
    assert paranoia_defaults.exclude_management_traffic is True


@allure.epic('Packet Engine')
@allure.feature('Capture Engine')
@pytest.mark.unit
@pytest.mark.django_db
def test_tcpdump_stream_reader_and_synth_helpers(fresh_capture_engine, paranoia_defaults):
    raw_tcp = _synth_ethernet_ipv4_tcp('10.0.0.1', '10.0.0.2', 12345, 80, 0x18, b'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
    raw_udp = _synth_ethernet_ipv4_udp('10.0.0.1', '8.8.8.8', 54321, 53, b'\x00' * 12)
    pkt1 = dissect_raw_packet(raw_tcp, 1700000000.0, 1)
    pkt2 = dissect_raw_packet(raw_udp, 1700000001.0, 2)
    pcap_stream = build_pcap_bytes([pkt1, pkt2])

    fresh_capture_engine._running = True
    mock_proc = MagicMock()
    mock_proc.stdout = io.BytesIO(pcap_stream)
    with patch('api.capture.subprocess.Popen', return_value=mock_proc):
        ok = fresh_capture_engine._run_tcpdump('tcpdump', 'any', '', paranoia_defaults, time.time() + 5)
    assert ok is True
    assert fresh_capture_engine.status()['packet_count'] == 2
