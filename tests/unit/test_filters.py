import allure
import pytest

from api.dissector import dissect_raw_packet
from api.filters import compile_display_filter, validate_bpf_filter
from tests.conftest import build_eth, build_ipv4, build_udp


@allure.epic('Packet Engine')
@allure.feature('BPF & Display Filters')
@pytest.mark.unit
@pytest.mark.parametrize('expr,strict,expected', [
    ('', True, True),
    ('(tcp port 443 or udp port 53) and not host 10.0.0.1', True, True),
    ('net 192.168.1.0/24 and ether host aa:bb:cc:dd:ee:ff', True, True),
    ('x' * 300, True, False),
    ('tcp; id', True, False),
    ('((tcp)', True, False),
    ('tcp)', True, False),
    ('-r /etc/passwd', True, False),
    ('unknownkeyword', True, False),
    ('customexpr', False, True),
])
def test_bpf_validation_cases(expr, strict, expected):
    ok, _err = validate_bpf_filter(expr, strict=strict)
    assert ok is expected


@allure.epic('Packet Engine')
@allure.feature('BPF & Display Filters')
@pytest.mark.unit
def test_display_filter_expressions(sample_http_frame):
    pkt = dissect_raw_packet(sample_http_frame, 1.0, 1)

    with allure.step('Evaluate valid Wireshark display filter expressions'):
        assert compile_display_filter('')(pkt) is True
        assert compile_display_filter('http')(pkt) is True
        assert compile_display_filter('tcp and ipv4')(pkt) is True
        assert compile_display_filter('ip.src == 192.168.1.10 && ip.dst == 10.0.0.20')(pkt) is True
        assert compile_display_filter('ip.addr == 10.0.0.20')(pkt) is True
        assert compile_display_filter('tcp.srcport == 50001 and tcp.dstport == 80')(pkt) is True
        assert compile_display_filter('tcp.port == 80')(pkt) is True
        assert compile_display_filter('frame.len >= 50 and frame.len < 5000')(pkt) is True
        assert compile_display_filter('frame.number == 1')(pkt) is True
        assert compile_display_filter('tcp.flags.psh == 1 and tcp.flags.rst != 1')(pkt) is True
        assert compile_display_filter('http.host contains "srv.local"')(pkt) is True
        assert compile_display_filter('frame contains "GET"')(pkt) is True
        assert compile_display_filter('not tcp or udp')(pkt) is False

    with allure.step('Evaluate UDP negation filter'):
        udp_pkt = dissect_raw_packet(build_eth() + build_ipv4('1.1.1.1', '2.2.2.2', 17, build_udp(1111, 2222, b'hi')), 2.0, 2)
        assert compile_display_filter('udp and not tcp')(udp_pkt) is True

    with allure.step('Reject malformed display filters'):
        for bad in ('(tcp', 'ip.src ==', 'x' * 600, 'tcp and'):
            with pytest.raises(ValueError):
                compile_display_filter(bad)
