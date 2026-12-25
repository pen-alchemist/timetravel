import pytest

from api.filters import _compare, _extract_field, _match_bare_keyword, compile_display_filter, validate_bpf_filter


pytestmark = pytest.mark.unit


@pytest.mark.parametrize('expr', [
    'tcp || udp',
    'not (udp or arp) and frame.len >= 0',
    'FRAME.NUMBER == 1',
    'tcp && ip.addr != 203.0.113.99',
    '!(udp)',
])
def test_display_filter_boolean_aliases(expr):
    packet = {
        'no': 1, 'length': 60, 'src': '192.0.2.1', 'dst': '198.51.100.2',
        'src_port': 1234, 'dst_port': 443, 'protocol': 'TLS', 'flags': [],
        'layers': [{'name': 'Internet Protocol Version 4'}, {'name': 'Transmission Control Protocol'}],
    }
    assert compile_display_filter(expr)(packet) is True


@pytest.mark.parametrize('field,expected', [
    ('ip.src', '192.0.2.1'),
    ('ipv6.src', None),
    ('ip.dst', '198.51.100.2'),
    ('tcp.srcport', 1234),
    ('udp.srcport', None),
    ('tcp.dstport', 443),
    ('udp.port', None),
    ('frame.len', 60),
    ('frame.number', 1),
    ('tcp.flags.syn', 1),
    ('tcp.flags.ack', 0),
    ('dns.qname', 'example.com'),
    ('qname', 'example.com'),
    ('missing.field', None),
])
def test_extract_field_aliases(field, expected):
    packet = {
        'no': 1, 'length': 60, 'src': '192.0.2.1', 'dst': '198.51.100.2',
        'src_port': 1234, 'dst_port': 443, 'flags': ['SYN'],
        'info': 'request', 'payload_preview': 'body',
        'layers': [{'name': 'Internet Protocol Version 4'}, {'name': 'Transmission Control Protocol'},
                   {'name': 'DNS', 'fields': {'qname': 'example.com'}}],
    }
    assert _extract_field(packet, field) == expected


@pytest.mark.parametrize('lhs,op,rhs,expected', [
    (None, '==', 'x', False),
    ([None, 'Value'], '==', 'value', True),
    ([1, 2], '>', '1', True),
    ('Example.COM', 'contains', 'example', True),
    (10, '<=', '10', True),
    (10, '>=', '11', False),
    ('not-a-number', '<', '10', False),
    ('value', 'unknown', 'value', False),
])
def test_comparison_edge_cases(lhs, op, rhs, expected):
    assert _compare(lhs, op, rhs) is expected


@pytest.mark.parametrize('keyword,layers,expected', [
    ('tcp', [{'name': 'Transmission Control Protocol'}], True),
    ('udp', [{'name': 'User Datagram Protocol'}], True),
    ('ip', [{'name': 'Internet Protocol Version 4'}], True),
    ('ipv6', [{'name': 'Internet Protocol Version 6'}], True),
    ('dns', [], False),
    ('udp', [], False),
])
def test_bare_protocol_matching(keyword, layers, expected):
    packet = {'protocol': 'other', 'src_port': 1234, 'layers': layers}
    assert _match_bare_keyword(packet, keyword) is expected


@pytest.mark.parametrize('expr', [
    'tcp udp', '()', 'not', 'ip.src == ()', '(tcp))', 'tcp and (or udp)',
    'frame.len > nope extra',
])
def test_display_filter_rejects_malformed_syntax(expr):
    with pytest.raises(ValueError):
        compile_display_filter(expr)


@pytest.mark.parametrize('expr,strict', [
    ('tcp\nid', False),
    ('tcp|udp', False),
    ('tcp`id`', False),
    ('tcp && id', False),
    ('((tcp)', False),
    ('port 99999999999999999999', True),
])
def test_bpf_rejects_dangerous_input_even_without_strict_mode(expr, strict):
    valid, error = validate_bpf_filter(expr, strict=strict)
    if expr == 'port 99999999999999999999':
        assert valid is False
    else:
        assert valid is False
        assert error
