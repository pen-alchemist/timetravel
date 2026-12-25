"""Pure-Python Wireshark-style packet dissector, payload redactor, and PCAP serializer."""
import base64
import ipaddress
import re
import struct

_REDACT_PATTERNS = [
    re.compile(rb'(?i)((?:authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrftoken)[ \t]*:[ \t]*)([^\r\n]+)'),
    re.compile(rb'(?i)(\bbearer[ \t]+)([^\s,;]+)'),
    re.compile(rb'(?i)((?:password|passwd|pwd|secret|token|api_key|apikey|access_token)=)([^&\s]+)'),
    re.compile(rb'(?i)("(?:password|passwd|secret|token|api_key)"\s*:\s*")((?:\\.|[^"\\])+)'),
]


def redact_sensitive_bytes(data: bytes, *, fixed_width=False) -> tuple[bytes, bool]:
    """Mask sensitive values. Keep wire offsets intact in binary representations."""
    def mask(match):
        value = b'[REDACTED]'
        if fixed_width:
            size = len(match[2])
            value = value.ljust(size, b'*') if size >= len(value) else b'*' * size
        return match[1] + value

    changed = False
    for pattern in _REDACT_PATTERNS:
        data, count = pattern.subn(mask, data)
        changed |= bool(count)
    return data, changed


def printable_payload(data):
    return ''.join(chr(b) if 32 <= b < 127 or b in (10, 13, 9) else '.' for b in data)


def _mac_str(raw: bytes) -> str:
    return ':'.join(f'{b:02x}' for b in raw[:6])


def _parse_dns(payload: bytes) -> dict | None:
    if len(payload) < 12:
        return None
    tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack('!HHHHHH', payload[:12])
    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    rcode = flags & 0xF
    qname_parts = []
    idx = 12
    qtype = 0
    try:
        while idx < len(payload):
            length = payload[idx]
            idx += 1
            if length == 0:
                break
            if length & 0xC0:
                break
            if idx + length > len(payload):
                break
            qname_parts.append(payload[idx:idx + length].decode('utf-8', errors='replace'))
            idx += length
        if idx + 4 <= len(payload):
            qtype, _qclass = struct.unpack('!HH', payload[idx:idx + 4])
    except Exception:
        pass
    qtypes = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 65: 'HTTPS'}
    qname = '.'.join(qname_parts) or '<root>'
    qt_str = qtypes.get(qtype, str(qtype))
    kind = 'Response' if qr else 'Query'
    return {
        'tx_id': f'0x{tx_id:04x}',
        'kind': kind,
        'opcode': opcode,
        'rcode': rcode,
        'questions': qdcount,
        'answers': ancount,
        'authority': nscount,
        'additional': arcount,
        'qname': qname,
        'qtype': qt_str,
        'summary': f'Standard {kind.lower()} 0x{tx_id:04x} {qt_str} {qname}',
    }


def _parse_tls(payload: bytes) -> dict | None:
    if len(payload) < 5:
        return None
    content_type = payload[0]
    if content_type not in (20, 21, 22, 23):
        return None
    ver_major, ver_minor = payload[1], payload[2]
    if ver_major != 3 or ver_minor not in (0, 1, 2, 3, 4):
        return None
    rec_len = struct.unpack('!H', payload[3:5])[0]
    ver_map = {(3, 0): 'SSL 3.0', (3, 1): 'TLS 1.0', (3, 2): 'TLS 1.1', (3, 3): 'TLS 1.2', (3, 4): 'TLS 1.3'}
    ct_map = {20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data'}
    version_str = ver_map.get((ver_major, ver_minor), f'{ver_major}.{ver_minor}')
    ct_str = ct_map.get(content_type, 'TLS')
    sni = ''
    hs_type_str = ''

    if content_type == 22 and len(payload) >= 9:
        hs_type = payload[5]
        hs_map = {1: 'Client Hello', 2: 'Server Hello', 11: 'Certificate', 12: 'Server Key Exchange', 14: 'Server Hello Done', 16: 'Client Key Exchange'}
        hs_type_str = hs_map.get(hs_type, f'Handshake ({hs_type})')
        # Best-effort SNI extraction from ClientHello
        if hs_type == 1:
            for match in re.finditer(rb'\x00\x00(.{2})(.{2})\x00(.{2})', payload[9:], re.DOTALL):
                ext, names, size = struct.unpack('!HHxH', match[0][2:])
                start = 9 + match.end()
                candidate = payload[start:start + size]
                if (ext == names + 2 and size + 3 <= names and len(candidate) == size
                        and re.fullmatch(rb'[a-zA-Z0-9.-]{3,253}', candidate) and b'.' in candidate):
                    sni = candidate.decode('ascii')
                    break

    summary = hs_type_str or ct_str
    if sni:
        summary = f'{summary} (SNI: {sni})'
    return {
        'version': version_str,
        'content_type': ct_str,
        'length': rec_len,
        'handshake': hs_type_str,
        'sni': sni,
        'summary': f'{version_str} {summary}',
    }


def _parse_http(payload: bytes) -> dict | None:
    if not payload:
        return None
    methods = (b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ', b'OPTIONS ', b'PATCH ', b'HTTP/1.')
    if not payload.startswith(methods):
        return None
    text = payload[:2048].decode('utf-8', errors='replace')
    lines = text.split('\r\n')
    first_line = lines[0][:200]
    headers = {}
    for line in lines[1:25]:
        if ':' in line:
            k, v = line.split(':', 1)
            headers[k.strip()] = v.strip()[:200]
    return {
        'first_line': first_line,
        'host': headers.get('Host', headers.get('host', '')),
        'headers': headers,
        'summary': first_line,
    }


def dissect_raw_packet(
    raw_bytes: bytes,
    timestamp: float,
    number: int,
    *,
    time_rel: float = 0.0,
    redact: bool = True,
    has_ethernet: bool = True,
    linktype: int | None = None,
) -> dict:
    """Dissect raw Ethernet/IP packet bytes into Wireshark-like layers."""
    layers = [
        {
            'name': 'Frame',
            'summary': f'Frame {number}: {len(raw_bytes)} bytes on wire ({len(raw_bytes) * 8} bits)',
            'fields': {
                'frame.number': number,
                'frame.len': len(raw_bytes),
                'frame.time_relative': round(time_rel, 6),
            },
        }
    ]

    offset = 0
    ethertype = 0
    if linktype is None:
        linktype = 1 if has_ethernet else 101
    if linktype in (101, 228, 229) and raw_bytes:
        ethertype = {4: 0x0800, 6: 0x86DD}.get(raw_bytes[0] >> 4, 0)
    if linktype in (113, 276):
        offset = 16 if linktype == 113 else 20
        if len(raw_bytes) >= offset:
            ethertype = struct.unpack_from('!H', raw_bytes, 14 if linktype == 113 else 0)[0]
            layers.append({'name': 'Linux cooked capture', 'summary': f'Type: 0x{ethertype:04x}',
                           'fields': {'sll.protocol': ethertype}})
    if linktype == 1 and len(raw_bytes) >= 14:
        dst_mac = _mac_str(raw_bytes[0:6])
        src_mac = _mac_str(raw_bytes[6:12])
        ethertype = struct.unpack('!H', raw_bytes[12:14])[0]
        offset = 14
        et_name = {0x0800: 'IPv4 (0x0800)', 0x0806: 'ARP (0x0806)', 0x86DD: 'IPv6 (0x86dd)'}.get(ethertype, f'0x{ethertype:04x}')
        layers.append({
            'name': 'Ethernet II',
            'summary': f'Src: {src_mac}, Dst: {dst_mac}, Type: {et_name}',
            'fields': {'eth.src': src_mac, 'eth.dst': dst_mac, 'eth.type': f'0x{ethertype:04x}'},
        })

    while ethertype in (0x8100, 0x88A8) and len(raw_bytes) >= offset + 4:
        tag, ethertype = struct.unpack_from('!HH', raw_bytes, offset)
        offset += 4
        layers.append({'name': '802.1Q', 'summary': f'VLAN {tag & 4095}', 'fields': {'vlan.id': tag & 4095}})

    src_ip = ''
    dst_ip = ''
    src_port = None
    dst_port = None
    protocol = 'RAW'
    info = f'{len(raw_bytes)} bytes'
    ip_proto = None
    app_offset = offset
    flags_list = []
    end = len(raw_bytes)

    if ethertype == 0x0806 and len(raw_bytes) >= offset + 28:
        protocol = 'ARP'
        htype, ptype, hlen, plen, op = struct.unpack('!HHBBH', raw_bytes[offset:offset + 8])
        smac = _mac_str(raw_bytes[offset + 8:offset + 14])
        sip = str(ipaddress.IPv4Address(raw_bytes[offset + 14:offset + 18]))
        tmac = _mac_str(raw_bytes[offset + 18:offset + 24])
        tip = str(ipaddress.IPv4Address(raw_bytes[offset + 24:offset + 28]))
        src_ip, dst_ip = sip, tip
        op_str = 'Request' if op == 1 else 'Reply' if op == 2 else str(op)
        info = f'Who has {tip}? Tell {sip}' if op == 1 else f'{sip} is at {smac}'
        layers.append({
            'name': 'Address Resolution Protocol (ARP)',
            'summary': f'ARP {op_str}: {info}',
            'fields': {'arp.opcode': op_str, 'arp.src.hw_mac': smac, 'arp.src.proto_ipv4': sip, 'arp.dst.hw_mac': tmac, 'arp.dst.proto_ipv4': tip},
        })

    elif ethertype == 0x0800 and len(raw_bytes) >= offset + 20:
        ver_ihl = raw_bytes[offset]
        ihl = (ver_ihl & 0x0F) * 4
        if ver_ihl >> 4 == 4 and ihl >= 20 and len(raw_bytes) >= offset + ihl:
            total_len, ip_id, flags_frag, ttl, ip_proto = struct.unpack('!HHHBB', raw_bytes[offset + 2:offset + 10])
            src_ip = str(ipaddress.IPv4Address(raw_bytes[offset + 12:offset + 16]))
            dst_ip = str(ipaddress.IPv4Address(raw_bytes[offset + 16:offset + 20]))
            protocol = {1: 'ICMP', 6: 'TCP', 17: 'UDP'}.get(ip_proto, f'IP-{ip_proto}')
            layers.append({
                'name': 'Internet Protocol Version 4',
                'summary': f'Src: {src_ip}, Dst: {dst_ip}, TTL: {ttl}, Proto: {protocol}',
                'fields': {
                    'ip.version': 4,
                    'ip.hdr_len': ihl,
                    'ip.len': total_len,
                    'ip.id': f'0x{ip_id:04x}',
                    'ip.ttl': ttl,
                    'ip.proto': ip_proto,
                    'ip.src': src_ip,
                    'ip.dst': dst_ip,
                },
            })
            app_offset = offset + ihl
            end = min(end, offset + total_len)
            if flags_frag & 0x1FFF:
                ip_proto = None

    elif ethertype == 0x86DD and len(raw_bytes) >= offset + 40:
        vtf, payload_len, ip_proto, hop_limit = struct.unpack('!IHBB', raw_bytes[offset:offset + 8])
        src_ip = str(ipaddress.IPv6Address(raw_bytes[offset + 8:offset + 24]))
        dst_ip = str(ipaddress.IPv6Address(raw_bytes[offset + 24:offset + 40]))
        protocol = {58: 'ICMPv6', 6: 'TCP', 17: 'UDP'}.get(ip_proto, f'IPv6-{ip_proto}')
        layers.append({
            'name': 'Internet Protocol Version 6',
            'summary': f'Src: {src_ip}, Dst: {dst_ip}, Hop Limit: {hop_limit}',
            'fields': {'ipv6.src': src_ip, 'ipv6.dst': dst_ip, 'ipv6.plen': payload_len, 'ipv6.hlim': hop_limit, 'ipv6.nxt': ip_proto},
        })
        app_offset = offset + 40
        end = min(end, app_offset + payload_len)
        # Walk IPv6 options before interpreting ports. Fragments after the
        # first one lack a transport header, just as in IPv4.
        while ip_proto in (0, 43, 44, 51, 60):
            if app_offset + 8 > end:
                ip_proto = None
                break
            kind = ip_proto
            ip_proto, units = raw_bytes[app_offset:app_offset + 2]
            if kind == 44:
                fragment = struct.unpack_from('!H', raw_bytes, app_offset + 2)[0]
                app_offset += 8
                if fragment & 0xFFF8:
                    protocol = {6: 'TCP', 17: 'UDP'}.get(ip_proto, 'IPv6 fragment')
                    ip_proto = None
                    break
            else:
                app_offset += (units + 2) * 4 if kind == 51 else (units + 1) * 8
        protocol = {58: 'ICMPv6', 6: 'TCP', 17: 'UDP'}.get(ip_proto, protocol)

    payload_start = end
    payload_bytes = b''
    if ip_proto == 6 and end >= app_offset + 20:
        src_port, dst_port, seq, ack, off_flags, window = struct.unpack('!HHIIHH', raw_bytes[app_offset:app_offset + 16])
        tcp_hdr_len = ((off_flags >> 12) & 0x0F) * 4
        flags_byte = off_flags & 0x3F
        flag_names = [('FIN', 0x01), ('SYN', 0x02), ('RST', 0x04), ('PSH', 0x08), ('ACK', 0x10), ('URG', 0x20)]
        flags_list = [name for name, mask in flag_names if flags_byte & mask]
        flags_str = ', '.join(flags_list) or 'NONE'
        payload_start = app_offset + max(20, tcp_hdr_len)
        payload_bytes = raw_bytes[payload_start:end]
        info = f'{src_port} -> {dst_port} [{flags_str}] Seq={seq} Ack={ack} Win={window} Len={len(payload_bytes)}'
        layers.append({
            'name': 'Transmission Control Protocol',
            'summary': f'Src Port: {src_port}, Dst Port: {dst_port}, Seq: {seq}, Ack: {ack}, Len: {len(payload_bytes)}',
            'fields': {
                'tcp.srcport': src_port,
                'tcp.dstport': dst_port,
                'tcp.seq': seq,
                'tcp.ack': ack,
                'tcp.hdr_len': tcp_hdr_len,
                'tcp.flags': flags_str,
                'tcp.window_size': window,
                'tcp.len': len(payload_bytes),
            },
        })

    elif ip_proto == 17 and end >= app_offset + 8:
        src_port, dst_port, udp_len, _ = struct.unpack('!HHHH', raw_bytes[app_offset:app_offset + 8])
        payload_start = app_offset + 8
        end = min(end, app_offset + udp_len)
        payload_bytes = raw_bytes[payload_start:end]
        info = f'{src_port} -> {dst_port} Len={len(payload_bytes)}'
        layers.append({
            'name': 'User Datagram Protocol',
            'summary': f'Src Port: {src_port}, Dst Port: {dst_port}, Length: {udp_len}',
            'fields': {'udp.srcport': src_port, 'udp.dstport': dst_port, 'udp.length': udp_len},
        })

    elif ip_proto in (1, 58) and end >= app_offset + 4:
        icmp_type, icmp_code = raw_bytes[app_offset], raw_bytes[app_offset + 1]
        icmp_names = {0: 'Echo (ping) reply', 8: 'Echo (ping) request', 3: 'Destination unreachable', 11: 'Time exceeded'}
        tname = icmp_names.get(icmp_type, f'Type {icmp_type}')
        info = f'{tname} (code={icmp_code})'
        layers.append({
            'name': 'Internet Control Message Protocol',
            'summary': info,
            'fields': {'icmp.type': icmp_type, 'icmp.code': icmp_code},
        })

    # Application layer dissection + Paranoia Redaction
    clean_raw, was_redacted = redact_sensitive_bytes(raw_bytes, fixed_width=True) if redact else (raw_bytes, False)
    payload_length = len(payload_bytes)
    if payload_bytes:
        if was_redacted:
            payload_bytes, _ = redact_sensitive_bytes(clean_raw[payload_start:end])

        if src_port == 53 or dst_port == 53:
            dns = _parse_dns(payload_bytes)
            if dns:
                protocol = 'DNS'
                info = dns['summary']
                layers.append({'name': 'Domain Name System', 'summary': dns['summary'], 'fields': dns})
        elif src_port == 443 or dst_port == 443 or (len(payload_bytes) >= 5 and payload_bytes[0] in (20, 21, 22, 23) and payload_bytes[1] == 3):
            tls = _parse_tls(payload_bytes)
            if tls:
                protocol = 'TLS'
                info = tls['summary']
                layers.append({'name': 'Transport Layer Security', 'summary': tls['summary'], 'fields': tls})
        else:
            http = _parse_http(payload_bytes)
            if http:
                protocol = 'HTTP'
                info = http['summary']
                layers.append({'name': 'Hypertext Transfer Protocol', 'summary': http['summary'], 'fields': http})

    # Canonical 5-tuple stream ID for Follow Stream
    stream_id = ''
    if src_ip and dst_ip and src_port is not None and dst_port is not None:
        a = (src_ip, src_port)
        b = (dst_ip, dst_port)
        lo, hi = (a, b) if a <= b else (b, a)
        proto_tag = 'udp' if ip_proto == 17 else 'tcp'
        stream_id = f'{proto_tag}:{lo[0]}:{lo[1]}-{hi[0]}:{hi[1]}'

    preview = ''
    if payload_bytes:
        preview = printable_payload(payload_bytes[:512])

    return {
        'no': number,
        'timestamp': timestamp,
        'time_rel': round(time_rel, 6),
        'src': src_ip or '—',
        'dst': dst_ip or '—',
        'src_port': src_port,
        'dst_port': dst_port,
        'protocol': protocol,
        'length': len(raw_bytes),
        'info': info[:220],
        'flags': flags_list,
        'redacted': was_redacted,
        'layers': layers,
        'linktype': linktype,
        'raw_b64': base64.b64encode(clean_raw).decode('ascii'),
        'stream_id': stream_id,
        'payload_preview': preview,
        'payload_offset': payload_start,
        'payload_length': payload_length,
        'tcp_seq': seq if ip_proto == 6 and src_port is not None else None,
    }


def build_pcap_bytes(packets: list[dict]) -> bytes:
    """Serialize captured packets into standard libpcap format."""
    # Global header: magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
    linktypes = {pkt.get('linktype', 1) for pkt in packets}
    if len(linktypes) > 1:
        raise ValueError('Classic PCAP requires a single link type. Clear before changing adapters.')
    chunks = [struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, next(iter(linktypes), 1))]
    for pkt in packets:
        raw = base64.b64decode(pkt.get('raw_b64', '') or '')
        ts = float(pkt.get('timestamp', 0.0))
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        chunks.append(struct.pack('<IIII', sec, usec, len(raw), len(raw)))
        chunks.append(raw)
    return b''.join(chunks)
