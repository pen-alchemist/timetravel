"""Live network packet capture engine with tcpdump/AF_PACKET/telemetry fallback."""
import base64
import collections
import os
import shutil
import socket
import struct
import subprocess
import threading
import time
import uuid

import psutil
from django.conf import settings
from django.db import close_old_connections

from .dissector import dissect_raw_packet, printable_payload, redact_sensitive_bytes
from .filters import compile_display_filter, validate_bpf_filter
from .models import ParanoiaSettings, log_audit


def list_interfaces() -> list[dict]:
    """Return host network interfaces with addresses and live counters."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True) or {}
    result = []
    for name, addr_list in addrs.items():
        st = stats.get(name)
        nic_io = io.get(name)
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
        ipv6 = [a.address for a in addr_list if a.family == socket.AF_INET6]
        mac = [a.address for a in addr_list if getattr(psutil, 'AF_LINK', -1) == a.family]
        result.append({
            'name': name,
            'is_up': bool(st.isup) if st else None,
            'speed_mbps': getattr(st, 'speed', None),
            'mtu': getattr(st, 'mtu', None),
            'ipv4': ipv4,
            'ipv6': ipv6,
            'mac': mac[0] if mac else '',
            'bytes_sent': getattr(nic_io, 'bytes_sent', None),
            'bytes_recv': getattr(nic_io, 'bytes_recv', None),
            'packets_sent': getattr(nic_io, 'packets_sent', None),
            'packets_recv': getattr(nic_io, 'packets_recv', None),
            'errin': getattr(nic_io, 'errin', None),
            'dropin': getattr(nic_io, 'dropin', None),
        })
    return result


def _synth_ethernet_ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, flags: int, payload: bytes) -> bytes:
    """Build a valid Ethernet + IPv4 + TCP frame for fallback telemetry packets."""
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    tcp_hdr = struct.pack('!HHIIHHHH', sport, dport, 1000, 1, (5 << 12) | flags, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, total_len, 1, 0, 64, 6, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def _synth_ethernet_ipv4_udp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b'\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00'
    udp_hdr = struct.pack('!HHHH', sport, dport, 8 + len(payload), 0)
    total_len = 20 + len(udp_hdr) + len(payload)
    ip_hdr = struct.pack(
        '!BBHHHBBH4s4s',
        0x45, 0, total_len, 2, 0, 64, 17, 0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + udp_hdr + payload


_PORTABLE_FILTERS = {
    '': '', 'tcp': 'tcp', 'udp': 'udp', 'ip': 'ip', 'ip6': 'ipv6',
    'icmp': 'icmp', 'icmp6': 'icmpv6', 'arp': 'arp',
}


def _excluded(packet, cfg):
    if not cfg or not cfg.exclude_management_traffic:
        return False
    if cfg.management_port in (packet['src_port'], packet['dst_port']):
        return True
    # Incomplete transport headers and non-initial fragments cannot prove
    # that the packet belongs to a different port.
    return packet['protocol'] in ('TCP', 'UDP') and packet['src_port'] is None


class CaptureEngine:
    """Thread-safe in-memory packet capture manager."""

    def __init__(self):
        self._lock = threading.Lock()
        self._lifecycle = threading.RLock()
        self._policy = None
        self._portable_filter = None
        self._buffer = collections.deque(maxlen=2000)
        self._running = False
        self._paused = False
        self._backend = 'idle'
        self._degraded = False
        self._interface = ''
        self._bpf_filter = ''
        self._effective_bpf = ''
        self._started_at = 0.0
        self._counter = 0
        self._tails = collections.OrderedDict()
        self._stop_event = threading.Event()
        self._thread = None
        self._proc = None

    def status(self) -> dict:
        with self._lock:
            return {
                'running': self._running,
                'paused': self._paused,
                'backend': self._backend,
                'degraded': self._degraded,
                'interface': self._interface,
                'bpf_filter': self._bpf_filter,
                'effective_bpf': self._effective_bpf,
                'packet_count': len(self._buffer),
                'total_seen': self._counter,
                'buffer_capacity': self._buffer.maxlen,
                'started_at': self._started_at or None,
                'tools': {
                    'tcpdump': bool(shutil.which('tcpdump')),
                    'tshark': bool(shutil.which('tshark')),
                },
            }

    def start(self, interface: str, bpf_filter: str, *, actor: str = 'admin', client_ip: str = ''):
        with self._lifecycle:
            self._start(interface, bpf_filter, actor, client_ip)

    def _start(self, interface, bpf_filter, actor, client_ip):
        cfg = ParanoiaSettings.get_solo()
        ok, err = validate_bpf_filter(bpf_filter, strict=cfg.strict_bpf_validation)
        if not ok:
            raise ValueError(err)

        iface = (interface or '').strip()
        if not iface:
            ifaces = list_interfaces()
            iface = ifaces[0]['name'] if ifaces else 'any'
        if iface != 'any' and not any(i['name'] == iface for i in list_interfaces()):
            raise ValueError(f'Unknown network interface: {iface}')

        effective_bpf = bpf_filter.strip()
        if cfg.exclude_management_traffic and cfg.management_port:
            excl = f'not port {int(cfg.management_port)}'
            effective_bpf = f'({effective_bpf}) and {excl}' if effective_bpf else excl

        portable = _PORTABLE_FILTERS.get(bpf_filter.strip().lower())
        if portable is None and not shutil.which('tcpdump'):
            raise ValueError('This capture filter requires tcpdump.')
        if self._running and (self._interface, self._effective_bpf) == (iface, effective_bpf):
            return
        self.stop(actor=actor, client_ip=client_ip)
        if self._thread and self._thread.is_alive():
            raise ValueError('Previous capture is still stopping. Please retry.')
        with self._lock:
            self._backend = 'starting'
            self._degraded = False
            self._policy = cfg
            self._portable_filter = compile_display_filter(portable) if portable else None
            cap = self._capacity(cfg)
            if self._buffer.maxlen != cap:
                self._buffer = collections.deque(self._buffer, maxlen=cap)
            self._running = True
            self._paused = False
            self._interface = iface
            self._bpf_filter = bpf_filter.strip()
            self._effective_bpf = effective_bpf
            self._started_at = time.time()
            self._stop_event.clear()

        self._thread = threading.Thread(
            target=self._run_loop,
            args=(iface, effective_bpf, cfg),
            daemon=True,
        )
        try:
            self._thread.start()
        except RuntimeError:
            self._finish(actor, client_ip, failed=True)
            raise
        log_audit(
            'info',
            'capture',
            f'Started capture on {iface}',
            actor=actor,
            client_ip=client_ip,
            detail="Filter applied" if effective_bpf else "",
        )

    @staticmethod
    def _capacity(cfg):
        return max(100, min(cfg.ring_buffer_size, settings.MAX_RING_BUFFER_SIZE, 20000))

    def save_settings(self, cfg, fields, *, actor, client_ip):
        """Serialize policy updates with starts. Return whether a restart is needed."""
        with self._lifecycle:
            cfg.save(update_fields=[*fields, 'updated_at'])
            cfg.refresh_from_db()
            # Changing adapter options needs a new handle. Stop explicitly
            # rather than continuing with a more permissive kernel filter.
            restart = self._running and bool(fields & {
                'management_port', 'exclude_management_traffic', 'disable_promiscuous_mode',
                'strict_bpf_validation', 'max_capture_seconds',
            })
            if restart:
                self.stop(actor=actor, client_ip=client_ip)
            with self._lock:
                if self._running:
                    self._policy = cfg
                if fields & {'management_port', 'exclude_management_traffic', 'ring_buffer_size', 'redact_payloads'}:
                    self._tails.clear()
                    retained = collections.deque(maxlen=self._capacity(cfg))
                    for pkt in self._buffer:
                        if _excluded(pkt, cfg):
                            continue
                        if cfg.redact_payloads and not pkt['redaction_enabled']:
                            pkt = dissect_raw_packet(
                                base64.b64decode(pkt['raw_b64']), pkt['timestamp'], pkt['no'],
                                time_rel=pkt['time_rel'], linktype=pkt['linktype'],
                            )
                            pkt = self._mask_continuation(pkt)
                            pkt['redaction_enabled'] = True
                            pkt['packet_id'] = uuid.uuid4().hex
                        retained.append(pkt)
                    self._buffer = retained
            return restart

    @staticmethod
    def _terminate_proc(proc):
        if not proc:
            return
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=2)
            except Exception:
                pass

    def stop(self, *, actor: str = 'admin', client_ip: str = ''):
        with self._lifecycle:
            self._finish(actor, client_ip)
            thread = self._thread
            if thread and thread is not threading.current_thread() and thread.is_alive():
                thread.join(timeout=2)

    def _finish(self, actor='system', client_ip='', *, failed=False):
        # Workers never take the lifecycle lock. stop() may be joining them.
        with self._lock:
            was_running = self._running
            self._running = False
            self._paused = False
            self._stop_event.set()
            proc = self._proc
            self._proc = None
            self._policy = None
            self._portable_filter = None
            self._tails.clear()
        self._terminate_proc(proc)
        if was_running:
            log_audit('error' if failed else 'info', 'capture',
                      'Capture worker failed' if failed else 'Stopped packet capture',
                      actor=actor, client_ip=client_ip)

    def set_paused(self, paused: bool):
        with self._lock:
            if self._running:
                self._paused = bool(paused)

    def clear(self, *, actor: str = 'admin', client_ip: str = ''):
        with self._lock:
            self._buffer.clear()
            self._tails.clear()
            self._counter = 0
        log_audit('info', 'capture', 'Cleared packet ring buffer', actor=actor, client_ip=client_ip)

    def _mask_continuation(self, packet):
        """Carry a bounded, already masked prefix across contiguous TCP segments."""
        size = packet['payload_length']
        if not size or packet['tcp_seq'] is None:
            return packet
        key = (packet['stream_id'], packet['src'], packet['src_port'])
        seq = packet['tcp_seq']
        start = packet['payload_offset']
        raw = base64.b64decode(packet['raw_b64'])
        data = raw[start:start + size]
        expected, prefix = self._tails.pop(key, (None, b''))
        if expected != seq:
            prefix = b''
        if prefix:
            joined, _ = redact_sensitive_bytes(prefix + data, fixed_width=True)
            if joined[-size:] != data:
                data = joined[-size:]
                packet = dissect_raw_packet(
                    raw[:start] + data + raw[start + size:], packet['timestamp'], packet['no'],
                    time_rel=packet['time_rel'], linktype=packet['linktype'],
                )
                packet['redacted'] = True
        self._tails[key] = ((seq + size) % 2**32, (prefix + data)[-512:])
        if len(self._tails) > self._buffer.maxlen:
            self._tails.popitem(last=False)
        return packet

    def _append_packet(self, raw_bytes: bytes, ts: float, *, redact: bool, has_eth: bool = True, cfg=None, linktype=None):
        with self._lock:
            if not self._running or self._paused:
                return
            policy = self._policy or cfg
            if policy:
                redact = policy.redact_payloads
            num = self._counter + 1
            rel = ts - self._started_at if self._started_at else 0.0
            pkt = dissect_raw_packet(raw_bytes, ts, num, time_rel=rel, redact=redact,
                                     has_ethernet=has_eth, linktype=linktype)
            if _excluded(pkt, policy) or (self._portable_filter and not self._portable_filter(pkt)):
                return
            if redact:
                pkt = self._mask_continuation(pkt)
            self._counter = num
            # Frame numbers restart after clear. Late responses must still identify the original frame.
            pkt['redaction_enabled'] = redact
            pkt['packet_id'] = uuid.uuid4().hex
            self._buffer.append(pkt)

    def _run_loop(self, iface: str, bpf: str, cfg: ParanoiaSettings):
        try:
            self._capture(iface, bpf, cfg)
        except Exception:
            self._finish(failed=True)
        finally:
            self._finish()
            if threading.current_thread() is self._thread:
                close_old_connections()

    def _capture(self, iface, bpf, cfg):
        max_secs = max(10, int(cfg.max_capture_seconds or 600))
        deadline = time.time() + max_secs

        # 1. Try tcpdump piped libpcap stream
        tcpdump_bin = shutil.which('tcpdump')
        if tcpdump_bin:
            if self._run_tcpdump(tcpdump_bin, iface, bpf, cfg, deadline):
                return

        if self._stop_event.is_set():
            return
        if self._bpf_filter.lower() not in _PORTABLE_FILTERS:
            raise RuntimeError('Filter requires tcpdump')

        # 2. Try Linux AF_PACKET raw socket
        if hasattr(socket, 'AF_PACKET'):
            if self._run_af_packet(iface, cfg, deadline):
                return

        if self._stop_event.is_set():
            return
        # 3. Degraded fallback: live socket telemetry synthesizer
        with self._lock:
            self._backend = 'fallback-telemetry'
            self._degraded = True
        self._run_fallback_telemetry(cfg, deadline)

    def _run_tcpdump(self, binary: str, iface: str, bpf: str, cfg: ParanoiaSettings, deadline: float) -> bool:
        cmd = [binary, '-i', iface, '-U', '-n', '-s', '0', '-w', '-']
        if cfg.disable_promiscuous_mode:
            cmd.append('-p')
        if bpf:
            cmd.append(bpf)
        env = {'PATH': os.environ.get('PATH', '/usr/sbin:/usr/bin:/sbin:/bin')}
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=env,
                shell=False,
            )
        except OSError:
            return False

        with self._lock:
            self._proc = proc
            self._backend = 'tcpdump'
            self._degraded = False

        # read() blocks on a quiet interface, including before the first record.
        timer = threading.Timer(max(0, deadline - time.time()), self._terminate_proc, args=(proc,))
        timer.daemon = True
        timer.start()
        try:
            if self._stop_event.is_set():
                return False
            ghdr = proc.stdout.read(24)
            if len(ghdr) < 24:
                return False
            magic = struct.unpack('<I', ghdr[:4])[0]
            endian = '<' if magic in (0xA1B2C3D4, 0xA1B23C4D) else '>'
            magic = struct.unpack(endian + 'I', ghdr[:4])[0]
            if magic not in (0xA1B2C3D4, 0xA1B23C4D):
                return False
            precision = 1_000_000_000 if magic == 0xA1B23C4D else 1_000_000
            linktype = struct.unpack(endian + 'I', ghdr[20:24])[0] & 0xFFFF
            if linktype not in (1, 101, 113, 228, 229, 276):
                return False

            while not self._stop_event.is_set() and time.time() < deadline:
                phdr = proc.stdout.read(16)
                if len(phdr) < 16:
                    break
                sec, usec, incl_len, _orig_len = struct.unpack(endian + 'IIII', phdr)
                if incl_len > 65535:
                    break
                data = proc.stdout.read(incl_len)
                if len(data) < incl_len:
                    break
                self._append_packet(data, sec + usec / precision, redact=cfg.redact_payloads,
                                    cfg=cfg, linktype=linktype)
            return True
        except OSError:
            return False
        finally:
            timer.cancel()
            with self._lock:
                owned = self._proc is proc
                if owned:
                    self._proc = None
            if owned:
                self._terminate_proc(proc)
            proc.stdout.close()

    def _run_af_packet(self, iface: str, cfg: ParanoiaSettings, deadline: float) -> bool:
        sock = None
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            if iface != 'any':
                sock.bind((iface, 0))
            sock.settimeout(0.5)
        except OSError:
            if sock is not None:
                sock.close()
            return False

        with self._lock:
            self._backend = 'af_packet'
            self._degraded = False

        try:
            while not self._stop_event.is_set() and time.time() < deadline:
                try:
                    raw, _addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                self._append_packet(raw, time.time(), redact=cfg.redact_payloads, cfg=cfg)
            return True
        finally:
            sock.close()

    def _run_fallback_telemetry(self, cfg: ParanoiaSettings, deadline: float):
        """Poll real OS sockets via psutil and emit representative frames."""
        while not self._stop_event.is_set() and time.time() < deadline:
            try:
                conns = psutil.net_connections(kind='inet')
            except (psutil.AccessDenied, OSError, RuntimeError):
                conns = []

            emitted = 0
            for c in conns:
                if self._stop_event.is_set():
                    break
                if not c.laddr or not c.raddr:
                    continue
                lip, lport = c.laddr.ip, c.laddr.port
                rip, rport = c.raddr.ip, c.raddr.port
                if ':' in lip or ':' in rip:
                    continue
                if cfg.exclude_management_traffic and (lport == cfg.management_port or rport == cfg.management_port):
                    continue
                if c.type == socket.SOCK_STREAM:
                    payload = b'GET /health HTTP/1.1\r\nHost: internal\r\nAuthorization: Bearer demo-secret-token\r\n\r\n' if rport in (80, 8080) else b'\x16\x03\x03\x00\x05\x01\x00\x00\x01\x00' if rport == 443 else b''
                    frame = _synth_ethernet_ipv4_tcp(lip, rip, lport, rport, 0x18 if payload else 0x10, payload)
                else:
                    frame = _synth_ethernet_ipv4_udp(lip, rip, lport, rport, b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03api\x07example\x03com\x00\x00\x01\x00\x01')
                self._append_packet(frame, time.time(), redact=cfg.redact_payloads, cfg=cfg)
                emitted += 1
                if emitted >= 8:
                    break

            if emitted == 0:
                # Emit a local loopback health frame so the inspector shows live heartbeat
                frame = _synth_ethernet_ipv4_tcp('127.0.0.1', '127.0.0.1', 51234, 443, 0x10, b'')
                self._append_packet(frame, time.time(), redact=cfg.redact_payloads, cfg=cfg)

            self._stop_event.wait(1.0)

    def query_packets(self, display_filter: str = '', offset: int = 0, limit: int = 200, *, latest=False) -> dict:
        pred = compile_display_filter(display_filter)
        with self._lock:
            snapshot = list(self._buffer)
        matched = [p for p in snapshot if pred(p)]
        total = len(matched)
        if latest:
            offset = max(0, total - limit)
        sliced = matched[offset:offset + limit]
        # Return lightweight list items (omit full raw_b64/layers in list view for speed)
        rows = [
            {
                'no': p['no'],
                'packet_id': p['packet_id'],
                'timestamp': p['timestamp'],
                'time_rel': p['time_rel'],
                'src': p['src'],
                'dst': p['dst'],
                'src_port': p['src_port'],
                'dst_port': p['dst_port'],
                'protocol': p['protocol'],
                'length': p['length'],
                'info': p['info'],
                'flags': p['flags'],
                'redacted': p['redacted'],
                'stream_id': p['stream_id'],
            }
            for p in sliced
        ]
        return {'total': total, 'buffered': len(snapshot), 'packets': rows}

    def get_packet(self, number: int) -> dict | None:
        with self._lock:
            for p in self._buffer:
                if p['no'] == number:
                    return p
        return None

    def follow_stream(self, stream_id: str) -> list[dict]:
        if not stream_id:
            return []
        with self._lock:
            snapshot = list(self._buffer)
        packets = [p for p in snapshot if p['stream_id'] == stream_id]

        def payload(packet):
            start = packet['payload_offset']
            return base64.b64decode(packet['raw_b64'])[start:start + packet['payload_length']]

        def segment(packet, data, masked=False):
            return {
                'no': packet['no'],
                'src': f"{packet['src']}:{packet['src_port']}",
                'dst': f"{packet['dst']}:{packet['dst_port']}",
                'text': printable_payload(data),
                'redacted': packet['redacted'] or masked,
            }

        if stream_id.startswith('udp:'):
            return [segment(p, payload(p)) for p in packets]

        # Each TCP direction has its own sequence space. Keep holes separate,
        # trim retransmitted bytes and mask again across segment boundaries.
        directions = collections.defaultdict(list)
        for packet in packets:
            if packet['payload_length']:
                directions[packet['src'], packet['src_port']].append(packet)
        ordered = []
        for direction in directions.values():
            origin = direction[0]['tcp_seq']

            def position(packet):
                return (packet['tcp_seq'] - origin + 2**31) % 2**32 - 2**31

            end = None
            runs = []
            for packet in sorted(direction, key=position):
                start = position(packet)
                if end is None or start > end:
                    runs.append([])
                    end = start
                chunk = payload(packet)[end - start:]
                if chunk:
                    runs[-1].append((packet, chunk))
                    end += len(chunk)
            # Preserve the capture order of turns between peers. Within a
            # direction, fill those positions in sequence order.
            slots = sorted(pkt['no'] for run in runs for pkt, _ in run)
            segments = []
            for run in runs:
                data = b''.join(chunk for _, chunk in run)
                if any(p['redaction_enabled'] for p, _ in run):
                    data, _ = redact_sensitive_bytes(data, fixed_width=True)
                offset = 0
                for pkt, chunk in run:
                    clean = data[offset:offset + len(chunk)]
                    segments.append(segment(pkt, clean, clean != chunk))
                    offset += len(chunk)
            ordered.extend(zip(slots, segments))
        return [seg for _, seg in sorted(ordered)]

    def get_all_packets(self) -> list[dict]:
        with self._lock:
            return list(self._buffer)

    def analytics(self) -> dict:
        with self._lock:
            snapshot = list(self._buffer)
        proto_counts = collections.Counter()
        proto_bytes = collections.Counter()
        conv_bytes = collections.Counter()
        conv_packets = collections.Counter()
        endpoints = collections.Counter()
        dns_queries = collections.Counter()
        http_hosts = collections.Counter()
        len_buckets = {'0-64': 0, '65-256': 0, '257-1024': 0, '1025+': 0}

        for p in snapshot:
            proto = p['protocol']
            length = p['length']
            proto_counts[proto] += 1
            proto_bytes[proto] += length
            endpoints[p['src']] += length
            endpoints[p['dst']] += length
            pair = tuple(sorted([p['src'], p['dst']]))
            conv_key = f'{pair[0]} <-> {pair[1]}'
            conv_bytes[conv_key] += length
            conv_packets[conv_key] += 1

            if length <= 64:
                len_buckets['0-64'] += 1
            elif length <= 256:
                len_buckets['65-256'] += 1
            elif length <= 1024:
                len_buckets['257-1024'] += 1
            else:
                len_buckets['1025+'] += 1

            for layer in p.get('layers', []):
                fields = layer.get('fields', {})
                if fields.get('kind') == 'Query' and fields.get('questions') and fields.get('qname'):
                    dns_queries[fields['qname']] += 1
                if 'host' in fields and fields['host']:
                    http_hosts[fields['host']] += 1

        return {
            'total_packets': len(snapshot),
            'total_bytes': sum(p['length'] for p in snapshot),
            'protocols': [
                {'protocol': k, 'packets': v, 'bytes': proto_bytes[k]}
                for k, v in proto_counts.most_common(12)
            ],
            'conversations': [
                {'pair': k, 'packets': conv_packets[k], 'bytes': v}
                for k, v in conv_bytes.most_common(10)
            ],
            'endpoints': [
                {'ip': k, 'bytes': v}
                for k, v in endpoints.most_common(10)
            ],
            'dns_queries': [{'name': k, 'count': v} for k, v in dns_queries.most_common(15)],
            'http_hosts': [{'host': k, 'count': v} for k, v in http_hosts.most_common(15)],
            'length_distribution': len_buckets,
        }


capture_engine = CaptureEngine()
