"""Live network packet capture engine with tcpdump/AF_PACKET/telemetry fallback."""
import collections
import os
import shutil
import socket
import struct
import subprocess
import threading
import time

import psutil

from .dissector import dissect_raw_packet
from .filters import compile_display_filter, validate_bpf_filter
from .models import ParanoiaSettings, log_audit


def list_interfaces() -> list[dict]:
    """Return host network interfaces with addresses and live counters."""
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True)
    result = []
    for name, addr_list in addrs.items():
        st = stats.get(name)
        nic_io = io.get(name)
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET]
        ipv6 = [a.address for a in addr_list if a.family == socket.AF_INET6]
        mac = [a.address for a in addr_list if getattr(psutil, 'AF_LINK', -1) == a.family]
        result.append({
            'name': name,
            'is_up': bool(st.isup) if st else True,
            'speed_mbps': st.speed if st else 0,
            'mtu': st.mtu if st else 1500,
            'ipv4': ipv4,
            'ipv6': ipv6[:2],
            'mac': mac[0] if mac else '',
            'bytes_sent': nic_io.bytes_sent if nic_io else 0,
            'bytes_recv': nic_io.bytes_recv if nic_io else 0,
            'packets_sent': nic_io.packets_sent if nic_io else 0,
            'packets_recv': nic_io.packets_recv if nic_io else 0,
            'errin': nic_io.errin if nic_io else 0,
            'dropin': nic_io.dropin if nic_io else 0,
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


class CaptureEngine:
    """Thread-safe in-memory packet capture manager."""

    def __init__(self):
        self._lock = threading.Lock()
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
        self._dropped = 0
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

        self.stop()

        with self._lock:
            cap = max(100, min(int(cfg.ring_buffer_size or 2000), 20000))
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
        self._thread.start()
        log_audit(
            'info',
            'capture',
            f'Started capture on {iface}',
            actor=actor,
            client_ip=client_ip,
            detail=f'bpf={effective_bpf or "<none>"}',
        )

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
            except Exception:
                pass

    def stop(self, *, actor: str = 'admin', client_ip: str = ''):
        was_running = False
        with self._lock:
            was_running = self._running
            self._running = False
            self._paused = False
            self._stop_event.set()
            proc = self._proc
            thread = self._thread
            self._proc = None
        self._terminate_proc(proc)
        if thread and thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=2)
        if was_running:
            log_audit('info', 'capture', 'Stopped packet capture', actor=actor, client_ip=client_ip)

    def set_paused(self, paused: bool):
        with self._lock:
            if self._running:
                self._paused = bool(paused)

    def clear(self, *, actor: str = 'admin', client_ip: str = ''):
        with self._lock:
            self._buffer.clear()
            self._counter = 0
        log_audit('info', 'capture', 'Cleared packet ring buffer', actor=actor, client_ip=client_ip)

    def _append_packet(self, raw_bytes: bytes, ts: float, *, redact: bool, has_eth: bool = True):
        with self._lock:
            if not self._running or self._paused:
                return
            self._counter += 1
            num = self._counter
            rel = ts - self._started_at if self._started_at else 0.0
            pkt = dissect_raw_packet(raw_bytes, ts, num, time_rel=rel, redact=redact, has_ethernet=has_eth)
            self._buffer.append(pkt)

    def _run_loop(self, iface: str, bpf: str, cfg: ParanoiaSettings):
        max_secs = max(10, int(cfg.max_capture_seconds or 600))
        deadline = time.time() + max_secs

        # 1. Try tcpdump piped libpcap stream
        tcpdump_bin = shutil.which('tcpdump')
        if tcpdump_bin:
            if self._run_tcpdump(tcpdump_bin, iface, bpf, cfg, deadline):
                return

        # 2. Try Linux AF_PACKET raw socket
        if hasattr(socket, 'AF_PACKET'):
            if self._run_af_packet(iface, cfg, deadline):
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
                stderr=subprocess.PIPE,
                env=env,
                shell=False,
            )
        except OSError:
            return False

        with self._lock:
            self._proc = proc
            self._backend = 'tcpdump'
            self._degraded = False

        succeeded = False
        try:
            ghdr = proc.stdout.read(24)
            if len(ghdr) < 24:
                return False
            magic = struct.unpack('<I', ghdr[:4])[0]
            endian = '<' if magic in (0xA1B2C3D4, 0xA1B23C4D) else '>'
            linktype = struct.unpack(endian + 'I', ghdr[20:24])[0]
            has_eth = linktype == 1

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
                self._append_packet(data, sec + usec / 1_000_000.0, redact=cfg.redact_payloads, has_eth=has_eth)
            succeeded = True
            return True
        except Exception:
            return False
        finally:
            if succeeded:
                self.stop(actor='system')
            else:
                with self._lock:
                    if self._proc is proc:
                        self._proc = None
                self._terminate_proc(proc)

    def _run_af_packet(self, iface: str, cfg: ParanoiaSettings, deadline: float) -> bool:
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
            if iface != 'any':
                sock.bind((iface, 0))
            sock.settimeout(0.5)
        except OSError:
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
                self._append_packet(raw, time.time(), redact=cfg.redact_payloads, has_eth=True)
            return True
        finally:
            sock.close()
            self.stop(actor='system')

    def _run_fallback_telemetry(self, cfg: ParanoiaSettings, deadline: float):
        """Poll real OS sockets via psutil and emit representative frames."""
        try:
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
                    self._append_packet(frame, time.time(), redact=cfg.redact_payloads, has_eth=True)
                    emitted += 1
                    if emitted >= 8:
                        break

                if emitted == 0:
                    # Emit a local loopback health frame so the inspector shows live heartbeat
                    frame = _synth_ethernet_ipv4_tcp('127.0.0.1', '127.0.0.1', 51234, 443, 0x10, b'')
                    self._append_packet(frame, time.time(), redact=cfg.redact_payloads, has_eth=True)

                self._stop_event.wait(1.0)
        finally:
            self.stop(actor='system')

    def query_packets(self, display_filter: str = '', offset: int = 0, limit: int = 200) -> dict:
        pred = compile_display_filter(display_filter)
        with self._lock:
            snapshot = list(self._buffer)
        matched = [p for p in snapshot if pred(p)]
        total = len(matched)
        sliced = matched[offset:offset + limit]
        # Return lightweight list items (omit full raw_b64/layers in list view for speed)
        rows = [
            {
                'no': p['no'],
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
        segments = []
        for p in snapshot:
            if p.get('stream_id') == stream_id and p.get('payload_preview'):
                segments.append({
                    'no': p['no'],
                    'src': f"{p['src']}:{p['src_port']}",
                    'dst': f"{p['dst']}:{p['dst_port']}",
                    'text': p['payload_preview'],
                    'redacted': p['redacted'],
                })
        return segments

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
                if 'qname' in fields and fields['qname']:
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
