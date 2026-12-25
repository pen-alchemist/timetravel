import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
    Activity, ChevronDown, ChevronRight, Download, Filter, Pause, Play,
    Shield, Square, Trash2, Waves, X,
} from 'lucide-react';
import { api, toMessage } from '../lib/api';
import { DegradedNotice, ErrorPanel, PageHeader, Spinner } from '../components/Feedback';

const PROTO_COLORS = {
    TCP: 'bg-primary-500/10 text-primary-300 border-primary-500/20',
    UDP: 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20',
    DNS: 'bg-accent-500/10 text-accent-300 border-accent-500/20',
    TLS: 'bg-indigo-500/10 text-indigo-300 border-indigo-500/20',
    HTTP: 'bg-warning-500/10 text-warning-400 border-warning-500/20',
    ICMP: 'bg-purple-500/10 text-purple-300 border-purple-500/20',
    ICMPv6: 'bg-purple-500/10 text-purple-300 border-purple-500/20',
    ARP: 'bg-amber-500/10 text-amber-300 border-amber-500/20',
};

const QUICK_FILTERS = [
    { label: 'All', expr: '' },
    { label: 'TCP', expr: 'tcp' },
    { label: 'UDP', expr: 'udp' },
    { label: 'DNS', expr: 'dns' },
    { label: 'HTTP', expr: 'http' },
    { label: 'TLS', expr: 'tls' },
    { label: 'ICMP', expr: 'icmp' },
    { label: 'RST', expr: 'tcp.flags.rst == 1' },
];

function decodeHexDump(rawB64) {
    if (!rawB64) return [];
    const bin = atob(rawB64);
    const rows = [];
    for (let i = 0; i < bin.length; i += 16) {
        const slice = bin.slice(i, i + 16);
        const hex = [];
        let ascii = '';
        for (let j = 0; j < 16; j++) {
            if (j < slice.length) {
                const code = slice.charCodeAt(j);
                hex.push(code.toString(16).padStart(2, '0'));
                ascii += code >= 32 && code < 127 ? slice[j] : '.';
            } else {
                hex.push('  ');
                ascii += ' ';
            }
        }
        rows.push({
            offset: i.toString(16).padStart(4, '0'),
            hexLeft: hex.slice(0, 8).join(' '),
            hexRight: hex.slice(8).join(' '),
            ascii,
        });
    }
    return rows;
}

const LayerNode = ({ layer, defaultOpen = false }) => {
    const [open, setOpen] = useState(defaultOpen);
    return (
        <div className="border-b border-white/5 last:border-b-0">
            <button
                type="button"
                onClick={() => setOpen((o) => !o)}
                className="w-full flex items-center gap-2 px-3 py-2 text-left hover:bg-white/[0.03] transition-colors"
            >
                {open ? <ChevronDown size={14} className="text-primary-400" /> : <ChevronRight size={14} className="text-slate-500" />}
                <span className="text-xs font-bold text-slate-200">{layer.name}</span>
                <span className="text-xs text-slate-400 truncate font-mono">{layer.summary}</span>
            </button>
            {open && (
                <div className="pl-8 pr-3 pb-2 space-y-1">
                    {Object.entries(layer.fields || {}).map(([k, v]) => (
                        <div key={k} className="flex items-baseline gap-2 text-xs font-mono">
                            <span className="text-slate-500 flex-shrink-0">{k}:</span>
                            <span className="text-slate-200 break-all">
                                {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                            </span>
                        </div>
                    ))}
                </div>
            )}
        </div>
    );
};

const PacketCapture = () => {
    const [interfaces, setInterfaces] = useState([]);
    const [selectedIface, setSelectedIface] = useState('');
    const [bpfFilter, setBpfFilter] = useState('');
    const [displayInput, setDisplayInput] = useState('');
    const [appliedFilter, setAppliedFilter] = useState('');
    const [filterValid, setFilterValid] = useState(true);
    const [filterError, setFilterError] = useState('');

    const [status, setStatus] = useState(null);
    const [packets, setPackets] = useState([]);
    const [totalMatched, setTotalMatched] = useState(0);
    const refreshVersion = useRef(0);
    const filterVersion = useRef(0);
    const selection = useRef(null);
    const [packetDetail, setPacketDetail] = useState(null);
    const [detailLoading, setDetailLoading] = useState(false);

    const [streamModal, setStreamModal] = useState(null);
    const [error, setError] = useState('');
    const [actionBusy, setActionBusy] = useState(false);

    useEffect(() => {
        api.interfaces().then((res) => {
            const list = res.interfaces || [];
            setInterfaces(list);
            if (list.length && !selectedIface) {
                setSelectedIface(list[0].name);
            }
        }).catch((err) => setError(toMessage(err)));
    }, []); // eslint-disable-line react-hooks/exhaustive-deps

    const resetSelection = useCallback(() => {
        selection.current = null;
        setPacketDetail(null);
        setStreamModal(null);
        setDetailLoading(false);
    }, []);

    const fetchStatusAndPackets = useCallback(async () => {
        const version = ++refreshVersion.current;
        try {
            const [st, pk] = await Promise.all([
                api.captureStatus(),
                api.capturePackets(appliedFilter, 250),
            ]);
            if (version !== refreshVersion.current) return;
            if (selection.current && !pk.packets.some(p => p.packet_id === selection.current.packet_id)) {
                resetSelection();
            }
            setStatus(st);
            setPackets(pk.packets);
            setTotalMatched(pk.total);
        } catch (err) {
            if (version === refreshVersion.current) setError(toMessage(err));
        }
    }, [appliedFilter, resetSelection]);

    const isRunning = Boolean(status?.running);
    const isPaused = Boolean(status?.paused);

    useEffect(() => {
        let cancelled = false;
        const invalidate = () => { refreshVersion.current++; };
        let timer;
        const poll = async () => {
            if (!document.hidden) await fetchStatusAndPackets();
            if (!cancelled) timer = setTimeout(poll, isRunning && !isPaused ? 1500 : 5000);
        };
        poll();
        return () => {
            cancelled = true;
            invalidate();
            clearTimeout(timer);
        };
    }, [fetchStatusAndPackets, isRunning, isPaused]);

    const handleDisplayInputChange = async (val) => {
        const version = ++filterVersion.current;
        setDisplayInput(val);
        if (!val.trim()) {
            setFilterValid(true);
            setFilterError('');
            return;
        }
        try {
            setFilterValid(false);
            const res = await api.validateDisplayFilter(val);
            if (version !== filterVersion.current) return;
            setFilterValid(res.valid);
            setFilterError(res.error || '');
        } catch (err) {
            if (version !== filterVersion.current) return;
            setFilterError(toMessage(err));
            setFilterValid(false);
        }
    };

    const applyDisplayFilter = (e) => {
        if (e) e.preventDefault();
        if (!filterValid) return;
        setAppliedFilter(displayInput.trim());
    };

    const selectQuickFilter = (expr) => {
        filterVersion.current++;
        setDisplayInput(expr);
        setFilterValid(true);
        setFilterError('');
        setAppliedFilter(expr);
    };

    const handleStart = async () => {
        refreshVersion.current++;
        setActionBusy(true);
        setError('');
        try {
            const st = await api.captureStart(selectedIface, bpfFilter);
            setStatus(st);
            await fetchStatusAndPackets();
        } catch (err) {
            setError(toMessage(err));
        } finally {
            setActionBusy(false);
        }
    };

    const handleStop = async () => {
        refreshVersion.current++;
        setActionBusy(true);
        try {
            setStatus(await api.captureStop());
        } catch (err) {
            setError(toMessage(err));
        } finally {
            setActionBusy(false);
        }
    };

    const handlePauseToggle = async () => {
        refreshVersion.current++;
        setActionBusy(true);
        try {
            setStatus(await api.capturePause(!status?.paused));
        } catch (err) {
            setError(toMessage(err));
        } finally {
            setActionBusy(false);
        }
    };

    const handleClear = async () => {
        refreshVersion.current++;
        setActionBusy(true);
        try {
            setStatus(await api.captureClear());
            setPackets([]);
            refreshVersion.current++;
            setTotalMatched(0);
            resetSelection();
        } catch (err) {
            setError(toMessage(err));
        } finally {
            setActionBusy(false);
        }
    };

    const handleSelectPacket = async (row) => {
        resetSelection();
        selection.current = row;
        setDetailLoading(true);
        try {
            const detail = await api.capturePacketDetail(row.no);
            if (selection.current !== row) return;
            if (detail.packet_id === row.packet_id) setPacketDetail(detail);
            else resetSelection();
        } catch (err) {
            if (selection.current === row) {
                resetSelection();
                setError(toMessage(err));
            }
        } finally {
            if (selection.current === row) setDetailLoading(false);
        }
    };

    const handleFollowStream = async (streamId) => {
        const row = selection.current;
        try {
            const data = await api.followStream(streamId);
            if (selection.current === row) setStreamModal(data);
        } catch (err) {
            if (selection.current === row) setError(toMessage(err));
        }
    };

    const handleExportPcap = async () => {
        setError('');
        try {
            const resp = await fetch('/api/capture/export/', { credentials: 'include' });
            if (!resp.ok) {
                const body = await resp.json().catch(() => ({}));
                setError(body.error || `Export refused (HTTP ${resp.status})`);
                return;
            }
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'timetravel-capture.pcap';
            a.click();
            URL.revokeObjectURL(url);
        } catch (err) {
            setError(toMessage(err));
        }
    };

    const hexRows = useMemo(() => decodeHexDump(packetDetail?.raw_b64), [packetDetail?.raw_b64]);

    return (
        <div className="h-full flex flex-col space-y-4 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out">
            <PageHeader
                icon={Activity}
                title="Packet Capture"
                subtitle="Live Wireshark-style protocol dissector &amp; stream inspector"
                accent="primary"
            >
                <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[11px] font-bold px-3 py-1.5 rounded-full bg-accent-500/10 text-accent-400 ring-1 ring-accent-500/20 flex items-center gap-1.5">
                        <Shield size={12} />
                        Paranoia Filter Active
                    </span>
                    <span className="text-xs font-mono text-slate-400 px-3 py-1.5 rounded-full bg-dark-900/60 border border-white/5 tabular-nums">
                        {packets.length} / {totalMatched} shown ({status?.packet_count ?? 0} buffered)
                    </span>
                </div>
            </PageHeader>

            <ErrorPanel title="Capture Notice" message={error} />

            {status?.degraded && (
                <DegradedNotice notice="Running in fallback-telemetry mode (tcpdump / AF_PACKET privileges unavailable). Displaying synthesized frames from live OS sockets." />
            )}

            {/* Capture Controls */}
            <div className="glass-panel rounded-3xl p-4 flex flex-col lg:flex-row gap-3 items-stretch lg:items-center">
                <div className="flex items-center gap-2 flex-1 min-w-0">
                    <select
                        value={selectedIface}
                        onChange={(e) => setSelectedIface(e.target.value)}
                        disabled={status?.running}
                        className="px-3 py-2.5 rounded-xl bg-dark-950/80 border border-white/10 text-sm text-white focus:outline-none focus:border-primary-500"
                    >
                        <option value="any">any (all interfaces)</option>
                        {interfaces.map((i) => (
                            <option key={i.name} value={i.name}>
                                {i.name} {i.ipv4?.[0] ? `(${i.ipv4[0]})` : ''}
                            </option>
                        ))}
                    </select>

                    <input
                        type="text"
                        value={bpfFilter}
                        onChange={(e) => setBpfFilter(e.target.value)}
                        disabled={status?.running}
                        placeholder="BPF Capture Filter (e.g. tcp port 443 and not host 10.0.0.1)"
                        className="flex-1 min-w-0 px-3 py-2.5 rounded-xl bg-dark-950/80 border border-white/10 text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-primary-500"
                    />
                </div>

                <div className="flex items-center gap-2 flex-wrap">
                    {!status?.running ? (
                        <button onClick={handleStart} disabled={actionBusy} className="btn-primary flex items-center gap-2 text-sm">
                            <Play size={15} />
                            <span>Start</span>
                        </button>
                    ) : (
                        <>
                            <button onClick={handleStop} disabled={actionBusy} className="px-4 py-2 rounded-lg bg-danger-600 hover:bg-danger-500 text-white text-sm font-medium flex items-center gap-2">
                                <Square size={14} />
                                <span>Stop</span>
                            </button>
                            <button onClick={handlePauseToggle} disabled={actionBusy} className="btn-ghost ring-1 ring-white/10 flex items-center gap-2 text-sm">
                                {status?.paused ? <Play size={14} /> : <Pause size={14} />}
                                <span>{status?.paused ? 'Resume' : 'Pause'}</span>
                            </button>
                        </>
                    )}
                    <button onClick={handleClear} disabled={actionBusy} className="btn-ghost ring-1 ring-white/10 flex items-center gap-1.5 text-sm" title="Clear buffer">
                        <Trash2 size={14} />
                        <span>Clear</span>
                    </button>
                    <button onClick={handleExportPcap} className="btn-ghost ring-1 ring-white/10 flex items-center gap-1.5 text-sm" title="Export .pcap (blocked in Paranoia Mode)">
                        <Download size={14} />
                        <span>.pcap</span>
                    </button>
                </div>
            </div>

            {/* Wireshark Display Filter Bar */}
            <form onSubmit={applyDisplayFilter} className="flex flex-col sm:flex-row gap-2 items-stretch sm:items-center">
                <div className="relative flex-1">
                    <Filter size={15} className="absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                        type="text"
                        value={displayInput}
                        onChange={(e) => handleDisplayInputChange(e.target.value)}
                        placeholder="Apply display filter... (e.g. tcp and ip.src == 127.0.0.1, http, dns, frame.len > 64)"
                        title={filterError || 'Wireshark-compatible display filter'}
                        className={`w-full pl-10 pr-4 py-2.5 rounded-xl bg-dark-900/70 border text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none transition-colors ${!displayInput
                            ? 'border-white/10 focus:border-primary-500'
                            : filterValid
                                ? 'border-accent-500/60 bg-accent-500/5'
                                : 'border-danger-500/60 bg-danger-500/5'
                            }`}
                    />
                </div>
                <button type="submit" disabled={!filterValid} className="btn-ghost ring-1 ring-white/10 text-sm">
                    Apply
                </button>
                <div className="flex items-center gap-1.5 overflow-x-auto">
                    {QUICK_FILTERS.map((q) => (
                        <button
                            key={q.label}
                            type="button"
                            onClick={() => selectQuickFilter(q.expr)}
                            className={`text-[11px] font-bold px-2.5 py-1.5 rounded-lg border transition-colors ${appliedFilter === q.expr
                                ? 'bg-primary-500/20 text-primary-300 border-primary-500/40'
                                : 'bg-dark-900/40 text-slate-400 border-white/5 hover:text-white'
                                }`}
                        >
                            {q.label}
                        </button>
                    ))}
                </div>
            </form>

            {/* Pane 1: Packet List */}
            <div className="glass-panel rounded-2xl overflow-hidden flex flex-col min-h-[240px] max-h-[340px]">
                <div className="overflow-auto flex-1">
                    <table className="w-full text-left border-collapse text-xs font-mono">
                        <thead className="sticky top-0 bg-dark-900/95 backdrop-blur-md border-b border-white/10 text-[11px] uppercase tracking-wider text-slate-400 z-10">
                            <tr>
                                <th className="py-2.5 px-3 w-14">No.</th>
                                <th className="py-2.5 px-3 w-24">Time</th>
                                <th className="py-2.5 px-3 w-40">Source</th>
                                <th className="py-2.5 px-3 w-40">Destination</th>
                                <th className="py-2.5 px-3 w-20">Proto</th>
                                <th className="py-2.5 px-3 w-16 text-right">Len</th>
                                <th className="py-2.5 px-3">Info</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.03]">
                            {packets.length === 0 ? (
                                <tr>
                                    <td colSpan={7} className="py-12 text-center text-slate-500 font-sans">
                                        {status?.running ? 'Waiting for matching packets...' : 'Click Start to capture live server network packets.'}
                                    </td>
                                </tr>
                            ) : (
                                packets.map((p) => {
                                    const selected = packetDetail?.packet_id === p.packet_id;
                                    const hasRst = (p.flags || []).includes('RST');
                                    const badge = hasRst
                                        ? 'bg-danger-500/15 text-danger-400 border-danger-500/30'
                                        : PROTO_COLORS[p.protocol] || 'bg-slate-500/10 text-slate-300 border-slate-500/20';
                                    return (
                                        <tr
                                            key={p.packet_id}
                                            aria-selected={selected}
                                            onClick={() => handleSelectPacket(p)}
                                            className={`cursor-pointer transition-colors ${selected
                                                ? 'bg-primary-500/20 text-white'
                                                : 'hover:bg-white/[0.04] text-slate-300'
                                                }`}
                                        >
                                            <td className="py-1.5 px-3 tabular-nums text-slate-500">{p.no}</td>
                                            <td className="py-1.5 px-3 tabular-nums text-slate-400">{p.time_rel?.toFixed(4)}</td>
                                            <td className="py-1.5 px-3 truncate max-w-[160px]">{p.src}{p.src_port != null ? `:${p.src_port}` : ''}</td>
                                            <td className="py-1.5 px-3 truncate max-w-[160px]">{p.dst}{p.dst_port != null ? `:${p.dst_port}` : ''}</td>
                                            <td className="py-1.5 px-3">
                                                <span className={`text-[10px] font-bold px-2 py-0.5 rounded border ${badge}`}>
                                                    {p.protocol}
                                                </span>
                                            </td>
                                            <td className="py-1.5 px-3 text-right tabular-nums text-slate-400">{p.length}</td>
                                            <td className="py-1.5 px-3 truncate max-w-[420px]">
                                                {p.redacted && <span className="text-[10px] text-accent-400 mr-1.5">[REDACTED]</span>}
                                                {p.info}
                                            </td>
                                        </tr>
                                    );
                                })
                            )}
                        </tbody>
                    </table>
                </div>
            </div>

            {/* Pane 2 & Pane 3: Packet Details & Hex Dump */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 flex-1 min-h-[240px]">
                {/* Pane 2: Protocol Tree */}
                <div className="glass-panel rounded-2xl flex flex-col overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-white/5 bg-white/[0.02] flex items-center justify-between">
                        <span className="text-xs font-bold uppercase tracking-widest text-slate-400 flex items-center gap-2">
                            Packet Details {detailLoading && <Spinner />}
                        </span>
                        {packetDetail?.stream_id && (
                            <button
                                onClick={() => handleFollowStream(packetDetail.stream_id)}
                                className="text-[11px] font-bold px-2.5 py-1 rounded-lg bg-primary-500/15 text-primary-300 border border-primary-500/30 hover:bg-primary-500/25 flex items-center gap-1"
                            >
                                <Waves size={12} />
                                Follow Stream
                            </button>
                        )}
                    </div>
                    <div aria-label="Protocol tree" className="flex-1 overflow-y-auto">
                        {!packetDetail ? (
                            <p className="text-xs text-slate-500 p-6 text-center">Select a packet above to inspect its protocol layers.</p>
                        ) : (
                            (packetDetail.layers || []).map((layer, idx) => (
                                <LayerNode key={`${packetDetail.no}-${idx}`} layer={layer} defaultOpen={idx >= (packetDetail.layers.length - 2)} />
                            ))
                        )}
                    </div>
                </div>

                {/* Pane 3: Hex + ASCII Bytes */}
                <div className="glass-panel rounded-2xl flex flex-col overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-white/5 bg-white/[0.02] flex items-center justify-between">
                        <span className="text-xs font-bold uppercase tracking-widest text-slate-400">
                            Packet Bytes (Hex / ASCII)
                        </span>
                        {packetDetail?.redacted && (
                            <span className="text-[10px] font-bold text-accent-400">Payloads Redacted</span>
                        )}
                    </div>
                    <div aria-label="Packet bytes" className="flex-1 overflow-auto p-3 font-mono text-xs leading-relaxed">
                        {!packetDetail ? (
                            <p className="text-xs text-slate-500 p-4 text-center font-sans">Raw frame bytes appear here.</p>
                        ) : (
                            hexRows.map((r) => (
                                <div key={r.offset} className="flex gap-4 hover:bg-white/[0.03] px-1 rounded">
                                    <span className="text-slate-600 select-none">{r.offset}</span>
                                    <span className="text-primary-300">{r.hexLeft}</span>
                                    <span className="text-primary-300">{r.hexRight}</span>
                                    <span className="text-slate-300 border-l border-white/10 pl-3 whitespace-pre">{r.ascii}</span>
                                </div>
                            ))
                        )}
                    </div>
                </div>
            </div>

            {/* Follow Stream Modal */}
            {streamModal && (
                <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
                    <div className="glass-panel rounded-3xl w-full max-w-3xl max-h-[80vh] flex flex-col overflow-hidden border border-white/10">
                        <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between">
                            <div>
                                <h3 className="text-base font-bold text-white">Follow Stream</h3>
                                <p className="text-xs font-mono text-slate-400">{streamModal.stream_id}</p>
                            </div>
                            <button onClick={() => setStreamModal(null)} className="btn-ghost p-2">
                                <X size={18} />
                            </button>
                        </div>
                        <div className="flex-1 overflow-y-auto p-4 space-y-3 font-mono text-xs">
                            {(streamModal.segments || []).length === 0 ? (
                                <p className="text-slate-500 text-center py-8 font-sans">No application payload in this stream.</p>
                            ) : (
                                streamModal.segments.map((seg) => (
                                    <div key={seg.no} className="p-3 rounded-xl bg-dark-950/60 border border-white/5">
                                        <div className="text-[11px] text-primary-400 mb-1">
                                            #{seg.no} · {seg.src} → {seg.dst} {seg.redacted ? '[REDACTED]' : ''}
                                        </div>
                                        <pre className="text-slate-200 whitespace-pre-wrap break-all">{seg.text}</pre>
                                    </div>
                                ))
                            )}
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default PacketCapture;
