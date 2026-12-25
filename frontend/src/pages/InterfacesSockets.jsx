import { Network, RefreshCw, Shield } from 'lucide-react';
import { api } from '../lib/api';
import { useApiResource } from '../hooks/useApiResource';
import { DegradedNotice, ErrorPanel, PageHeader } from '../components/Feedback';

const formatBytes = (b) => {
    if (!Number.isFinite(b)) return '—';
    if (b < 1024) return `${b} B`;
    if (b < 1024 ** 2) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 ** 3) return `${(b / 1024 ** 2).toFixed(1)} MB`;
    return `${(b / 1024 ** 3).toFixed(2)} GB`;
};

const InterfacesSockets = () => {
    const ifacesRes = useApiResource(() => api.interfaces(), { pollMs: 5000 });
    const socketsRes = useApiResource(() => api.sockets(), { pollMs: 5000 });

    const interfaces = ifacesRes.data?.interfaces || [];
    const sockets = socketsRes.data?.sockets || [];

    return (
        <div className="h-full flex flex-col space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out">
            <PageHeader
                icon={Network}
                title="Interfaces & Sockets"
                subtitle="Host NIC telemetry and active TCP/UDP socket table"
                accent="primary"
            >
                <button
                    onClick={() => { ifacesRes.refresh(); socketsRes.refresh(); }}
                    className="btn-ghost ring-1 ring-white/10 flex items-center gap-2 text-sm"
                >
                    <RefreshCw size={15} className={ifacesRes.loading || socketsRes.loading ? 'animate-spin' : ''} />
                    Refresh
                </button>
            </PageHeader>

            <ErrorPanel title="Failed to load network telemetry" message={ifacesRes.error || socketsRes.error} />

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
                {interfaces.map((nic) => (
                    <div key={nic.name} className="glass-card rounded-3xl p-5 space-y-3">
                        <div className="flex items-center justify-between">
                            <span className="text-base font-bold text-white font-mono">{nic.name}</span>
                            <span className={`text-[10px] font-bold uppercase tracking-widest px-2.5 py-1 rounded-full border ${nic.is_up
                                ? 'bg-accent-500/10 text-accent-400 border-accent-500/20'
                                : 'bg-slate-500/10 text-slate-400 border-slate-500/20'
                                }`}>
                                {nic.is_up == null ? 'Unknown' : nic.is_up ? 'UP' : 'DOWN'}
                            </span>
                        </div>
                        <div className="text-xs font-mono text-slate-400 space-y-1">
                            <p>IPv4: <span className="text-slate-200">{nic.ipv4?.join(', ') || '—'}</span></p>
                            <p className="break-all">IPv6: <span className="text-slate-200">{nic.ipv6?.join(', ') || '—'}</span></p>
                            <p>MAC: <span className="text-slate-300">{nic.mac || '—'}</span> · MTU {nic.mtu ?? '—'}</p>
                        </div>
                        <div className="pt-2 border-t border-white/5 flex justify-between text-xs font-mono tabular-nums">
                            <span className="text-accent-400">RX {formatBytes(nic.bytes_recv)}</span>
                            <span className="text-primary-400">TX {formatBytes(nic.bytes_sent)}</span>
                        </div>
                    </div>
                ))}
            </div>

            {socketsRes.data?.restricted && (
                <DegradedNotice notice="OS denied full socket enumeration without elevated privileges." />
            )}

            <div className="glass-panel rounded-3xl overflow-hidden flex-1 flex flex-col min-h-[300px]">
                <div className="px-6 py-4 border-b border-white/5 bg-white/[0.02] flex items-center justify-between">
                    <h2 className="text-base font-bold text-white">Active Sockets ({sockets.length})</h2>
                    {socketsRes.data?.masked && (
                        <span className="text-[11px] font-bold text-accent-400 flex items-center gap-1.5">
                            <Shield size={12} />
                            Process Names Masked
                        </span>
                    )}
                </div>
                <div className="overflow-auto flex-1">
                    <table className="w-full text-left border-collapse text-xs font-mono">
                        <thead className="sticky top-0 bg-dark-900/95 border-b border-white/10 text-[11px] uppercase tracking-wider text-slate-400">
                            <tr>
                                <th className="py-2.5 px-4">Proto</th>
                                <th className="py-2.5 px-4">Local Address</th>
                                <th className="py-2.5 px-4">Remote Address</th>
                                <th className="py-2.5 px-4">State</th>
                                <th className="py-2.5 px-4">Process</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.04]">
                            {sockets.map((s, idx) => (
                                <tr key={idx} className="hover:bg-white/[0.03] text-slate-300">
                                    <td className="py-2 px-4 text-primary-300 font-bold">{s.proto}</td>
                                    <td className="py-2 px-4">{s.local_ip}:{s.local_port}</td>
                                    <td className="py-2 px-4">{s.remote_ip ? `${s.remote_ip}:${s.remote_port}` : '*:*'}</td>
                                    <td className="py-2 px-4">
                                        <span className="px-2 py-0.5 rounded bg-white/5 text-slate-200">{s.status}</span>
                                    </td>
                                    <td className="py-2 px-4 text-slate-400">
                                        {s.pid ? `${s.process} (${s.pid})` : s.process}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
};

export default InterfacesSockets;
