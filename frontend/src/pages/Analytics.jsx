import { BarChart3, RefreshCw } from 'lucide-react';
import { api } from '../lib/api';
import { useApiResource } from '../hooks/useApiResource';
import { ErrorPanel, PageHeader } from '../components/Feedback';

const Analytics = () => {
    const { data, error, loading, refresh } = useApiResource(() => api.analytics(), { pollMs: 4000 });
    const stats = data || {};
    const totalPkts = stats.total_packets || 0;

    return (
        <div className="h-full flex flex-col space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out">
            <PageHeader
                icon={BarChart3}
                title="Traffic Analytics"
                subtitle="Wireshark protocol hierarchy, conversations &amp; observed endpoints"
                accent="accent"
            >
                <button onClick={refresh} className="btn-ghost ring-1 ring-white/10 flex items-center gap-2 text-sm">
                    <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
                    Refresh
                </button>
            </PageHeader>

            <ErrorPanel title="Analytics unavailable" message={error} />

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white">Protocol Hierarchy ({totalPkts} packets)</h2>
                    {(stats.protocols || []).length === 0 ? (
                        <p className="text-xs text-slate-500">Start a packet capture to populate protocol statistics.</p>
                    ) : (
                        <div className="space-y-3">
                            {stats.protocols.map((p) => {
                                const pct = totalPkts ? Math.round((p.packets / totalPkts) * 100) : 0;
                                return (
                                    <div key={p.protocol} className="space-y-1">
                                        <div className="flex justify-between text-xs font-mono">
                                            <span className="text-white font-bold">{p.protocol}</span>
                                            <span className="text-slate-400 tabular-nums">{p.packets} pkts ({pct}%) · {p.bytes} B</span>
                                        </div>
                                        <div className="h-2 rounded-full bg-dark-950/80 overflow-hidden">
                                            <div className="h-full bg-gradient-to-r from-primary-500 to-accent-400 rounded-full" style={{ width: `${Math.max(3, pct)}%` }} />
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>

                <div className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white">Top IP Conversations</h2>
                    {(stats.conversations || []).length === 0 ? (
                        <p className="text-xs text-slate-500">No conversations captured yet.</p>
                    ) : (
                        <div className="space-y-2 text-xs font-mono">
                            {stats.conversations.map((c) => (
                                <div key={c.pair} className="flex justify-between items-center p-2.5 rounded-xl bg-dark-950/50 border border-white/5">
                                    <span className="text-slate-200 truncate mr-4">{c.pair}</span>
                                    <span className="text-primary-400 tabular-nums flex-shrink-0">{c.packets} pkts · {c.bytes} B</span>
                                </div>
                            ))}
                        </div>
                    )}
                </div>

                <div className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white">DNS Queries Observed</h2>
                    {(stats.dns_queries || []).length === 0 ? (
                        <p className="text-xs text-slate-500">No DNS queries in current ring buffer.</p>
                    ) : (
                        <div className="space-y-2 text-xs font-mono">
                            {stats.dns_queries.map((d) => (
                                <div key={d.name} className="flex justify-between p-2 rounded-lg bg-dark-950/50">
                                    <span className="text-accent-300 truncate">{d.name}</span>
                                    <span className="text-slate-400 tabular-nums">{d.count}x</span>
                                </div>
                            ))}
                        </div>
                    )}
                </div>

                <div className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white">Packet Length Distribution</h2>
                    <div className="grid grid-cols-2 gap-3 text-xs font-mono">
                        {Object.entries(stats.length_distribution || {}).map(([bucket, count]) => (
                            <div key={bucket} className="glass-card rounded-2xl p-4">
                                <p className="text-slate-400">{bucket} bytes</p>
                                <p className="text-2xl font-black text-white tabular-nums mt-1">{count}</p>
                            </div>
                        ))}
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Analytics;
