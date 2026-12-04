import { RefreshCw, ScrollText } from 'lucide-react';
import { api } from '../lib/api';
import { useApiResource } from '../hooks/useApiResource';
import { ErrorPanel, PageHeader } from '../components/Feedback';

const LEVEL_BADGE = {
    critical: 'bg-danger-500/20 text-danger-400 border-danger-500/40',
    error: 'bg-danger-500/10 text-danger-400 border-danger-500/20',
    warning: 'bg-warning-500/10 text-warning-500 border-warning-500/20',
    info: 'bg-primary-500/10 text-primary-400 border-primary-500/20',
};

const AuditLog = () => {
    const { data, error, loading, refresh } = useApiResource(() => api.audit(100), { pollMs: 10000 });
    const events = data?.events || [];

    return (
        <div className="h-full flex flex-col space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out">
            <PageHeader
                icon={ScrollText}
                title="Security Audit Log"
                subtitle="Immutable record of authentication, capture sessions, exports &amp; paranoia toggles"
                accent="primary"
            >
                <button onClick={refresh} className="btn-ghost ring-1 ring-white/10 flex items-center gap-2 text-sm">
                    <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
                    Refresh
                </button>
            </PageHeader>

            <ErrorPanel title="Failed to load audit log" message={error} />

            <div className="glass-panel rounded-3xl overflow-hidden flex-1 flex flex-col">
                <div className="overflow-auto flex-1">
                    <table className="w-full text-left border-collapse text-xs">
                        <thead className="sticky top-0 bg-dark-900/95 border-b border-white/10 text-[11px] uppercase tracking-wider text-slate-400">
                            <tr>
                                <th className="py-3 px-4">Time</th>
                                <th className="py-3 px-4">Category</th>
                                <th className="py-3 px-4">Actor</th>
                                <th className="py-3 px-4">Client IP</th>
                                <th className="py-3 px-4">Event</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-white/[0.04]">
                            {events.length === 0 ? (
                                <tr>
                                    <td colSpan={5} className="py-12 text-center text-slate-500">No audit events recorded.</td>
                                </tr>
                            ) : (
                                events.map((ev) => (
                                    <tr key={ev.id} className="hover:bg-white/[0.03]">
                                        <td className="py-2.5 px-4 font-mono text-slate-500 whitespace-nowrap tabular-nums">
                                            {new Date(ev.timestamp).toLocaleString()}
                                        </td>
                                        <td className="py-2.5 px-4">
                                            <span className={`text-[10px] font-bold uppercase tracking-widest px-2 py-0.5 rounded border ${LEVEL_BADGE[ev.level] || LEVEL_BADGE.info}`}>
                                                {ev.category}
                                            </span>
                                        </td>
                                        <td className="py-2.5 px-4 font-mono text-slate-300">{ev.actor}</td>
                                        <td className="py-2.5 px-4 font-mono text-slate-400">{ev.client_ip || '—'}</td>
                                        <td className="py-2.5 px-4 text-slate-200">
                                            <p>{ev.message}</p>
                                            {ev.detail && <p className="text-[11px] font-mono text-slate-500 mt-0.5">{ev.detail}</p>}
                                        </td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
};

export default AuditLog;
