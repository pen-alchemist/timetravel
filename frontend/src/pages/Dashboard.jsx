import { useNavigate } from 'react-router-dom';
import {
    Activity, AlertTriangle, ChevronRight, Cpu, MemoryStick, Network,
    Radio, RefreshCw, ShieldAlert, ShieldCheck,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApiResource } from '../hooks/useApiResource';
import { ErrorPanel, Spinner } from '../components/Feedback';

const TONES = {
    primary: { glow: 'from-primary-500/20 to-primary-600/5', chip: 'text-primary-400 border-primary-500/20' },
    accent: { glow: 'from-accent-500/20 to-accent-600/5', chip: 'text-accent-400 border-accent-500/20' },
    danger: { glow: 'from-danger-500/20 to-danger-600/5', chip: 'text-danger-400 border-danger-500/20' },
    warning: { glow: 'from-warning-500/20 to-warning-600/5', chip: 'text-warning-500 border-warning-500/20' },
};

const MetricCard = ({ title, value, status, icon: Icon, tone = 'primary', footnote }) => {
    const t = TONES[tone] || TONES.primary;
    return (
        <div className="glass-card p-6 flex flex-col relative overflow-hidden group rounded-3xl">
            <div className={`absolute -right-8 -top-8 w-32 h-32 rounded-full opacity-30 blur-2xl bg-gradient-to-b ${t.glow} group-hover:opacity-50 transition-opacity duration-500`} />
            <div className="flex justify-between items-start mb-6 relative z-10">
                <div className={`p-3 rounded-xl bg-dark-950/50 backdrop-blur-md border shadow-lg ${t.chip} group-hover:scale-110 transition-transform duration-300`}>
                    <Icon size={22} strokeWidth={2} />
                </div>
                <span className={`text-xs font-bold px-3 py-1 bg-dark-950/50 backdrop-blur-md rounded-full border ${t.chip}`}>
                    {status}
                </span>
            </div>
            <div className="relative z-10">
                <h3 className="text-4xl font-black text-white tracking-tight mb-1 tabular-nums">{value}</h3>
                <p className="text-sm font-medium text-slate-400">{title}</p>
                {footnote && <p className="text-xs text-slate-500 mt-1">{footnote}</p>}
            </div>
        </div>
    );
};

const LEVEL_STYLES = {
    critical: 'bg-danger-500/20 text-danger-400 border-danger-500/40',
    error: 'bg-danger-500/10 text-danger-400 border-danger-500/20',
    warning: 'bg-warning-500/10 text-warning-500 border-warning-500/20',
    info: 'bg-primary-500/10 text-primary-400 border-primary-500/20',
};

const EventRow = ({ event }) => (
    <div className="flex items-start gap-3 px-4 py-3 rounded-xl hover:bg-white/[0.03] transition-colors">
        <span className={`text-[10px] uppercase tracking-widest font-bold px-2 py-1 rounded-md border flex-shrink-0 ${LEVEL_STYLES[event.level] || LEVEL_STYLES.info}`}>
            {event.category}
        </span>
        <div className="min-w-0 flex-1">
            <p className="text-sm text-slate-300 break-words">{event.message}</p>
            {event.detail && (
                <p className="text-xs text-slate-500 font-mono mt-1 break-words line-clamp-2">{event.detail}</p>
            )}
        </div>
        <time className="text-[11px] text-slate-600 font-mono flex-shrink-0 tabular-nums">
            {new Date(event.timestamp).toLocaleTimeString()}
        </time>
    </div>
);

const formatUptime = (seconds) => {
    if (!Number.isFinite(seconds)) return '-';
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = Math.floor(seconds % 60);
    return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${s}s` : `${s}s`;
};

const Dashboard = () => {
    const navigate = useNavigate();
    const { data, error, hint, loading, refresh } = useApiResource(() => api.dashboard(), {
        pollMs: 4000,
    });

    const stats = data ?? {};
    const events = stats.events ?? [];
    const cap = stats.capture ?? {};
    const paranoia = stats.paranoia ?? { active: 12, total: 12, all_on: true };

    return (
        <div className="h-full flex flex-col space-y-8 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out">
            <div className="flex flex-col md:flex-row justify-between items-start md:items-end gap-6">
                <div>
                    <h1 className="text-4xl font-bold tracking-tight text-white mb-2 leading-tight">
                        Network{' '}
                        <span className="bg-clip-text text-transparent bg-gradient-to-r from-primary-400 to-primary-600">
                            Telemetry
                        </span>
                    </h1>
                    <p className="text-slate-400 text-sm font-medium">
                        Live server traffic &amp; capture status
                        {stats.uptime != null && ` · API up ${formatUptime(stats.uptime)}`}
                        {stats.cpu_cores ? ` · ${stats.cpu_cores} logical cores` : ''}
                    </p>
                </div>
                <div className="flex space-x-4">
                    <button className="btn-ghost flex items-center ring-1 ring-white/10" onClick={refresh}>
                        <RefreshCw size={16} className={`mr-2 opacity-70 ${loading ? 'animate-spin' : ''}`} />
                        Refresh
                    </button>
                    <button className="btn-primary flex items-center group" onClick={() => navigate('/capture')}>
                        <Activity size={18} className="mr-2 group-hover:scale-110 transition-transform" />
                        Open Packet Capture
                    </button>
                </div>
            </div>

            <ErrorPanel title="Backend unreachable" message={error} hint={hint} />

            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
                <MetricCard
                    title="CPU Load"
                    value={stats.cpu != null ? `${stats.cpu}%` : '—'}
                    status={stats.cpu > 80 ? 'High' : stats.cpu > 40 ? 'Busy' : 'Nominal'}
                    icon={Cpu}
                    tone={stats.cpu > 80 ? 'danger' : 'primary'}
                    footnote={stats.cpu_cores ? `${stats.cpu_cores} logical cores` : null}
                />
                <MetricCard
                    title="Memory In Use"
                    value={stats.memory != null ? `${stats.memory} GB` : '—'}
                    status={stats.memory_percent != null ? `${Math.round(stats.memory_percent)}%` : '—'}
                    icon={MemoryStick}
                    tone={stats.memory_percent > 85 ? 'danger' : 'accent'}
                    footnote={stats.memory_total ? `of ${stats.memory_total} GB total` : null}
                />
                <MetricCard
                    title="Open Connections"
                    value={stats.established_connections ?? '—'}
                    status={stats.listening_ports != null ? `${stats.listening_ports} listening` : 'Restricted'}
                    icon={Network}
                    tone="primary"
                    footnote={`${stats.net_recv_mb ?? '—'} MB in / ${stats.net_sent_mb ?? '—'} MB out`}
                />
                <MetricCard
                    title="Paranoia Shield"
                    value={`${paranoia.active}/${paranoia.total}`}
                    status={paranoia.all_on ? 'Maximum' : 'Custom'}
                    icon={paranoia.all_on ? ShieldCheck : ShieldAlert}
                    tone={paranoia.all_on ? 'accent' : 'warning'}
                    footnote={paranoia.all_on ? 'All protections enforced' : 'Some controls disabled'}
                />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="glass-card rounded-3xl p-5 flex items-center gap-4">
                    <Radio size={20} className={cap.running ? 'text-accent-400 animate-pulse flex-shrink-0' : 'text-slate-400 flex-shrink-0'} />
                    <div className="min-w-0">
                        <p className="text-xs uppercase tracking-widest text-slate-500 font-bold">Capture Engine</p>
                        <p className="text-lg font-bold text-white tabular-nums">
                            {cap.running ? (cap.paused ? 'Paused' : `Live (${cap.interface})`) : 'Idle'}
                        </p>
                        <p className="text-xs text-slate-500">
                            {cap.packet_count ?? 0} / {cap.buffer_capacity ?? 2000} buffered ({cap.backend || 'idle'})
                        </p>
                    </div>
                </div>
                <div className="glass-card rounded-3xl p-5 flex items-center gap-4">
                    <Network size={20} className="text-primary-400 flex-shrink-0" />
                    <div className="min-w-0">
                        <p className="text-xs uppercase tracking-widest text-slate-500 font-bold">Packets Counter</p>
                        <p className="text-lg font-bold text-white tabular-nums">
                            {stats.packets_recv != null ? `${stats.packets_recv.toLocaleString()} RX` : '—'}
                        </p>
                        <p className="text-xs text-slate-500">
                            {stats.packets_sent != null ? `${stats.packets_sent.toLocaleString()} TX host-wide` : ''}
                        </p>
                    </div>
                </div>
                <div className="glass-card rounded-3xl p-5 flex items-center gap-4">
                    <AlertTriangle size={20} className="text-slate-400 flex-shrink-0" />
                    <div className="min-w-0">
                        <p className="text-xs uppercase tracking-widest text-slate-500 font-bold">Capture Backends</p>
                        <p className="text-lg font-bold text-white">
                            {cap.tools
                                ? Object.entries(cap.tools).filter(([, p]) => p).map(([n]) => n).join(', ') || 'fallback-telemetry'
                                : '—'}
                        </p>
                        <p className="text-xs text-slate-500">Memory-only ring buffer</p>
                    </div>
                </div>
            </div>

            <div className="grid grid-cols-1 gap-6 flex-1 min-h-[380px]">
                <div className="glass-panel rounded-3xl flex flex-col overflow-hidden relative border-t border-t-white/10 shadow-2xl">
                    <div className="p-6 border-b border-white/5 flex justify-between items-center bg-white/[0.02]">
                        <h2 className="text-xl font-bold text-white flex items-center">
                            <Activity className="mr-3 text-primary-400" size={20} />
                            Security &amp; Capture Audit
                            {loading && <Spinner className="ml-3 text-slate-500" />}
                        </h2>
                        <button
                            onClick={() => navigate('/audit')}
                            className="text-sm text-slate-400 hover:text-white font-semibold tracking-wide flex items-center"
                        >
                            {events.length} recent <ChevronRight size={16} className="ml-1" />
                        </button>
                    </div>
                    <div className="flex-1 overflow-y-auto p-3 divide-y divide-white/[0.04]">
                        {events.length === 0 ? (
                            <p className="text-sm text-slate-500 p-6 text-center">No audit events recorded yet.</p>
                        ) : (
                            events.map((ev) => <EventRow key={ev.id} event={ev} />)
                        )}
                    </div>
                </div>
            </div>
        </div>
    );
};

export default Dashboard;
