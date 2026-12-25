import { NavLink } from 'react-router-dom';
import {
    Activity, BarChart3, LayoutDashboard, Lock, LogOut, Network, ScrollText,
    Shield, ShieldAlert, ShieldCheck, Target,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApiResource } from '../hooks/useApiResource';

const NAV_SECTIONS = [
    {
        label: 'Inspector',
        items: [
            { to: '/', icon: LayoutDashboard, label: 'Dashboard' },
            { to: '/capture', icon: Activity, label: 'Packet Capture' },
            { to: '/interfaces', icon: Network, label: 'Interfaces & Sockets' },
            { to: '/analytics', icon: BarChart3, label: 'Traffic Analytics' },
        ],
    },
    {
        label: 'Security',
        items: [
            { to: '/settings', icon: Shield, label: 'Paranoia Settings' },
            { to: '/audit', icon: ScrollText, label: 'Audit Log' },
        ],
    },
];

const SidebarItem = ({ to, icon: Icon, label }) => (
    <NavLink
        to={to}
        end={to === '/'}
        className={({ isActive }) =>
            `group flex items-center space-x-3 px-4 py-3 rounded-lg transition-all duration-300 relative overflow-hidden ${isActive ? 'text-white' : 'text-slate-400 hover:text-white'
            }`
        }
    >
        {({ isActive }) => (
            <>
                {isActive ? (
                    <div className="absolute inset-0 bg-gradient-to-r from-primary-500/20 to-transparent border-l-2 border-primary-500 rounded-lg" />
                ) : (
                    <div className="absolute inset-0 bg-white/5 opacity-0 group-hover:opacity-100 transition-opacity rounded-lg" />
                )}
                <Icon
                    size={20}
                    className={`relative z-10 transition-colors ${isActive ? 'text-primary-400' : 'group-hover:text-primary-300'}`}
                />
                <span className="font-medium relative z-10">{label}</span>
            </>
        )}
    </NavLink>
);

const ConnectionBadge = ({ health }) => {
    const { data, error, loading } = health;
    const tone = error
        ? 'bg-danger-500/10 text-danger-400 ring-danger-500/30'
        : loading && !data
            ? 'bg-slate-500/10 text-slate-400 ring-slate-500/30'
            : 'bg-accent-500/10 text-accent-400 ring-accent-500/30';
    const dot = error ? 'bg-danger-400' : loading && !data ? 'bg-slate-400' : 'bg-accent-400 animate-pulse';
    const text = error ? 'API offline' : loading && !data ? 'Connecting' : 'API online';

    return (
        <div
            title={error || `Backend reachable. tcpdump: ${data?.tools?.tcpdump ? 'yes' : 'no'}, tshark: ${data?.tools?.tshark ? 'yes' : 'no'}`}
            className={`flex items-center gap-2 text-xs font-bold px-3 py-2 rounded-full ring-1 ${tone}`}
        >
            <span className={`h-2 w-2 rounded-full ${dot}`} />
            {text}
        </div>
    );
};

const ParanoiaBadge = ({ paranoia }) => {
    if (!paranoia) return null;
    const allOn = paranoia.all_on;
    return (
        <NavLink
            to="/settings"
            title={`${paranoia.active} of ${paranoia.total} paranoia controls enabled`}
            className={`hidden sm:flex items-center gap-1.5 text-[11px] font-bold px-3 py-1.5 rounded-full ring-1 transition-colors ${allOn
                ? 'bg-accent-500/10 text-accent-400 ring-accent-500/25 hover:bg-accent-500/20'
                : 'bg-warning-500/10 text-warning-500 ring-warning-500/25 hover:bg-warning-500/20'
                }`}
        >
            {allOn ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />}
            <span>Paranoia {paranoia.active}/{paranoia.total}</span>
        </NavLink>
    );
};

const ToolBadges = ({ tools }) => {
    if (!tools) return null;
    return (
        <div className="hidden lg:flex items-center gap-2">
            {Object.entries(tools).map(([name, present]) => (
                <span
                    key={name}
                    title={present ? `${name} is installed` : `${name} not found — fallback engine may be used`}
                    className={`text-[10px] uppercase tracking-widest font-bold px-2 py-1 rounded-md ring-1 ${present
                        ? 'bg-accent-500/10 text-accent-400 ring-accent-500/20'
                        : 'bg-slate-500/10 text-slate-500 ring-slate-500/20'
                        }`}
                >
                    {name}
                </span>
            ))}
        </div>
    );
};

const Layout = ({ children, auth, onLogout }) => {
    const health = useApiResource(() => api.health(), { pollMs: 15000 });

    return (
        <div className="flex h-screen w-full bg-dark-950 overflow-hidden relative selection:bg-primary-500/30">
            <div className="absolute top-[-10%] left-[-10%] w-[40%] h-[40%] bg-primary-600/20 rounded-full blur-[120px] pointer-events-none" />
            <div className="absolute bottom-[-10%] right-[-5%] w-[30%] h-[30%] bg-accent-600/10 rounded-full blur-[100px] pointer-events-none" />

            <aside className="w-72 mt-4 ml-4 mb-4 rounded-3xl flex-col border border-white/5 bg-dark-900/40 backdrop-blur-3xl relative z-20 hidden md:flex flex-shrink-0">
                <div className="p-8 pb-6 flex items-center space-x-3">
                    <div className="relative flex items-center justify-center w-10 h-10 rounded-xl bg-gradient-to-br from-primary-600 to-indigo-600 shadow-lg shadow-primary-500/25 ring-1 ring-white/20">
                        <Target size={22} className="text-white" strokeWidth={2.5} />
                    </div>
                    <span className="text-2xl font-bold tracking-tight text-white">
                        time<span className="text-primary-400 font-normal">travel</span>
                    </span>
                </div>

                <nav className="flex-1 overflow-y-auto py-4 px-4 space-y-1">
                    {NAV_SECTIONS.map((section, index) => (
                        <div key={section.label}>
                            <div className={`text-[11px] font-bold text-slate-500 uppercase tracking-widest mb-3 px-4 ${index === 0 ? 'mt-2' : 'mt-8'}`}>
                                {section.label}
                            </div>
                            {section.items.map((item) => (
                                <SidebarItem key={item.to} {...item} />
                            ))}
                        </div>
                    ))}
                </nav>

                <div className="p-4 border-t border-white/5 space-y-2">
                    <div className="flex items-center gap-2 px-2 text-[11px] text-slate-400">
                        <Lock size={12} className="text-accent-400 flex-shrink-0" />
                        <span className="truncate">
                            {auth?.username ? `Session: ${auth.username}` : 'Paranoia Web Face'}
                        </span>
                    </div>
                    <p className="text-[10px] text-slate-600 leading-relaxed px-2">
                        Protected Wireshark-in-browser console for external server administration.
                    </p>
                </div>
            </aside>

            <main className="flex-1 flex flex-col h-screen overflow-hidden relative z-10 w-full p-4">
                <header className="h-20 rounded-3xl mb-4 border border-white/5 bg-dark-900/20 backdrop-blur-md flex items-center justify-between px-6 md:px-8 flex-shrink-0">
                    <div className="flex items-center space-x-4 min-w-0">
                        <div className="h-6 w-1 bg-primary-500 rounded-full flex-shrink-0" />
                        <h2 className="text-lg font-medium text-slate-200 tracking-tight truncate">
                            Network Packet Inspector
                        </h2>
                    </div>

                    <div className="flex items-center gap-3">
                        <ToolBadges tools={health.data?.tools} />
                        <ParanoiaBadge paranoia={health.data?.paranoia} />
                        <ConnectionBadge health={health} />
                        {auth?.session_authenticated && (
                            <button
                                onClick={onLogout}
                                title="Lock & sign out"
                                className="btn-ghost flex items-center gap-1.5 text-xs ring-1 ring-white/10"
                            >
                                <LogOut size={14} />
                                <span className="hidden sm:inline">Lock</span>
                            </button>
                        )}
                    </div>
                </header>

                <nav aria-label="Mobile navigation" className="flex flex-wrap gap-3 mb-3 md:hidden text-xs shrink-0">
                    {NAV_SECTIONS.flatMap(section => section.items).map(({ to, label }) => (
                        <NavLink key={to} to={to} className={({ isActive }) => isActive ? 'text-primary-300' : 'text-slate-300'}>
                            {label}
                        </NavLink>
                    ))}
                </nav>
                <div className="flex-1 overflow-y-auto overflow-x-hidden pr-2 pb-4">
                    {children}
                </div>
            </main>
        </div>
    );
};

export default Layout;
