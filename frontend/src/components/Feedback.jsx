import { AlertCircle, Info, Loader2, ShieldAlert } from 'lucide-react';

/** Error panel with an optional actionable hint from the API. */
export function ErrorPanel({ title = 'Request failed', message, hint }) {
    if (!message) return null;
    return (
        <div className="flex items-start bg-danger-500/10 p-4 rounded-xl border border-danger-500/20 text-danger-400">
            <AlertCircle size={22} className="mr-3 mt-0.5 flex-shrink-0" />
            <div className="min-w-0">
                <h3 className="font-bold">{title}</h3>
                <p className="text-xs mt-1 text-danger-400/90 break-words whitespace-pre-wrap font-mono">
                    {message}
                </p>
                {hint && (
                    <p className="text-xs mt-3 text-slate-300/80 flex items-start">
                        <Info size={14} className="mr-2 mt-0.5 flex-shrink-0 text-primary-400" />
                        <span>{hint}</span>
                    </p>
                )}
            </div>
        </div>
    );
}

/**
 * Shown when a scanner falls back to the built-in engine.
 *
 * `unreliable` escalates it to red: that flag means the network answered on
 * decoy ports, so the findings below it are not evidence of anything.
 */
export function DegradedNotice({ notice, unreliable }) {
    if (!notice) return null;
    const tone = unreliable
        ? 'bg-danger-500/10 border-danger-500/30 text-danger-400'
        : 'bg-warning-500/10 border-warning-500/20 text-warning-500';
    return (
        <div className={`flex items-start p-3 rounded-xl border mb-4 ${tone}`}>
            <ShieldAlert size={18} className="mr-2 mt-0.5 flex-shrink-0" />
            <p className="text-xs leading-relaxed">
                {unreliable && <strong className="block mb-1">Results are not trustworthy</strong>}
                {notice}
            </p>
        </div>
    );
}

export function Spinner({ className = '' }) {
    return <Loader2 size={16} className={`animate-spin ${className}`} />;
}

export function EmptyState({ icon: Icon, title, subtitle }) {
    return (
        <div className="h-full flex flex-col items-center justify-center text-slate-600 py-12">
            {Icon && <Icon size={48} className="mb-4 opacity-20" />}
            <p>{title}</p>
            {subtitle && <p className="text-xs mt-2 text-slate-700">{subtitle}</p>}
        </div>
    );
}

/** Page header used by every tool page, so they stay visually consistent. */
export function PageHeader({ icon: Icon, title, subtitle, accent = 'primary', children }) {
    const tones = {
        primary: 'bg-primary-500/10 ring-primary-500/30 text-primary-400',
        accent: 'bg-accent-500/10 ring-accent-500/30 text-accent-400',
        danger: 'bg-danger-500/10 ring-danger-500/30 text-danger-400',
        warning: 'bg-warning-500/10 ring-warning-500/30 text-warning-500',
        purple: 'bg-purple-500/10 ring-purple-500/30 text-purple-400',
        slate: 'bg-slate-500/10 ring-slate-500/30 text-slate-300',
    };
    return (
        <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-4 mb-2">
            <div className="flex items-center space-x-3">
                <div className={`p-3 rounded-xl ring-1 ${tones[accent] || tones.primary}`}>
                    <Icon size={24} />
                </div>
                <div>
                    <h1 className="text-3xl font-bold text-white tracking-tight">{title}</h1>
                    <p className="text-slate-400 text-sm">{subtitle}</p>
                </div>
            </div>
            {children}
        </div>
    );
}
