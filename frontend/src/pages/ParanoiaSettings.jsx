import { useEffect, useState } from 'react';
import { KeyRound, Shield, ShieldAlert, ShieldCheck, Smartphone } from 'lucide-react';
import { api, toMessage } from '../lib/api';
import { ErrorPanel, Spinner } from '../components/Feedback';

const PARANOIA_CONTROLS = [
    {
        group: 'Authentication & Session Paranoia',
        items: [
            { key: 'enforce_auth', label: 'Enforce Authentication', desc: 'Require administrator login before accessing any telemetry or packet data.' },
            { key: 'require_totp_if_configured', label: 'Enforce TOTP 2FA', desc: 'Require 6-digit authenticator code on login when 2FA is enabled.' },
            { key: 'idle_auto_lock', label: 'Idle Auto-Lock', desc: 'Automatically lock and purge inactive browser sessions.' },
            { key: 'session_ip_ua_binding', label: 'Session IP & UA Binding', desc: 'Terminate session immediately if client IP prefix or User-Agent changes.' },
            { key: 'bruteforce_lockout', label: 'Brute-Force Lockout', desc: 'Lock out client IPs after repeated failed login attempts.' },
        ],
    },
    {
        group: 'Capture & Privacy Paranoia',
        items: [
            { key: 'exclude_management_traffic', label: 'Exclude Management Traffic', desc: 'Automatically filter out the web console port from packet captures.' },
            { key: 'redact_payloads', label: 'Redact Sensitive Payloads', desc: 'Mask Authorization headers, cookies, bearer tokens, and passwords in packets.' },
            { key: 'memory_only_buffer', label: 'Memory-Only Ring Buffer', desc: 'Keep captured packets strictly in RAM; never write unencrypted PCAPs to disk.' },
            { key: 'disable_pcap_export', label: 'Disable PCAP Export', desc: 'Block downloading .pcap files from the web interface.' },
            { key: 'strict_bpf_validation', label: 'Strict BPF Validation', desc: 'Enforce strict allowlist validation on capture filter expressions.' },
            { key: 'disable_promiscuous_mode', label: 'Disable Promiscuous Mode', desc: 'Capture only host-addressed traffic rather than putting the NIC in promiscuous mode.' },
            { key: 'mask_process_names', label: 'Mask Local Process Names', desc: 'Hide OS PIDs and process names in the Sockets view.' },
        ],
    },
];

const ToggleRow = ({ checked, label, desc, onChange, disabled }) => (
    <label className="flex items-start justify-between gap-4 p-4 rounded-2xl bg-dark-950/50 border border-white/5 hover:border-white/10 cursor-pointer transition-colors">
        <div className="min-w-0">
            <p className="text-sm font-semibold text-white">{label}</p>
            <p className="text-xs text-slate-400 mt-0.5">{desc}</p>
        </div>
        <button
            type="button"
            role="switch"
            aria-checked={checked}
            disabled={disabled}
            onClick={() => onChange(!checked)}
            className={`relative inline-flex h-6 w-11 flex-shrink-0 items-center rounded-full transition-colors ${checked ? 'bg-accent-500' : 'bg-slate-700'}`}
        >
            <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${checked ? 'translate-x-6' : 'translate-x-1'}`} />
        </button>
    </label>
);

const ParanoiaSettings = ({ auth, onAuthRefresh }) => {
    const [cfg, setCfg] = useState(null);
    const [loading, setLoading] = useState(true);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState('');
    const [notice, setNotice] = useState('');

    // Password form
    const [curPw, setCurPw] = useState('');
    const [newPw, setNewPw] = useState('');

    // TOTP form
    const [totpSecret, setTotpSecret] = useState('');
    const [totpUri, setTotpUri] = useState('');
    const [totpCode, setTotpCode] = useState('');
    const [disablePw, setDisablePw] = useState('');

    useEffect(() => {
        api.settings()
            .then((data) => setCfg(data))
            .catch((err) => setError(toMessage(err)))
            .finally(() => setLoading(false));
    }, []);

    const savePatch = async (patch) => {
        setSaving(true);
        setError('');
        setNotice('');
        try {
            const updated = await api.updateSettings(patch);
            setCfg(updated);
            setNotice(updated.capture_stopped
                ? 'Settings saved. Capture stopped to apply adapter changes. Start it again when ready.'
                : 'Settings saved and enforced.');
            onAuthRefresh();
        } catch (err) {
            setError(toMessage(err));
        } finally {
            setSaving(false);
        }
    };

    const handlePasswordChange = async (e) => {
        e.preventDefault();
        setError('');
        setNotice('');
        try {
            await api.changePassword(curPw, newPw);
            setCurPw('');
            setNewPw('');
            setNotice('Administrator password updated.');
        } catch (err) {
            setError(toMessage(err));
        }
    };

    const handleTotpSetup = async () => {
        setError('');
        try {
            const res = await api.totpSetup();
            setTotpSecret(res.secret);
            setTotpUri(res.otpauth_uri);
        } catch (err) {
            setError(toMessage(err));
        }
    };

    const handleTotpEnable = async (e) => {
        e.preventDefault();
        setError('');
        try {
            await api.totpEnable(totpCode);
            setTotpSecret('');
            setTotpUri('');
            setTotpCode('');
            setNotice('TOTP 2FA enabled.');
            onAuthRefresh?.();
        } catch (err) {
            setError(toMessage(err));
        }
    };

    const handleTotpDisable = async (e) => {
        e.preventDefault();
        setError('');
        try {
            await api.totpDisable(disablePw);
            setDisablePw('');
            setNotice('TOTP 2FA disabled.');
            onAuthRefresh?.();
        } catch (err) {
            setError(toMessage(err));
        }
    };

    if (loading) {
        return (
            <div className="h-full flex items-center justify-center text-slate-400">
                <Spinner className="mr-2" /> Loading paranoia configuration...
            </div>
        );
    }

    if (!cfg) return <ErrorPanel title="Settings unavailable" message={error} />;
    const paranoia = cfg.paranoia;

    return (
        <div className="h-full flex flex-col space-y-6 animate-in fade-in slide-in-from-bottom-8 duration-700 ease-out pb-8">
            <div className="flex flex-col sm:flex-row sm:justify-between sm:items-center gap-4">
                <div className="flex items-center space-x-3">
                    <div className={`p-3 rounded-xl ring-1 ${paranoia.all_on ? 'bg-accent-500/10 ring-accent-500/30 text-accent-400' : 'bg-warning-500/10 ring-warning-500/30 text-warning-500'}`}>
                        <Shield size={24} />
                    </div>
                    <div>
                        <h1 className="text-3xl font-bold text-white tracking-tight">Paranoia Settings</h1>
                        <p className="text-slate-400 text-sm">
                            All security controls are turned ON by default. Toggle individual protections only if required.
                        </p>
                    </div>
                </div>
                <div className={`flex items-center gap-2 px-4 py-2 rounded-full border text-xs font-bold ${paranoia.all_on
                    ? 'bg-accent-500/10 border-accent-500/30 text-accent-400'
                    : 'bg-warning-500/10 border-warning-500/30 text-warning-500'
                    }`}>
                    {paranoia.all_on ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
                    <span>{paranoia.active} / {paranoia.total} Paranoia Controls Active</span>
                </div>
            </div>

            <ErrorPanel title="Settings Error" message={error} />
            {notice && (
                <div className="p-3 rounded-xl bg-accent-500/10 border border-accent-500/30 text-accent-400 text-xs font-medium">
                    {notice}
                </div>
            )}

            {PARANOIA_CONTROLS.map((section) => (
                <div key={section.group} className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white">{section.group}</h2>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        {section.items.map((item) => (
                            <ToggleRow
                                key={item.key}
                                checked={Boolean(cfg?.[item.key])}
                                label={item.label}
                                desc={item.desc}
                                disabled={saving}
                                onChange={(val) => savePatch({ [item.key]: val })}
                            />
                        ))}
                    </div>
                </div>
            ))}

            {/* Network & Limits */}
            <div className="glass-panel rounded-3xl p-6 space-y-4">
                <h2 className="text-base font-bold text-white">Network &amp; Capture Limits</h2>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <label className="block text-xs font-bold uppercase tracking-widest text-slate-400 mb-1.5">
                            IP Allowlist (CIDR, comma-separated)
                        </label>
                        <input
                            type="text"
                            value={cfg?.ip_allowlist || ''}
                            onChange={(e) => setCfg({ ...cfg, ip_allowlist: e.target.value })}
                            placeholder="Empty = allow any authenticated IP (e.g. 10.0.0.0/8, 203.0.113.5/32)"
                            className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm font-mono text-white focus:outline-none focus:border-primary-500"
                        />
                    </div>
                    <div className="grid grid-cols-3 gap-3">
                        <div>
                            <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1.5">Idle Lock (m)</label>
                            <input
                                type="number"
                                min={1}
                                max={1440}
                                value={cfg?.idle_timeout_minutes ?? 15}
                                onChange={(e) => setCfg({ ...cfg, idle_timeout_minutes: Number(e.target.value) })}
                                className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm font-mono text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1.5">Buffer Pkts</label>
                            <input
                                type="number"
                                min={100}
                                max={20000}
                                value={cfg?.ring_buffer_size ?? 2000}
                                onChange={(e) => setCfg({ ...cfg, ring_buffer_size: Number(e.target.value) })}
                                className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm font-mono text-white"
                            />
                        </div>
                        <div>
                            <label className="block text-[11px] font-bold uppercase text-slate-400 mb-1.5">Mgmt Port</label>
                            <input
                                type="number"
                                min={1}
                                max={65535}
                                value={cfg?.management_port ?? 8000}
                                onChange={(e) => setCfg({ ...cfg, management_port: Number(e.target.value) })}
                                className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm font-mono text-white"
                            />
                        </div>
                    </div>
                </div>
                <div className="flex items-center justify-between pt-2">
                    <ToggleRow
                        checked={Boolean(cfg?.trust_proxy_headers)}
                        label="Trust Local Reverse-Proxy Headers"
                        desc="Honor X-Real-IP / X-Forwarded-For only from loopback Caddy/Nginx."
                        disabled={saving}
                        onChange={(val) => savePatch({ trust_proxy_headers: val })}
                    />
                    <button
                        onClick={() => savePatch({
                            ip_allowlist: cfg.ip_allowlist,
                            idle_timeout_minutes: cfg.idle_timeout_minutes,
                            ring_buffer_size: cfg.ring_buffer_size,
                            management_port: cfg.management_port,
                        })}
                        disabled={saving}
                        className="btn-primary ml-4 flex-shrink-0"
                    >
                        Save Limits
                    </button>
                </div>
            </div>

            {/* Account Security: Password & TOTP 2FA */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <form onSubmit={handlePasswordChange} className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white flex items-center gap-2">
                        <KeyRound size={18} className="text-primary-400" />
                        Change Administrator Password
                    </h2>
                    <input
                        type="password"
                        value={curPw}
                        onChange={(e) => setCurPw(e.target.value)}
                        placeholder="Current password"
                        required
                        className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm text-white"
                    />
                    <input
                        type="password"
                        value={newPw}
                        onChange={(e) => setNewPw(e.target.value)}
                        placeholder="New password (minimum 12 characters)"
                        required
                        className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm text-white"
                    />
                    <button type="submit" className="btn-primary text-sm">Update Password</button>
                </form>

                <div className="glass-panel rounded-3xl p-6 space-y-4">
                    <h2 className="text-base font-bold text-white flex items-center gap-2">
                        <Smartphone size={18} className="text-accent-400" />
                        Two-Factor Authentication (TOTP)
                    </h2>
                    {auth?.totp_enabled ? (
                        <form onSubmit={handleTotpDisable} className="space-y-3">
                            <p className="text-xs text-accent-400 font-medium">2FA is currently active on this account.</p>
                            <input
                                type="password"
                                value={disablePw}
                                onChange={(e) => setDisablePw(e.target.value)}
                                placeholder="Enter password to disable 2FA"
                                required
                                className="w-full px-3 py-2.5 rounded-xl bg-dark-950/70 border border-white/10 text-sm text-white"
                            />
                            <button type="submit" className="btn-ghost ring-1 ring-danger-500/40 text-danger-400 text-sm">
                                Disable 2FA
                            </button>
                        </form>
                    ) : !totpSecret ? (
                        <div className="space-y-3">
                            <p className="text-xs text-slate-400">
                                Protect external logins with an authenticator app (Google Authenticator, Aegis, 1Password).
                            </p>
                            <button type="button" onClick={handleTotpSetup} className="btn-primary text-sm">
                                Generate 2FA Secret
                            </button>
                        </div>
                    ) : (
                        <form onSubmit={handleTotpEnable} className="space-y-3">
                            <div className="p-3 rounded-xl bg-dark-950/80 border border-white/10 font-mono text-xs space-y-1">
                                <p className="text-slate-400">Secret Key:</p>
                                <p className="text-accent-400 font-bold break-all select-all">{totpSecret}</p>
                                <p className="text-[10px] text-slate-500 break-all">{totpUri}</p>
                            </div>
                            <div className="flex gap-2">
                                <input
                                    type="text"
                                    inputMode="numeric"
                                    maxLength={6}
                                    value={totpCode}
                                    onChange={(e) => setTotpCode(e.target.value)}
                                    placeholder="6-digit code"
                                    required
                                    className="flex-1 px-3 py-2 rounded-xl bg-dark-950/70 border border-white/10 text-sm font-mono text-white"
                                />
                                <button type="submit" className="btn-primary text-sm">Verify &amp; Enable</button>
                            </div>
                        </form>
                    )}
                </div>
            </div>
        </div>
    );
};

export default ParanoiaSettings;
