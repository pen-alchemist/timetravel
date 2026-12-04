import { useState } from 'react';
import { KeyRound, Lock, ShieldCheck, Target } from 'lucide-react';
import { api, toMessage } from '../lib/api';
import { ErrorPanel, Spinner } from '../components/Feedback';

const LoginGate = ({ needsSetup, onSuccess }) => {
    const [username, setUsername] = useState('admin');
    const [password, setPassword] = useState('');
    const [totpCode, setTotpCode] = useState('');
    const [totpRequired, setTotpRequired] = useState(false);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');

    const handleSubmit = async (e) => {
        e.preventDefault();
        setLoading(true);
        setError('');
        try {
            if (needsSetup) {
                await api.authSetup(username, password);
            } else {
                await api.authLogin(username, password, totpCode);
            }
            onSuccess();
        } catch (err) {
            if (err?.response?.data?.status === 'totp_required') {
                setTotpRequired(true);
                setError('Enter your 6-digit authenticator code.');
            } else {
                setError(toMessage(err));
            }
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="min-h-screen w-full bg-dark-950 flex items-center justify-center p-6 relative overflow-hidden">
            <div className="absolute top-[-15%] left-[-10%] w-[45%] h-[45%] bg-primary-600/20 rounded-full blur-[130px] pointer-events-none" />
            <div className="absolute bottom-[-15%] right-[-10%] w-[40%] h-[40%] bg-accent-600/15 rounded-full blur-[120px] pointer-events-none" />

            <div className="glass-panel rounded-3xl p-8 md:p-10 w-full max-w-md relative z-10 border-t border-t-white/10">
                <div className="flex items-center space-x-3 mb-6">
                    <div className="flex items-center justify-center w-11 h-11 rounded-xl bg-gradient-to-br from-primary-600 to-indigo-600 shadow-lg shadow-primary-500/25 ring-1 ring-white/20">
                        <Target size={24} className="text-white" strokeWidth={2.5} />
                    </div>
                    <div>
                        <span className="text-2xl font-bold tracking-tight text-white block leading-none">
                            time<span className="text-primary-400 font-normal">travel</span>
                        </span>
                        <span className="text-[11px] uppercase tracking-widest text-accent-400 font-bold">
                            Paranoia Protected Web Face
                        </span>
                    </div>
                </div>

                <h1 className="text-xl font-bold text-white mb-1">
                    {needsSetup ? 'Initialize Administrator' : 'Authenticate Session'}
                </h1>
                <p className="text-xs text-slate-400 mb-6">
                    {needsSetup
                        ? 'Create the root administrator account (minimum 12 characters). All paranoia controls are enabled by default.'
                        : 'Sign in to inspect live server network traffic.'}
                </p>

                {error && (
                    <div className="mb-4">
                        <ErrorPanel title={needsSetup ? 'Setup failed' : 'Access denied'} message={error} />
                    </div>
                )}

                <form onSubmit={handleSubmit} className="space-y-4">
                    <div>
                        <label className="block text-xs font-bold uppercase tracking-widest text-slate-400 mb-1.5">
                            Username
                        </label>
                        <input
                            type="text"
                            value={username}
                            onChange={(e) => setUsername(e.target.value)}
                            autoComplete="username"
                            required
                            className="w-full px-4 py-3 rounded-xl bg-dark-950/70 border border-white/10 text-white text-sm focus:outline-none focus:border-primary-500"
                        />
                    </div>

                    <div>
                        <label className="block text-xs font-bold uppercase tracking-widest text-slate-400 mb-1.5">
                            Password
                        </label>
                        <input
                            type="password"
                            value={password}
                            onChange={(e) => setPassword(e.target.value)}
                            autoComplete={needsSetup ? 'new-password' : 'current-password'}
                            placeholder={needsSetup ? 'At least 12 characters' : '••••••••••••'}
                            required
                            className="w-full px-4 py-3 rounded-xl bg-dark-950/70 border border-white/10 text-white text-sm focus:outline-none focus:border-primary-500"
                        />
                    </div>

                    {!needsSetup && (totpRequired || totpCode) && (
                        <div>
                            <label className="block text-xs font-bold uppercase tracking-widest text-accent-400 mb-1.5">
                                2FA Authenticator Code
                            </label>
                            <input
                                type="text"
                                inputMode="numeric"
                                maxLength={6}
                                value={totpCode}
                                onChange={(e) => setTotpCode(e.target.value)}
                                placeholder="6-digit code"
                                autoFocus
                                className="w-full px-4 py-3 rounded-xl bg-dark-950/70 border border-accent-500/30 text-white text-sm font-mono tracking-widest focus:outline-none focus:border-accent-400"
                            />
                        </div>
                    )}

                    <button
                        type="submit"
                        disabled={loading}
                        className="btn-primary w-full flex items-center justify-center gap-2 py-3 mt-2"
                    >
                        {loading ? <Spinner /> : needsSetup ? <KeyRound size={16} /> : <Lock size={16} />}
                        <span>{needsSetup ? 'Create Admin & Enter' : 'Unlock Inspector'}</span>
                    </button>
                </form>

                <div className="mt-6 pt-4 border-t border-white/5 flex items-center gap-2 text-[11px] text-slate-500">
                    <ShieldCheck size={14} className="text-accent-400 flex-shrink-0" />
                    <span>IP/UA session binding, brute-force lockout &amp; idle auto-lock active.</span>
                </div>
            </div>
        </div>
    );
};

export default LoginGate;
