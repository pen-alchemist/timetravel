import { useCallback, useEffect, useState } from 'react';
import { BrowserRouter as Router, Link, Route, Routes } from 'react-router-dom';
import { api } from './lib/api';
import Layout from './components/Layout';
import ErrorBoundary from './components/ErrorBoundary';
import { Spinner } from './components/Feedback';
import LoginGate from './pages/LoginGate';
import Dashboard from './pages/Dashboard';
import PacketCapture from './pages/PacketCapture';
import InterfacesSockets from './pages/InterfacesSockets';
import Analytics from './pages/Analytics';
import ParanoiaSettings from './pages/ParanoiaSettings';
import AuditLog from './pages/AuditLog';

const NotFound = () => (
  <div className="h-full flex flex-col items-center justify-center text-center">
    <h1 className="text-6xl font-black text-white/10 mb-4">404</h1>
    <p className="text-slate-400 mb-6">That route does not exist.</p>
    <Link to="/" className="btn-primary">
      Back to dashboard
    </Link>
  </div>
);

function App() {
  const [auth, setAuth] = useState(null);
  const [checking, setChecking] = useState(true);

  const checkAuth = useCallback(async () => {
    try {
      const data = await api.authStatus();
      setAuth(data);
    } catch {
      setAuth({ authenticated: false, enforce_auth: true, needs_setup: false });
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const data = await api.authStatus();
        if (!cancelled) setAuth(data);
      } catch {
        if (!cancelled) setAuth({ authenticated: false, enforce_auth: true, needs_setup: false });
      } finally {
        if (!cancelled) setChecking(false);
      }
    })();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (!auth?.session_authenticated) return;
    const timer = setInterval(checkAuth, 15000);
    window.addEventListener('session-check', checkAuth);
    return () => {
      clearInterval(timer);
      window.removeEventListener('session-check', checkAuth);
    };
  }, [auth?.session_authenticated, checkAuth]);

  const handleLogout = async () => {
    try {
      await api.authLogout();
      await checkAuth();
    } catch {
      window.alert('Sign-out failed. Check your connection and try again.');
    }
  };

  if (checking) {
    return (
      <div className="min-h-screen w-full bg-dark-950 flex items-center justify-center text-slate-400">
        <Spinner className="mr-2" /> Initializing Paranoia Web Face...
      </div>
    );
  }

  if (auth?.enforce_auth && !auth?.authenticated) {
    return <LoginGate needsSetup={Boolean(auth?.needs_setup)} onSuccess={checkAuth} />;
  }

  return (
    <Router>
      <Layout auth={auth} onLogout={handleLogout}>
        <ErrorBoundary>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/capture" element={<PacketCapture />} />
            <Route path="/interfaces" element={<InterfacesSockets />} />
            <Route path="/analytics" element={<Analytics />} />
            <Route path="/settings" element={auth?.session_authenticated
              ? <ParanoiaSettings auth={auth} onAuthRefresh={checkAuth} />
              : <LoginGate needsSetup={auth?.needs_setup} onSuccess={checkAuth} />} />
            <Route path="/audit" element={<AuditLog />} />
            <Route path="*" element={<NotFound />} />
          </Routes>
        </ErrorBoundary>
      </Layout>
    </Router>
  );
}

export default App;
