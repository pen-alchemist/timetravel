import React from 'react';
import { AlertTriangle } from 'lucide-react';

/**
 * Keeps one broken page from blanking the whole app.
 *
 * React unmounts the entire tree on an uncaught render error, which is exactly
 * the "app loads then shows nothing" failure that is hardest to diagnose from
 * a screenshot.
 */
class ErrorBoundary extends React.Component {
    constructor(props) {
        super(props);
        this.state = { error: null };
    }

    static getDerivedStateFromError(error) {
        return { error };
    }

    componentDidCatch(error, info) {
        console.error('Render error:', error, info?.componentStack);
    }

    render() {
        if (!this.state.error) return this.props.children;
        return (
            <div className="h-full flex items-center justify-center p-8">
                <div className="glass-panel rounded-3xl p-8 max-w-xl w-full">
                    <div className="flex items-center text-danger-400 mb-4">
                        <AlertTriangle size={24} className="mr-3" />
                        <h2 className="text-xl font-bold">This page hit a rendering error</h2>
                    </div>
                    <pre className="text-xs font-mono text-slate-400 bg-dark-950/80 rounded-xl p-4 overflow-auto max-h-64 whitespace-pre-wrap">
                        {String(this.state.error?.stack || this.state.error)}
                    </pre>
                    <button
                        className="btn-primary mt-6"
                        onClick={() => this.setState({ error: null })}
                    >
                        Try again
                    </button>
                </div>
            </div>
        );
    }
}

export default ErrorBoundary;
