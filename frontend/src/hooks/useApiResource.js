import { useCallback, useEffect, useRef, useState } from 'react';
import { toHint, toMessage } from '../lib/api';

/**
 * Run an async fetcher on mount and on demand.
 *
 * The effect never calls setState synchronously: `loading` starts true and the
 * first state write happens after the request settles. That keeps React from
 * doing a cascading render on mount (and satisfies react-hooks/set-state-in-effect).
 *
 * Results from a superseded request are dropped, so a slow first response
 * cannot overwrite a newer one.
 */
export function useApiResource(fetcher, { auto = true, pollMs = 0 } = {}) {
  const [state, setState] = useState({ loading: auto, data: null, error: null, hint: null });

  // Keep the latest fetcher without making it an effect dependency: callers
  // pass an inline arrow, which would otherwise re-run the effect every render.
  // Assigned in an effect rather than during render — a render can be
  // discarded, and mutating a ref on a throwaway render is a data race.
  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  });

  const aliveRef = useRef(true);
  const requestIdRef = useRef(0);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  const run = useCallback(async () => {
    const id = ++requestIdRef.current;
    setState((prev) => ({ ...prev, loading: true, error: null, hint: null }));
    try {
      const data = await fetcherRef.current();
      if (!aliveRef.current || id !== requestIdRef.current) return null;
      setState({ loading: false, data, error: null, hint: null });
      return data;
    } catch (err) {
      if (!aliveRef.current || id !== requestIdRef.current) return null;
      setState({ loading: false, data: null, error: toMessage(err), hint: toHint(err) });
      return null;
    }
  }, []);

  useEffect(() => {
    if (!auto) return undefined;
    let cancelled = false;
    const id = ++requestIdRef.current;

    (async () => {
      try {
        const data = await fetcherRef.current();
        if (cancelled || id !== requestIdRef.current) return;
        setState({ loading: false, data, error: null, hint: null });
      } catch (err) {
        if (cancelled || id !== requestIdRef.current) return;
        setState({ loading: false, data: null, error: toMessage(err), hint: toHint(err) });
      }
    })();

    if (!pollMs) return () => { cancelled = true; };
    const timer = setInterval(() => {
      if (!document.hidden) run();
    }, pollMs);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [auto, pollMs, run]);

  return { ...state, refresh: run, setState };
}

/**
 * Imperative counterpart for form submissions, where nothing should run until
 * the user asks for it.
 */
export function useApiAction(action) {
  const [state, setState] = useState({ loading: false, data: null, error: null, hint: null });
  const actionRef = useRef(action);
  useEffect(() => {
    actionRef.current = action;
  });

  // Must re-arm on mount, not only clear on unmount. StrictMode mounts,
  // unmounts and remounts in development; a cleanup-only version leaves this
  // false forever after the first cycle, and every result is then silently
  // discarded while the button spins indefinitely.
  const aliveRef = useRef(true);
  useEffect(() => {
    aliveRef.current = true;
    return () => { aliveRef.current = false; };
  }, []);

  const execute = useCallback(async (...args) => {
    setState({ loading: true, data: null, error: null, hint: null });
    try {
      const data = await actionRef.current(...args);
      if (aliveRef.current) setState({ loading: false, data, error: null, hint: null });
      return data;
    } catch (err) {
      if (aliveRef.current) {
        setState({ loading: false, data: null, error: toMessage(err), hint: toHint(err) });
      }
      return null;
    }
  }, []);

  const reset = useCallback(
    () => setState({ loading: false, data: null, error: null, hint: null }),
    [],
  );

  return { ...state, execute, reset };
}
