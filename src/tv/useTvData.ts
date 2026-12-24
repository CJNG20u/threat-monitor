import { useEffect, useRef, useState } from 'react';
import { BackendUnavailableError } from '../services/api';

const RELOAD_KEY = 'xlab_tv_reload';

/** At most one reload every five minutes, so a misconfigured server can't cause a loop. */
function reloadOnce(): boolean {
  try {
    if (Date.now() - Number(sessionStorage.getItem(RELOAD_KEY) || 0) < 300_000) return false;
    sessionStorage.setItem(RELOAD_KEY, String(Date.now()));
  } catch {
    return false;
  }
  window.location.reload();
  return true;
}

/**
 * Loads now and then every minute, only while the screen is visible. The last
 * good answer stays up when a refresh fails, and `at` says how old it is.
 */
export function useTvData<T>(key: string, load: () => Promise<T>, everyMs = 60_000) {
  const cache = useRef(new Map<string, { data: T; at: number }>());
  const loadRef = useRef(load);
  loadRef.current = load;
  const [, setTick] = useState(0);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    let busy = false;
    const run = async () => {
      if (busy || document.hidden) return;
      busy = true;
      try {
        const data = await loadRef.current();
        if (!live) return;
        cache.current.set(key, { data, at: Date.now() });
        setFailed(false);
        setTick((n) => n + 1);
      } catch (error) {
        if (!live) return;
        // The session ended: reload so the sign-in screen appears.
        if (error instanceof BackendUnavailableError && error.statusCode === 401 && reloadOnce()) return;
        setFailed(true);
      } finally {
        busy = false;
      }
    };
    setFailed(false);
    void run();
    const timer = window.setInterval(() => void run(), everyMs);
    const onVisible = () => void run();
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      live = false;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [key, everyMs]);

  const entry = cache.current.get(key);
  return { data: entry?.data ?? null, at: entry?.at ?? 0, failed };
}
