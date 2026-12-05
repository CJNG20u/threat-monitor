import React, { useCallback, useEffect, useState } from 'react';
import { BrandLogo } from './BrandLogo';

const PREFS_KEY = 'xlab_threat_monitor_prefs_v1';
const CSRF_KEY = 'xlab_csrf';
const AUTH_MODE_KEY = 'xlab_auth_mode';

type AuthSession = {
  authenticated: boolean;
  authMode?: string;
  localAuthEnabled?: boolean;
  setupRequired?: boolean;
  setupTokenRequired?: boolean;
  loginAvailable?: boolean;
  csrfToken?: string;
  user?: { username: string; displayName?: string; role?: string };
};

function demoPreferenceEnabled(): boolean {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    return raw ? Boolean(JSON.parse(raw).demoMode) : false;
  } catch {
    return false;
  }
}

function enableDemoPreference(): void {
  try {
    const raw = localStorage.getItem(PREFS_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    localStorage.setItem(PREFS_KEY, JSON.stringify({ ...parsed, demoMode: true }));
    window.location.reload();
  } catch {
    window.location.reload();
  }
}

function rememberSession(session: AuthSession): void {
  if (session.csrfToken) sessionStorage.setItem(CSRF_KEY, session.csrfToken);
  if (session.authMode) sessionStorage.setItem(AUTH_MODE_KEY, session.authMode);
}

async function readJson(response: Response): Promise<Record<string, unknown>> {
  try {
    return (await response.json()) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function errorMessage(payload: Record<string, unknown>, fallback: string): string {
  const detail = payload.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail) && detail[0] && typeof detail[0] === 'object') {
    const item = detail[0] as { msg?: unknown };
    if (typeof item.msg === 'string') return item.msg;
  }
  return fallback;
}

const AuthShell: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className="min-h-screen bg-slate-50 dark:bg-[#060913] text-slate-900 dark:text-slate-100 flex items-center justify-center px-4 py-10">
    <div className="w-full max-w-md space-y-4">
      <div className="flex items-center gap-3">
        <BrandLogo size={44} />
        <div>
          <h1 className="font-display text-lg font-bold">xLab Threat Monitor</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Self-hosted threat observability
          </p>
        </div>
      </div>
      <div className="soc-panel rounded-xl p-5 space-y-4">{children}</div>
      <p className="text-[11px] text-center text-slate-500 dark:text-slate-400">
        Observed telemetry is not a confirmed attack. See the deployment documentation for limitations.
      </p>
    </div>
  </div>
);

const Field: React.FC<{
  label: string;
  type?: string;
  value: string;
  onChange: (value: string) => void;
  autoComplete?: string;
  placeholder?: string;
}> = ({ label, type = 'text', value, onChange, autoComplete, placeholder }) => (
  <label className="block space-y-1 text-xs">
    <span className="font-medium text-slate-700 dark:text-slate-300">{label}</span>
    <input
      type={type}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      autoComplete={autoComplete}
      placeholder={placeholder}
      className="w-full h-10 px-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#0d1527] font-mono text-slate-900 dark:text-slate-100"
      required
    />
  </label>
);

const LoginForm: React.FC<{ onAuthenticated: (session: AuthSession) => void }> = ({
  onAuthenticated,
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const payload = await readJson(response);
      if (!response.ok) {
        throw new Error(errorMessage(payload, `Login failed (HTTP ${response.status})`));
      }
      const session = payload as unknown as AuthSession;
      rememberSession(session);
      onAuthenticated({ ...session, authenticated: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <h2 className="text-sm font-semibold">Administrator sign in</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Use the local administrator account created during first-run setup.
        </p>
      </div>
      <Field
        label="Username"
        value={username}
        onChange={setUsername}
        autoComplete="username"
        placeholder="admin"
      />
      <Field
        label="Password"
        type="password"
        value={password}
        onChange={setPassword}
        autoComplete="current-password"
        placeholder="••••••••••••"
      />
      {error && <p className="text-xs text-red-500 dark:text-red-400">{error}</p>}
      <button
        type="submit"
        disabled={busy}
        className="w-full h-10 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white"
      >
        {busy ? 'Signing in…' : 'Sign in'}
      </button>
    </form>
  );
};

const SetupForm: React.FC<{
  setupTokenRequired: boolean;
  onAuthenticated: (session: AuthSession) => void;
}> = ({ setupTokenRequired, onAuthenticated }) => {
  const [setupToken, setSetupToken] = useState('');
  const [username, setUsername] = useState('admin');
  const [displayName, setDisplayName] = useState('Administrator');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (password !== confirm) {
      setError('Passwords do not match');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/api/setup/initialize', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          ...(setupToken ? { 'X-Xlab-Setup-Token': setupToken } : {}),
        },
        body: JSON.stringify({
          username,
          display_name: displayName,
          password,
        }),
      });
      const payload = await readJson(response);
      if (!response.ok) {
        throw new Error(errorMessage(payload, `Setup failed (HTTP ${response.status})`));
      }
      const session = payload as unknown as AuthSession;
      rememberSession(session);
      onAuthenticated({ ...session, authenticated: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Setup failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <h2 className="text-sm font-semibold">First-run setup</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
          Create the first local administrator. The setup token protects this one-time action.
        </p>
      </div>
      {setupTokenRequired && (
        <Field
          label="Setup token"
          value={setupToken}
          onChange={setSetupToken}
          autoComplete="one-time-code"
          placeholder="Read /data/db/setup-token in the container"
        />
      )}
      <Field label="Username" value={username} onChange={setUsername} autoComplete="username" />
      <Field
        label="Display name"
        value={displayName}
        onChange={setDisplayName}
        autoComplete="name"
      />
      <Field
        label="Password (12+ characters)"
        type="password"
        value={password}
        onChange={setPassword}
        autoComplete="new-password"
      />
      <Field
        label="Confirm password"
        type="password"
        value={confirm}
        onChange={setConfirm}
        autoComplete="new-password"
      />
      {error && <p className="text-xs text-red-500 dark:text-red-400">{error}</p>}
      <button
        type="submit"
        disabled={busy}
        className="w-full h-10 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-xs font-semibold text-white"
      >
        {busy ? 'Creating administrator…' : 'Create administrator'}
      </button>
    </form>
  );
};

const AccessRequired: React.FC<{ message: string; onRetry: () => void }> = ({
  message,
  onRetry,
}) => (
  <AuthShell>
    <div className="space-y-3">
      <h2 className="text-sm font-semibold">Authentication required</h2>
      <p className="text-xs text-slate-500 dark:text-slate-400">{message}</p>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onRetry}
          className="h-9 px-3 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-medium text-white"
        >
          Retry
        </button>
        <button
          type="button"
          onClick={enableDemoPreference}
          className="h-9 px-3 rounded-lg border border-slate-200 dark:border-slate-800 text-xs font-medium"
        >
          Open demonstration mode
        </button>
      </div>
    </div>
  </AuthShell>
);

export default function AuthGate({ children }: { children: React.ReactNode }) {
  const [loading, setLoading] = useState(!demoPreferenceEnabled());
  const [session, setSession] = useState<AuthSession | null>(null);
  const [error, setError] = useState('');
  const demo = demoPreferenceEnabled();

  const load = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const response = await fetch('/api/auth/session', {
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
      });
      if (!response.ok) {
        throw new Error(`Authentication endpoint returned HTTP ${response.status}`);
      }
      const payload = (await response.json()) as AuthSession;
      rememberSession(payload);
      setSession(payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication endpoint unavailable');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!demo) void load();
  }, [demo, load]);

  if (demo) return <>{children}</>;
  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-[#060913] flex items-center justify-center">
        <div className="text-xs text-slate-500 dark:text-slate-400">Checking session…</div>
      </div>
    );
  }
  if (error) {
    return <AccessRequired message={error} onRetry={() => void load()} />;
  }
  if (session?.authenticated) return <>{children}</>;
  if (session?.setupRequired) {
    return (
      <AuthShell>
        <SetupForm
          setupTokenRequired={session.setupTokenRequired !== false}
          onAuthenticated={setSession}
        />
      </AuthShell>
    );
  }
  if (session?.localAuthEnabled) {
    return (
      <AuthShell>
        <LoginForm onAuthenticated={setSession} />
      </AuthShell>
    );
  }
  return (
    <AccessRequired
      message={`This instance requires ${session?.authMode || 'reverse-proxy'} authentication. Open it through the configured trusted proxy or API token entry point.`}
      onRetry={() => void load()}
    />
  );
}
