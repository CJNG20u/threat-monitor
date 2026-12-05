import React from 'react';
import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import AuthGate from './AuthGate';

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('AuthGate', () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('renders the dashboard only for an authenticated session', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse({
          authenticated: true,
          authMode: 'local',
          csrfToken: 'csrf',
          user: { username: 'admin' },
        })
      )
    );
    render(
      <AuthGate>
        <div>protected dashboard</div>
      </AuthGate>
    );
    expect(await screen.findByText('protected dashboard')).toBeInTheDocument();
    expect(sessionStorage.getItem('xlab_csrf')).toBe('csrf');
  });

  it('shows first-run setup when no administrator exists', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        jsonResponse({
          authenticated: false,
          authMode: 'local',
          localAuthEnabled: true,
          setupRequired: true,
          setupTokenRequired: true,
        })
      )
    );
    render(
      <AuthGate>
        <div>protected dashboard</div>
      </AuthGate>
    );
    expect(await screen.findByText('First-run setup')).toBeInTheDocument();
    expect(screen.queryByText('protected dashboard')).not.toBeInTheDocument();
  });

  it('fails closed when the authentication endpoint is unavailable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
    render(
      <AuthGate>
        <div>protected dashboard</div>
      </AuthGate>
    );
    expect(await screen.findByText('Authentication required')).toBeInTheDocument();
    expect(screen.queryByText('protected dashboard')).not.toBeInTheDocument();
  });
});
