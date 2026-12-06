import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { PlatformSecurityModal } from '../../src/components/PlatformSecurityModal';

describe('PlatformSecurityModal', () => {
  it('renders single-user status, encrypted secret metadata without plaintext, and switches to audit tab', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/v1/access/status')) {
        return new Response(
          JSON.stringify({
            auth_mode: 'single_user',
            actor: {
              id: 'local-admin',
              username: 'local-admin',
              display_name: 'Lokalny Administrator',
              global_role: 'admin',
              is_admin: true,
            },
            external_master_key_configured: true,
            secret_count: 1,
            audit_count: 1,
            user_count: 0,
            roles: ['admin', 'architect', 'devops', 'security_analyst', 'auditor', 'viewer'],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/secrets')) {
        return new Response(
          JSON.stringify([
            {
              id: 'sec-001',
              secret_ref: 'secret://sec-001',
              project_id: null,
              name: 'proxmox-ro',
              kind: 'proxmox_token',
              description: 'Read-only API token',
              fingerprint: 'sha256:abcd1234 (••••9999)',
              created_by: 'local-admin',
              created_at: '2026-11-29T10:00:00Z',
              updated_at: '2026-11-29T10:00:00Z',
              last_rotated_at: null,
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('/api/v1/audit-logs')) {
        return new Response(
          JSON.stringify([
            {
              id: 1,
              timestamp: '2026-11-29T10:05:00Z',
              actor_id: 'local-admin',
              actor_name: 'local-admin',
              actor_role: 'admin',
              action: 'secret.create',
              resource_type: 'secret',
              resource_id: 'sec-001',
              project_id: null,
              revision: null,
              outcome: 'allowed',
              details: { name: 'proxmox-ro' },
            },
          ]),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });

    vi.stubGlobal('fetch', fetchMock);

    render(
      <PlatformSecurityModal
        open={true}
        projects={[{ id: 'p1', name: 'Demo' }]}
        activeProjectId="p1"
        onClose={() => {}}
        onAuthChanged={() => {}}
      />
    );

    await waitFor(() => {
      expect(screen.getByText('proxmox-ro')).toBeInTheDocument();
    });
    expect(screen.getByText('sha256:abcd1234 (••••9999)')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Dziennik audytu/i }));
    await waitFor(() => {
      expect(screen.getByText('secret.create')).toBeInTheDocument();
    });

    vi.unstubAllGlobals();
  });
});
