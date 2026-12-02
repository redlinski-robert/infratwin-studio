import { useCallback, useEffect, useState } from 'react';
import {
  ClipboardList,
  Copy,
  KeyRound,
  LogIn,
  LogOut,
  Plus,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { api, setStoredSessionToken } from '../api/client';
import type {
  AccessStatus,
  AuditLogEntry,
  EventExplorerPreset,
  NamedEntity,
  ProjectMember,
  ProjectRole,
  SecretMeta,
  UserAccount,
} from '../types/infratwin';

interface PlatformSecurityModalProps {
  open: boolean;
  projects: NamedEntity[];
  activeProjectId: string;
  onClose: () => void;
  onAuthChanged: () => void;
  onOpenEventExplorer?: (preset: EventExplorerPreset) => void;
}

const SECRET_KIND_LABELS: Record<SecretMeta['kind'], string> = {
  proxmox_token: 'Token Proxmox API',
  rabbitmq_credentials: 'Poświadczenia RabbitMQ',
  ai_api_key: 'Klucz API AI (LLM)',
  generic: 'Ogólny sekret',
};

const ROLE_LABELS: Record<ProjectRole, string> = {
  admin: 'Administrator projektu',
  architect: 'Architekt',
  devops: 'DevOps / SRE',
  security_analyst: 'Analityk bezpieczeństwa',
  auditor: 'Audytor (tylko odczyt + audyt)',
  viewer: 'Obserwator (tylko odczyt)',
};

export function PlatformSecurityModal({
  open,
  projects,
  activeProjectId,
  onClose,
  onAuthChanged,
  onOpenEventExplorer,
}: PlatformSecurityModalProps) {
  const [tab, setTab] = useState<'secrets' | 'audit' | 'access'>('secrets');
  const [status, setStatus] = useState<AccessStatus | null>(null);
  const [secrets, setSecrets] = useState<SecretMeta[]>([]);
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [users, setUsers] = useState<UserAccount[]>([]);
  const [members, setMembers] = useState<ProjectMember[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  // New secret form
  const [secName, setSecName] = useState('');
  const [secKind, setSecKind] = useState<SecretMeta['kind']>('proxmox_token');
  const [secScope, setSecScope] = useState<string>('global');
  const [secDesc, setSecDesc] = useState('');
  const [secValue, setSecValue] = useState('');
  const [rotateTarget, setRotateTarget] = useState<SecretMeta | null>(null);
  const [rotateValue, setRotateValue] = useState('');

  // Audit filter
  const [auditOutcome, setAuditOutcome] = useState<string>('');
  const [auditProjectOnly, setAuditProjectOnly] = useState(false);

  // Auth / RBAC forms
  const [loginUser, setLoginUser] = useState('');
  const [loginPass, setLoginPass] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newDisplay, setNewDisplay] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newGlobalRole, setNewGlobalRole] = useState<'member' | 'admin'>('member');
  const [memberUserId, setMemberUserId] = useState('');
  const [memberRole, setMemberRole] = useState<ProjectRole>('viewer');

  const refreshAll = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const st = await api.getAccessStatus();
      setStatus(st);
      const [secList, logList] = await Promise.all([
        api.listSecrets().catch(() => [] as SecretMeta[]),
        api
          .listAuditLogs({
            project_id: auditProjectOnly && activeProjectId ? activeProjectId : undefined,
            outcome: auditOutcome || undefined,
            limit: 120,
          })
          .catch(() => [] as AuditLogEntry[]),
      ]);
      setSecrets(secList);
      setLogs(logList);

      if (st.actor.is_admin) {
        const uList = await api.listUsers().catch(() => [] as UserAccount[]);
        setUsers(uList);
      } else {
        setUsers([]);
      }
      if (activeProjectId) {
        const mList = await api.listProjectMembers(activeProjectId).catch(() => [] as ProjectMember[]);
        setMembers(mList);
      } else {
        setMembers([]);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [activeProjectId, auditOutcome, auditProjectOnly]);

  useEffect(() => {
    if (open) {
      setSecScope(activeProjectId || 'global');
      void refreshAll();
    }
  }, [open, activeProjectId, refreshAll]);

  if (!open) return null;

  const handleCreateSecret = async () => {
    if (!secName.trim() || !secValue.trim()) return;
    setError('');
    setNotice('');
    try {
      await api.createSecret({
        name: secName.trim(),
        kind: secKind,
        project_id: secScope === 'global' ? null : secScope,
        description: secDesc.trim(),
        value: secValue,
      });
      setSecName('');
      setSecDesc('');
      setSecValue('');
      setNotice('Sekret został zaszyfrowany i zapisany w magazynie (wartość nie będzie już wyświetlana).');
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleRotateSecret = async () => {
    if (!rotateTarget || !rotateValue.trim()) return;
    setError('');
    setNotice('');
    try {
      await api.rotateSecret(rotateTarget.id, rotateValue);
      setRotateTarget(null);
      setRotateValue('');
      setNotice(`Wykonano rotację sekretu „${rotateTarget.name}”.`);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleDeleteSecret = async (sec: SecretMeta) => {
    setError('');
    setNotice('');
    try {
      await api.deleteSecret(sec.id);
      setNotice(`Usunięto sekret „${sec.name}”.`);
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleLogin = async () => {
    if (!loginUser.trim() || !loginPass) return;
    setError('');
    try {
      const res = await api.login(loginUser.trim(), loginPass);
      setStoredSessionToken(res.access_token);
      setLoginPass('');
      setNotice(`Zalogowano jako ${res.user.display_name} (${res.user.username}).`);
      await refreshAll();
      onAuthChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleLogout = async () => {
    setError('');
    try {
      await api.logout();
    } catch {
      // ignore
    }
    setStoredSessionToken(null);
    setNotice('Wylogowano z aktywnej sesji.');
    await refreshAll();
    onAuthChanged();
  };

  const handleCreateUser = async () => {
    if (!newUsername.trim() || !newDisplay.trim() || newPassword.length < 8) return;
    setError('');
    try {
      await api.createUser({
        username: newUsername.trim(),
        display_name: newDisplay.trim(),
        password: newPassword,
        global_role: newGlobalRole,
      });
      setNewUsername('');
      setNewDisplay('');
      setNewPassword('');
      setNotice('Utworzono konto użytkownika.');
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const handleUpsertMember = async () => {
    if (!activeProjectId || !memberUserId) return;
    setError('');
    try {
      await api.upsertProjectMember(activeProjectId, memberUserId, memberRole);
      setNotice('Zapisano rolę użytkownika w projekcie.');
      await refreshAll();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const projectNameById = (id: string | null) => {
    if (!id) return 'Globalny (Admin)';
    return projects.find((p) => p.id === id)?.name ?? id.slice(0, 8);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card modal-xl" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h3>
              <ShieldCheck size={16} /> Bezpieczeństwo platformy - Sekrety, Audyt i Dostęp (SEC-01)
            </h3>
            {status && (
              <small className="muted-text">
                Tryb: <strong>{status.auth_mode === 'single_user' ? 'Lokalny (1 użytkownik, bez logowania)' : 'Zespołowy RBAC'}</strong>
                {' · '}Aktor: <strong>{status.actor.display_name}</strong>
                {' · '}Klucz szyfrujący Vault:{' '}
                <strong className={status.external_master_key_configured ? 'text-ok' : 'text-warn'}>
                  {status.external_master_key_configured ? 'Zewnętrzny (.env)' : 'Lokalny klucz deweloperski'}
                </strong>
              </small>
            )}
          </div>
          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
            <button className="btn-xs" onClick={() => void refreshAll()} disabled={loading}>
              <RefreshCw size={12} /> Odśwież
            </button>
            <button className="icon-btn" onClick={onClose} aria-label="Zamknij">
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="modal-body">
          <div style={{ display: 'flex', gap: 8, borderBottom: '1px solid var(--border)', paddingBottom: 10 }}>
            <button className={tab === 'secrets' ? 'btn-active' : ''} onClick={() => setTab('secrets')}>
              <KeyRound size={14} /> Magazyn sekretów ({secrets.length})
            </button>
            <button className={tab === 'audit' ? 'btn-active' : ''} onClick={() => setTab('audit')}>
              <ClipboardList size={14} /> Dziennik audytu ({logs.length})
            </button>
            <button className={tab === 'access' ? 'btn-active' : ''} onClick={() => setTab('access')}>
              <Users size={14} /> Dostęp i tryb RBAC
            </button>
          </div>

          {error && <div className="inline-error">{error}</div>}
          {notice && <div className="ok-banner">{notice}</div>}

          {tab === 'secrets' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p className="muted-text">
                Sekrety są szyfrowane (Fernet AES+HMAC) i <strong>nigdy nie są zwracane w postaci jawnej</strong> ani
                dołączane do eksportów JSON/YAML/IaC i raportów. Możesz używać ich referencji (<code>secret_id</code>) w
                integracjach Discovery oraz AI.
              </p>

              <div className="report-section" style={{ background: 'var(--bg-elevated)', padding: 12, borderRadius: 8, border: '1px solid var(--border)' }}>
                <h4>
                  <Plus size={14} /> Dodaj nowy sekret
                </h4>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 8, marginTop: 8 }}>
                  <input
                    placeholder="Nazwa (np. proxmox-lab-token)"
                    value={secName}
                    onChange={(e) => setSecName(e.target.value)}
                  />
                  <select value={secKind} onChange={(e) => setSecKind(e.target.value as SecretMeta['kind'])}>
                    {Object.entries(SECRET_KIND_LABELS).map(([k, lbl]) => (
                      <option key={k} value={k}>
                        {lbl}
                      </option>
                    ))}
                  </select>
                  <select value={secScope} onChange={(e) => setSecScope(e.target.value)}>
                    <option value="global">Zakres: Globalny (Admin)</option>
                    {projects.map((p) => (
                      <option key={p.id} value={p.id}>
                        Projekt: {p.name}
                      </option>
                    ))}
                  </select>
                  <input
                    type="password"
                    placeholder="Wartość sekretu / token / klucz API"
                    value={secValue}
                    onChange={(e) => setSecValue(e.target.value)}
                  />
                </div>
                <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                  <input
                    placeholder="Opcjonalny opis (bez podawania sekretu)"
                    value={secDesc}
                    onChange={(e) => setSecDesc(e.target.value)}
                  />
                  <button
                    className="btn-primary"
                    disabled={!secName.trim() || !secValue.trim()}
                    onClick={() => void handleCreateSecret()}
                  >
                    Zaszyfruj i zapisz
                  </button>
                </div>
              </div>

              {rotateTarget && (
                <div className="inline-warn" style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                  <span>
                    Rotacja sekretu <strong>{rotateTarget.name}</strong>:
                  </span>
                  <input
                    type="password"
                    style={{ maxWidth: 320 }}
                    placeholder="Nowa wartość sekretu..."
                    value={rotateValue}
                    onChange={(e) => setRotateValue(e.target.value)}
                  />
                  <button className="btn-primary btn-xs" disabled={!rotateValue.trim()} onClick={() => void handleRotateSecret()}>
                    Zapisz rotację
                  </button>
                  <button className="btn-xs" onClick={() => { setRotateTarget(null); setRotateValue(''); }}>
                    Anuluj
                  </button>
                </div>
              )}

              <table className="data-table">
                <thead>
                  <tr>
                    <th>Nazwa</th>
                    <th>Typ</th>
                    <th>Zakres</th>
                    <th>Odcisk (Fingerprint)</th>
                    <th>ID / Referencja</th>
                    <th>Akcje</th>
                  </tr>
                </thead>
                <tbody>
                  {secrets.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted-text">
                        Brak zapisanych sekretów w magazynie.
                      </td>
                    </tr>
                  ) : (
                    secrets.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <strong>{s.name}</strong>
                          {s.description && <div className="muted-text" style={{ fontSize: 11 }}>{s.description}</div>}
                        </td>
                        <td>{SECRET_KIND_LABELS[s.kind] ?? s.kind}</td>
                        <td>{projectNameById(s.project_id)}</td>
                        <td><code>{s.fingerprint}</code></td>
                        <td>
                          <button
                            className="btn-xs"
                            title="Kopiuj ID sekretu do schowka"
                            onClick={() => {
                              void navigator.clipboard?.writeText(s.id);
                              setNotice(`Skopiowano ID sekretu: ${s.id}`);
                            }}
                          >
                            <Copy size={11} /> {s.id.slice(0, 8)}…
                          </button>
                        </td>
                        <td style={{ display: 'flex', gap: 4 }}>
                          <button className="btn-xs" onClick={() => { setRotateTarget(s); setRotateValue(''); }} title="Rotuj sekret">
                            <RotateCw size={12} /> Rotuj
                          </button>
                          <button className="btn-xs btn-danger" onClick={() => void handleDeleteSecret(s)} title="Usuń sekret">
                            <Trash2 size={12} />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'audit' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <select
                  style={{ width: 180 }}
                  value={auditOutcome}
                  onChange={(e) => setAuditOutcome(e.target.value)}
                >
                  <option value="">Wszystkie rezultaty</option>
                  <option value="allowed">Dozwolone (allowed)</option>
                  <option value="denied">Odmowy (denied)</option>
                </select>
                {activeProjectId && (
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                    <input
                      type="checkbox"
                      style={{ width: 'auto' }}
                      checked={auditProjectOnly}
                      onChange={(e) => setAuditProjectOnly(e.target.checked)}
                    />
                    Tylko bieżący projekt
                  </label>
                )}
                {onOpenEventExplorer && (
                  <button
                    type="button"
                    className="btn-xs btn-primary"
                    style={{ marginLeft: 'auto' }}
                    onClick={() => {
                      onOpenEventExplorer({
                        tab: 'audit',
                        projectId: auditProjectOnly && activeProjectId ? activeProjectId : '',
                        nonce: Date.now(),
                      });
                      onClose();
                    }}
                  >
                    Otwórz pełny Event Explorer
                  </button>
                )}
              </div>

              <table className="data-table">
                <thead>
                  <tr>
                    <th>Czas</th>
                    <th>Aktor</th>
                    <th>Akcja</th>
                    <th>Zasób</th>
                    <th>Rew.</th>
                    <th>Wynik</th>
                    <th>Szczegóły</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="muted-text">
                        Brak wpisów w dzienniku audytu dla wybranych filtrów.
                      </td>
                    </tr>
                  ) : (
                    logs.map((entry) => (
                      <tr key={entry.id}>
                        <td style={{ whiteSpace: 'nowrap', fontSize: 11 }}>
                          {new Date(entry.timestamp).toLocaleString('pl-PL')}
                        </td>
                        <td>
                          <strong>{entry.actor_name}</strong>{' '}
                          <small className="muted-text">({entry.actor_role})</small>
                        </td>
                        <td><code>{entry.action}</code></td>
                        <td>
                          {entry.resource_type}
                          {entry.resource_id ? ` · ${entry.resource_id.slice(0, 8)}` : ''}
                        </td>
                        <td>{entry.revision ?? '-'}</td>
                        <td>
                          <span className={entry.outcome === 'denied' ? 'text-crit' : 'text-ok'}>
                            {entry.outcome}
                          </span>
                        </td>
                        <td style={{ fontSize: 11, maxWidth: 260, overflowWrap: 'anywhere' }}>
                          <code>{JSON.stringify(entry.details)}</code>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'access' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="kpi-grid">
                <div className="kpi-card">
                  <span>Tryb autoryzacji</span>
                  <strong>{status?.auth_mode === 'rbac' ? 'Multi-User RBAC' : 'Single-User (Lokalny)'}</strong>
                  <small>Ustawiane w .env: INFRATWIN_AUTH_MODE</small>
                </div>
                <div className="kpi-card">
                  <span>Aktywny użytkownik</span>
                  <strong>{status?.actor.display_name ?? '-'}</strong>
                  <small>Rola globalna: {status?.actor.global_role ?? '-'}</small>
                </div>
                <div className="kpi-card">
                  <span>Konta użytkowników</span>
                  <strong>{status?.user_count ?? 0}</strong>
                  <small>Hasła skrótowane PBKDF2-SHA256</small>
                </div>
              </div>

              <div className="two-col-grid">
                <section className="report-section" style={{ background: 'var(--bg-elevated)', padding: 12, borderRadius: 8, border: '1px solid var(--border)' }}>
                  <h4>
                    <LogIn size={14} /> Logowanie / Przełączenie konta
                  </h4>
                  <p className="muted-text" style={{ marginBottom: 8 }}>
                    W domyślnym trybie lokalnym logowanie nie jest wymagane. Jeśli włączysz{' '}
                    <code>INFRATWIN_AUTH_MODE=rbac</code> (lub chcesz przetestować rolę innego użytkownika), zaloguj się tutaj.
                  </p>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <input placeholder="Nazwa użytkownika" value={loginUser} onChange={(e) => setLoginUser(e.target.value)} />
                    <input type="password" placeholder="Hasło" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} />
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button className="btn-primary" disabled={!loginUser.trim() || !loginPass} onClick={() => void handleLogin()}>
                        <LogIn size={13} /> Zaloguj
                      </button>
                      <button onClick={() => void handleLogout()}>
                        <LogOut size={13} /> Wyloguj
                      </button>
                    </div>
                  </div>
                </section>

                {status?.actor.is_admin && (
                  <section className="report-section" style={{ background: 'var(--bg-elevated)', padding: 12, borderRadius: 8, border: '1px solid var(--border)' }}>
                    <h4>
                      <UserPlus size={14} /> Utwórz konto użytkownika (opcjonalnie dla zespołu)
                    </h4>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8 }}>
                      <input placeholder="Login (min. 3 znaki)" value={newUsername} onChange={(e) => setNewUsername(e.target.value)} />
                      <input placeholder="Nazwa wyświetlana" value={newDisplay} onChange={(e) => setNewDisplay(e.target.value)} />
                      <input type="password" placeholder="Hasło (min. 8 znaków)" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} />
                      <select value={newGlobalRole} onChange={(e) => setNewGlobalRole(e.target.value as 'member' | 'admin')}>
                        <option value="member">Użytkownik projektowy (role per projekt)</option>
                        <option value="admin">Globalny Administrator</option>
                      </select>
                      <button
                        className="btn-primary"
                        disabled={!newUsername.trim() || !newDisplay.trim() || newPassword.length < 8}
                        onClick={() => void handleCreateUser()}
                      >
                        Utwórz konto
                      </button>
                    </div>
                  </section>
                )}
              </div>

              {status?.actor.is_admin && activeProjectId && (
                <section className="report-section">
                  <h4>Uprawnienia RBAC dla bieżącego projektu ({projectNameById(activeProjectId)})</h4>
                  <div style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
                    <select style={{ flex: 1, minWidth: 180 }} value={memberUserId} onChange={(e) => setMemberUserId(e.target.value)}>
                      <option value="">Wybierz użytkownika...</option>
                      {users.map((u) => (
                        <option key={u.id} value={u.id}>
                          {u.display_name} ({u.username})
                        </option>
                      ))}
                    </select>
                    <select style={{ flex: 1, minWidth: 200 }} value={memberRole} onChange={(e) => setMemberRole(e.target.value as ProjectRole)}>
                      {Object.entries(ROLE_LABELS).map(([r, lbl]) => (
                        <option key={r} value={r}>
                          {lbl}
                        </option>
                      ))}
                    </select>
                    <button className="btn-primary" disabled={!memberUserId} onClick={() => void handleUpsertMember()}>
                      Przypisz rolę
                    </button>
                  </div>
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Użytkownik</th>
                        <th>Rola w projekcie</th>
                        <th>Akcja</th>
                      </tr>
                    </thead>
                    <tbody>
                      {members.length === 0 ? (
                        <tr>
                          <td colSpan={3} className="muted-text">
                            Brak przypisanych dodatkowych użytkowników (dostęp mają tylko administratorzy).
                          </td>
                        </tr>
                      ) : (
                        members.map((m) => (
                          <tr key={m.user_id}>
                            <td>{m.display_name} ({m.username})</td>
                            <td><code>{m.role}</code></td>
                            <td>
                              <button
                                className="btn-xs btn-danger"
                                onClick={async () => {
                                  await api.removeProjectMember(activeProjectId, m.user_id);
                                  await refreshAll();
                                }}
                              >
                                Odbierz dostęp
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </section>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
