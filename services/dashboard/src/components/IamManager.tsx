import React, { useEffect, useState } from 'react';
import {
  addIamTempGrant,
  createIamKey,
  createIamUser,
  deleteIamUser,
  getIamScopes,
  getIamUsers,
  revokeIamKey,
  revokeIamTempGrant,
  updateIamUser,
} from '../api/client';
import { IAMScopesResponse, IAMUserRecord } from '../types';
import { Key, RefreshCw, Shield, XCircle } from './Icons';

export const IamManager: React.FC = () => {
  const [users, setUsers] = useState<IAMUserRecord[]>([]);
  const [staticUsers, setStaticUsers] = useState<IAMUserRecord[]>([]);
  const [scopesInfo, setScopesInfo] = useState<IAMScopesResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; isError: boolean } | null>(null);
  const [mintedKeyBanner, setMintedKeyBanner] = useState<{ username: string; apiKey: string; label: string } | null>(null);

  // Create user form
  const [newUsername, setNewUsername] = useState('');
  const [newDisplayName, setNewDisplayName] = useState('');
  const [newRole, setNewRole] = useState<'viewer' | 'operator' | 'admin'>('viewer');
  const [newTelegramId, setNewTelegramId] = useState('');
  const [newIssueKey, setNewIssueKey] = useState(true);

  // Per-user temporary TTL grant inputs
  const [grantScopeMap, setGrantScopeMap] = useState<Record<string, string>>({});
  const [grantTtlMap, setGrantTtlMap] = useState<Record<string, number>>({});
  const [grantReasonMap, setGrantReasonMap] = useState<Record<string, string>>({});
  const [expandedUserId, setExpandedUserId] = useState<string | null>(null);

  const showNotice = (text: string, isError = false) => {
    setNotice({ text, isError });
    setTimeout(() => setNotice(null), 5000);
  };

  const loadData = async () => {
    setLoading(true);
    try {
      const [scopesRes, usersRes] = await Promise.all([getIamScopes(), getIamUsers()]);
      setScopesInfo(scopesRes);
      setUsers(usersRes.users || []);
      setStaticUsers(usersRes.static_users || []);
    } catch (err: any) {
      showNotice(err.message || 'Failed to load IAM state', true);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim()) return;
    setBusyId('create');
    try {
      const res = await createIamUser({
        username: newUsername.trim(),
        display_name: newDisplayName.trim() || newUsername.trim(),
        role: newRole,
        telegram_user_id: newTelegramId.trim() || null,
        issue_key: newIssueKey,
        key_label: 'initial',
      });
      if (res.api_key) {
        setMintedKeyBanner({
          username: res.user.username,
          apiKey: res.api_key,
          label: res.key?.label || 'initial',
        });
      }
      setNewUsername('');
      setNewDisplayName('');
      setNewTelegramId('');
      showNotice(`Created user '${res.user.username}' (${res.user.role}).`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to create user', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (user: IAMUserRecord) => {
    setBusyId(user.id);
    try {
      await updateIamUser(user.id, { enabled: !user.enabled });
      showNotice(`${user.enabled ? 'Disabled' : 'Enabled'} user '${user.username}'.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to update user', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleRoleChange = async (user: IAMUserRecord, role: 'admin' | 'operator' | 'viewer') => {
    setBusyId(user.id);
    try {
      await updateIamUser(user.id, { role });
      showNotice(`Updated '${user.username}' role to ${role}.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to change role', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleScopeOverride = async (user: IAMUserRecord, scope: string, kind: 'extra' | 'revoke') => {
    setBusyId(user.id);
    try {
      const nextExtra = new Set(user.extra_scopes || []);
      const nextRevoked = new Set(user.revoked_scopes || []);
      if (kind === 'extra') {
        if (nextExtra.has(scope)) {
          nextExtra.delete(scope);
        } else {
          nextExtra.add(scope);
          nextRevoked.delete(scope);
        }
      } else {
        if (nextRevoked.has(scope)) {
          nextRevoked.delete(scope);
        } else {
          nextRevoked.add(scope);
          nextExtra.delete(scope);
        }
      }
      await updateIamUser(user.id, {
        extra_scopes: Array.from(nextExtra),
        revoked_scopes: Array.from(nextRevoked),
      });
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to update permission override', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleAddTempGrant = async (user: IAMUserRecord) => {
    const scope = grantScopeMap[user.id] || scopesInfo?.scopes?.[0] || 'incidents:demo';
    const ttlMinutes = Number(grantTtlMap[user.id] || 60);
    const reason = grantReasonMap[user.id] || '';
    setBusyId(user.id);
    try {
      await addIamTempGrant(user.id, { scope, ttl_minutes: ttlMinutes, reason });
      showNotice(`Granted temporary '${scope}' to '${user.username}' for ${ttlMinutes}m.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to add temporary grant', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeTempGrant = async (user: IAMUserRecord, scope: string) => {
    setBusyId(user.id);
    try {
      await revokeIamTempGrant(user.id, scope);
      showNotice(`Revoked temporary '${scope}' from '${user.username}'.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to revoke temporary grant', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleCreateKey = async (user: IAMUserRecord) => {
    setBusyId(user.id);
    try {
      const label = `rotated-${new Date().toISOString().slice(0, 10)}`;
      const res = await createIamKey(user.id, label);
      setMintedKeyBanner({
        username: user.username,
        apiKey: res.api_key,
        label: res.key.label,
      });
      showNotice(`Issued new API key '${res.key.key_id}' for '${user.username}'.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to create API key', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleRevokeKey = async (user: IAMUserRecord, keyId: string) => {
    setBusyId(user.id);
    try {
      await revokeIamKey(user.id, keyId);
      showNotice(`Revoked key '${keyId}' for '${user.username}'.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to revoke key', true);
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteUser = async (user: IAMUserRecord) => {
    setBusyId(user.id);
    try {
      await deleteIamUser(user.id);
      showNotice(`Deleted runtime user '${user.username}' and revoked all keys.`);
      await loadData();
    } catch (err: any) {
      showNotice(err.message || 'Failed to delete user', true);
    } finally {
      setBusyId(null);
    }
  };

  const grantableScopes = scopesInfo?.scopes || [];

  return (
    <div style={{ padding: '0 24px 32px 24px' }}>
      <div className="glass-panel" style={{ padding: '24px', borderRadius: '14px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '18px' }}>
          <div>
            <h2 style={{ fontSize: '1.2rem', fontWeight: 800, color: '#f8fafc', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Shield size={18} color="#38bdf8" />
              <span>Users, API Keys &amp; JIT Permissions (Runtime IAM)</span>
            </h2>
            <p style={{ fontSize: '0.8rem', color: '#94a3b8', marginTop: '4px' }}>
              Create or revoke users, issue SHA-256 hashed API keys, and grant permanent or TTL-bound scopes with zero restarts.
            </p>
          </div>
          <button onClick={loadData} className="btn btn-sm btn-secondary" disabled={loading}>
            <RefreshCw size={14} />
            <span>Refresh</span>
          </button>
        </div>

        {notice && (
          <div
            style={{
              marginBottom: '16px',
              padding: '10px 14px',
              borderRadius: '8px',
              fontSize: '0.82rem',
              backgroundColor: notice.isError ? 'rgba(244, 63, 94, 0.14)' : 'rgba(16, 185, 129, 0.14)',
              border: notice.isError ? '1px solid rgba(244, 63, 94, 0.35)' : '1px solid rgba(16, 185, 129, 0.35)',
              color: notice.isError ? '#fda4af' : '#6ee7b7',
            }}
          >
            {notice.text}
          </div>
        )}

        {mintedKeyBanner && (
          <div
            style={{
              marginBottom: '18px',
              padding: '14px 16px',
              borderRadius: '10px',
              backgroundColor: 'rgba(245, 158, 11, 0.12)',
              border: '1px solid rgba(245, 158, 11, 0.45)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
              <strong style={{ color: '#fde68a', fontSize: '0.85rem' }}>
                One-Time API Key for {mintedKeyBanner.username} ({mintedKeyBanner.label})
              </strong>
              <button onClick={() => setMintedKeyBanner(null)} className="btn btn-sm btn-ghost">
                Dismiss
              </button>
            </div>
            <p style={{ fontSize: '0.75rem', color: '#cbd5e1', marginBottom: '8px' }}>
              Copy this key now. Only its SHA-256 hash is stored in the durable database and it cannot be displayed again.
            </p>
            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <code
                className="mono"
                style={{
                  flex: 1,
                  padding: '8px 10px',
                  borderRadius: '6px',
                  backgroundColor: 'rgba(7, 9, 14, 0.85)',
                  color: '#38bdf8',
                  fontSize: '0.8rem',
                  wordBreak: 'break-all',
                }}
              >
                {mintedKeyBanner.apiKey}
              </code>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => navigator.clipboard?.writeText(mintedKeyBanner.apiKey)}
              >
                Copy Key
              </button>
            </div>
          </div>
        )}

        {/* Create Runtime User */}
        <form
          onSubmit={handleCreateUser}
          className="glass-card"
          style={{ padding: '16px', marginBottom: '20px', borderRadius: '10px' }}
        >
          <h3 style={{ fontSize: '0.9rem', fontWeight: 700, color: '#38bdf8', marginBottom: '12px' }}>
            Add Runtime User
          </h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '10px', alignItems: 'end' }}>
            <div>
              <label style={{ display: 'block', fontSize: '0.72rem', color: '#94a3b8', marginBottom: '4px' }}>Username *</label>
              <input
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder="e.g. alice"
                required
                style={{ width: '100%', padding: '7px 10px', borderRadius: '6px', backgroundColor: 'rgba(15, 23, 42, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.8rem' }}
              />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.72rem', color: '#94a3b8', marginBottom: '4px' }}>Display Name</label>
              <input
                value={newDisplayName}
                onChange={(e) => setNewDisplayName(e.target.value)}
                placeholder="Alice On-Call"
                style={{ width: '100%', padding: '7px 10px', borderRadius: '6px', backgroundColor: 'rgba(15, 23, 42, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.8rem' }}
              />
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.72rem', color: '#94a3b8', marginBottom: '4px' }}>Base Role</label>
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as 'viewer' | 'operator' | 'admin')}
                style={{ width: '100%', padding: '7px 10px', borderRadius: '6px', backgroundColor: 'rgba(15, 23, 42, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.8rem' }}
              >
                <option value="viewer">Viewer</option>
                <option value="operator">Operator</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '0.72rem', color: '#94a3b8', marginBottom: '4px' }}>Telegram User ID (optional)</label>
              <input
                value={newTelegramId}
                onChange={(e) => setNewTelegramId(e.target.value)}
                placeholder="e.g. 123456789"
                style={{ width: '100%', padding: '7px 10px', borderRadius: '6px', backgroundColor: 'rgba(15, 23, 42, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.8rem' }}
              />
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', paddingBottom: '4px' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '0.78rem', color: '#cbd5e1', cursor: 'pointer' }}>
                <input type="checkbox" checked={newIssueKey} onChange={(e) => setNewIssueKey(e.target.checked)} />
                <span>Issue API Key</span>
              </label>
              <button type="submit" className="btn btn-sm btn-primary" disabled={busyId === 'create' || !newUsername.trim()}>
                {busyId === 'create' ? 'Creating...' : 'Create User'}
              </button>
            </div>
          </div>
        </form>

        {/* Runtime Users List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', marginBottom: '24px' }}>
          <h3 style={{ fontSize: '0.92rem', fontWeight: 700, color: '#f8fafc' }}>
            Runtime Users ({users.length})
          </h3>
          {users.length === 0 ? (
            <div className="glass-card" style={{ padding: '18px', color: '#94a3b8', fontSize: '0.82rem' }}>
              No runtime users created yet. Static bootstrap accounts from identities.yaml remain active.
            </div>
          ) : (
            users.map((user) => {
              const isExpanded = expandedUserId === user.id;
              const defaultScopes = new Set(scopesInfo?.role_defaults?.[user.role] || []);
              return (
                <div key={user.id} className="glass-card" style={{ padding: '16px', borderRadius: '10px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '10px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                      <strong className="mono" style={{ fontSize: '0.95rem', color: '#f8fafc' }}>{user.username}</strong>
                      <span className="badge badge-state">{user.display_name}</span>
                      <span className={`badge ${user.enabled ? 'badge-state-resolved' : 'badge-state-escalated'}`}>
                        {user.enabled ? 'ACTIVE' : 'DISABLED'}
                      </span>
                      {user.telegram_user_id && (
                        <span className="mono" style={{ fontSize: '0.72rem', color: '#7dd3fc' }}>TG: {user.telegram_user_id}</span>
                      )}
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
                      <select
                        value={user.role}
                        onChange={(e) => handleRoleChange(user, e.target.value as 'admin' | 'operator' | 'viewer')}
                        disabled={busyId === user.id}
                        style={{ padding: '4px 8px', borderRadius: '6px', backgroundColor: 'rgba(15, 23, 42, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.76rem' }}
                      >
                        <option value="viewer">viewer</option>
                        <option value="operator">operator</option>
                        <option value="admin">admin</option>
                      </select>
                      <button
                        type="button"
                        onClick={() => handleCreateKey(user)}
                        className="btn btn-sm btn-secondary"
                        disabled={busyId === user.id}
                      >
                        <Key size={13} />
                        <span>New Key</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => handleToggleEnabled(user)}
                        className={`btn btn-sm ${user.enabled ? 'btn-warning' : 'btn-success'}`}
                        disabled={busyId === user.id}
                      >
                        {user.enabled ? 'Disable' : 'Enable'}
                      </button>
                      <button
                        type="button"
                        onClick={() => setExpandedUserId(isExpanded ? null : user.id)}
                        className="btn btn-sm btn-ghost"
                      >
                        {isExpanded ? 'Hide Scopes & Keys' : 'Manage Scopes & Keys'}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDeleteUser(user)}
                        className="btn btn-sm btn-danger"
                        disabled={busyId === user.id}
                        title="Delete user and revoke all keys"
                      >
                        <XCircle size={13} />
                        <span>Delete</span>
                      </button>
                    </div>
                  </div>

                  {/* Effective scopes preview */}
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', marginTop: '10px' }}>
                    {(user.effective_scopes || []).map((s) => (
                      <span
                        key={s}
                        className="mono"
                        style={{
                          fontSize: '0.68rem',
                          padding: '2px 6px',
                          borderRadius: '4px',
                          backgroundColor: 'rgba(56, 189, 248, 0.12)',
                          color: '#bae6fd',
                        }}
                      >
                        {s}
                      </span>
                    ))}
                  </div>

                  {/* Active Temporary TTL Grants */}
                  {user.temp_grants && user.temp_grants.length > 0 && (
                    <div style={{ marginTop: '10px', display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                      {user.temp_grants.map((tg) => (
                        <div
                          key={tg.scope}
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: '6px',
                            padding: '3px 8px',
                            borderRadius: '6px',
                            backgroundColor: 'rgba(245, 158, 11, 0.15)',
                            border: '1px solid rgba(245, 158, 11, 0.4)',
                            fontSize: '0.72rem',
                            color: '#fde68a',
                          }}
                        >
                          <span className="mono">{tg.scope}</span>
                          <span>until {new Date(tg.expires_at).toLocaleString()}</span>
                          <button
                            type="button"
                            onClick={() => handleRevokeTempGrant(user, tg.scope)}
                            style={{ background: 'none', border: 'none', color: '#fda4af', cursor: 'pointer', fontWeight: 700 }}
                            title="Revoke JIT grant"
                          >
                            ✕
                          </button>
                        </div>
                      ))}
                    </div>
                  )}

                  {isExpanded && (
                    <div style={{ marginTop: '14px', paddingTop: '14px', borderTop: '1px solid var(--border-subtle)', display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '14px' }}>
                      {/* Grant Temporary TTL Access */}
                      <div style={{ padding: '12px', borderRadius: '8px', backgroundColor: 'rgba(15, 23, 42, 0.55)' }}>
                        <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#fde68a', marginBottom: '8px' }}>
                          Grant Temporary Scope (JIT TTL)
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                          <select
                            value={grantScopeMap[user.id] || grantableScopes[0] || 'incidents:demo'}
                            onChange={(e) => setGrantScopeMap({ ...grantScopeMap, [user.id]: e.target.value })}
                            style={{ padding: '6px 8px', borderRadius: '6px', backgroundColor: 'rgba(7, 9, 14, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.78rem' }}
                          >
                            {grantableScopes.map((sc) => (
                              <option key={sc} value={sc}>{sc}</option>
                            ))}
                          </select>
                          <div style={{ display: 'flex', gap: '6px' }}>
                            <select
                              value={grantTtlMap[user.id] || 60}
                              onChange={(e) => setGrantTtlMap({ ...grantTtlMap, [user.id]: Number(e.target.value) })}
                              style={{ padding: '6px 8px', borderRadius: '6px', backgroundColor: 'rgba(7, 9, 14, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.78rem' }}
                            >
                              <option value={15}>15 minutes</option>
                              <option value={60}>1 hour</option>
                              <option value={240}>4 hours</option>
                              <option value={1440}>24 hours</option>
                            </select>
                            <input
                              value={grantReasonMap[user.id] || ''}
                              onChange={(e) => setGrantReasonMap({ ...grantReasonMap, [user.id]: e.target.value })}
                              placeholder="Reason (optional)"
                              style={{ flex: 1, padding: '6px 8px', borderRadius: '6px', backgroundColor: 'rgba(7, 9, 14, 0.8)', border: '1px solid var(--border-medium)', color: '#fff', fontSize: '0.78rem' }}
                            />
                          </div>
                          <button
                            type="button"
                            onClick={() => handleAddTempGrant(user)}
                            className="btn btn-sm btn-primary"
                            disabled={busyId === user.id}
                          >
                            Grant Temporary Access
                          </button>
                        </div>
                      </div>

                      {/* Permanent Overrides */}
                      <div style={{ padding: '12px', borderRadius: '8px', backgroundColor: 'rgba(15, 23, 42, 0.55)' }}>
                        <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#38bdf8', marginBottom: '8px' }}>
                          Permanent Scope Overrides
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '6px' }}>
                          {grantableScopes.map((sc) => {
                            const inRole = defaultScopes.has(sc) || defaultScopes.has('*');
                            const isExtra = (user.extra_scopes || []).includes(sc);
                            const isRevoked = (user.revoked_scopes || []).includes(sc);
                            return (
                              <button
                                key={sc}
                                type="button"
                                disabled={busyId === user.id}
                                onClick={() => handleToggleScopeOverride(user, sc, inRole ? 'revoke' : 'extra')}
                                className="btn btn-sm btn-ghost"
                                title={
                                  isRevoked
                                    ? 'Revoked from role default (click to restore)'
                                    : isExtra
                                      ? 'Granted permanently above role (click to remove)'
                                      : inRole
                                        ? 'Included in role (click to revoke)'
                                        : 'Not in role (click to grant permanently)'
                                }
                                style={{
                                  fontSize: '0.68rem',
                                  padding: '3px 7px',
                                  border: `1px solid ${
                                    isRevoked
                                      ? 'rgba(244, 63, 94, 0.5)'
                                      : isExtra
                                        ? 'rgba(16, 185, 129, 0.5)'
                                        : 'var(--border-subtle)'
                                  }`,
                                  color: isRevoked ? '#fda4af' : isExtra ? '#6ee7b7' : inRole ? '#e2e8f0' : '#64748b',
                                  textDecoration: isRevoked ? 'line-through' : 'none',
                                }}
                              >
                                {isExtra ? '+ ' : isRevoked ? '- ' : ''}{sc}
                              </button>
                            );
                          })}
                        </div>
                      </div>

                      {/* API Keys */}
                      <div style={{ padding: '12px', borderRadius: '8px', backgroundColor: 'rgba(15, 23, 42, 0.55)' }}>
                        <div style={{ fontSize: '0.76rem', fontWeight: 700, color: '#cbd5e1', marginBottom: '8px' }}>
                          API Keys ({user.keys?.length || 0})
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                          {(user.keys || []).map((k) => (
                            <div key={k.key_id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.74rem' }}>
                              <div>
                                <span className="mono" style={{ color: k.revoked ? '#64748b' : '#f8fafc', textDecoration: k.revoked ? 'line-through' : 'none' }}>
                                  {k.key_id}
                                </span>{' '}
                                <span style={{ color: '#94a3b8' }}>({k.label})</span>
                              </div>
                              {!k.revoked ? (
                                <button
                                  type="button"
                                  onClick={() => handleRevokeKey(user, k.key_id)}
                                  className="btn btn-sm btn-danger"
                                  style={{ padding: '2px 7px', fontSize: '0.68rem' }}
                                >
                                  Revoke
                                </button>
                              ) : (
                                <span className="badge badge-state">REVOKED</span>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        {/* Static Bootstrap Identities */}
        <div>
          <h3 style={{ fontSize: '0.9rem', fontWeight: 700, color: '#94a3b8', marginBottom: '8px' }}>
            Static Bootstrap Identities (config/identities.yaml — break-glass / read-only)
          </h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(260px, 1fr))', gap: '10px' }}>
            {staticUsers.map((op) => (
              <div key={op.id} className="glass-card" style={{ padding: '10px 12px', fontSize: '0.76rem' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong className="mono" style={{ color: '#f8fafc' }}>{op.username}</strong>
                  <span className="badge badge-state">{op.role.toUpperCase()} • STATIC</span>
                </div>
                <div style={{ color: '#94a3b8', marginTop: '4px', fontSize: '0.7rem' }}>
                  Env: <code className="mono">{op.api_key_env || 'legacy'}</code>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
