import React, { useState } from 'react';
import { KeyRound, RefreshCw } from 'lucide-react';
import { api, readiness, ReadinessCheck, Service, serviceLabels, Session, SettingsView } from '../api';
import { AdminTwoFactorPanel } from './AdminTwoFactor';
import { defaultPasswordPolicy, Empty, ErrorBanner, Field, formatDate, formatRelative, invalidate, Panel, PasswordRules, passwordRules, SkeletonRows, useFeedback, useResource } from '../ui';

const checkOrder: Record<ReadinessCheck['status'], number> = { error: 0, ok: 1, skipped: 2 };

export function AdminCredentialsForm({ session, onChanged, setup }: { session: Session; onChanged: (user: string) => void; setup?: boolean }) {
  const { run } = useFeedback();
  const [username, setUsername] = useState(session.user || 'admin');
  const [code, setCode] = useState('');
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirmNext, setConfirmNext] = useState('');
  const [revoke, setRevoke] = useState(true);
  const mismatch = confirmNext !== '' && next !== confirmNext;
  const rules = passwordRules(session.password_policy ?? defaultPasswordPolicy, username, next);
  const valid = rules.every((rule) => rule.met) && next === confirmNext && username.trim() !== '';

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!valid) return;
    const ok = await run(async () => {
      const result = setup
        ? await api<{ user: string }>('/api/setup', 'POST', { code, username, password: next })
        : await api<{ user: string }>('/api/admin/credentials', 'POST', { username, current_password: current, new_password: next, keep_app_passwords: !revoke });
      onChanged(result.user);
      // Its list of app passwords.
      invalidate('admin-two-factor');
    }, setup ? 'Admin account created' : 'Admin credentials updated');
    if (ok) {
      setCurrent('');
      setNext('');
      setConfirmNext('');
    }
  }

  return (
    <form className="formStack padded" onSubmit={submit}>
      {setup && (
        <Field label="Setup code" hint={<>Run <code>rmail_ctl setup-code</code> on the server, or look for <code>setup_code</code> in the <code>rmail_web</code> log.</>}>
          <input value={code} onChange={(event) => setCode(event.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="xxxx-xxxx-xxxx-xxxx" autoFocus required />
        </Field>
      )}
      <Field label="Username"><input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required /></Field>
      {!setup && <Field label="Current password"><input type="password" value={current} onChange={(event) => setCurrent(event.target.value)} autoComplete="current-password" required /></Field>}
      <Field label="New password" hint={setup ? undefined : 'Changing it signs out other admin sessions. The policy is set under Settings → Authentication.'}>
        <input type="password" value={next} onChange={(event) => setNext(event.target.value)} autoComplete="new-password" required />
      </Field>
      {next !== '' && <PasswordRules rules={rules} />}
      <Field label="Repeat new password" hint={mismatch ? <span className="errorText">Passwords do not match</span> : undefined}><input type="password" value={confirmNext} onChange={(event) => setConfirmNext(event.target.value)} autoComplete="new-password" required /></Field>
      {!setup && next !== '' && (
        <Field label="App passwords" hint={revoke ? 'Scripts and Prometheus that sign in with an app password need a new one. Keep this on if someone else may have got in.' : 'App passwords for scripts and Prometheus go on working, including any that someone else made.'}>
          <label className="checkLabel"><input type="checkbox" checked={revoke} onChange={(event) => setRevoke(event.target.checked)} /> Remove app passwords</label>
        </Field>
      )}
      <button className="button primary" disabled={!valid}><KeyRound size={16} />{setup ? 'Create admin account' : 'Update credentials'}</button>
    </form>
  );
}

function ServicePill({ service }: { service: Service }) {
  const seen = service.last_seen ? `Last seen ${formatRelative(service.last_seen)}` : null;
  switch (service.status) {
    case 'running': return <span className="pill ok">Running</span>;
    case 'stopped': return <><span className={`pill ${service.importance === 'required' ? 'error' : service.importance === 'optional' ? 'warn' : ''}`}>Stopped</span>{seen && <small title={formatDate(service.last_seen!)}>{seen}</small>}</>;
    case 'unknown': return <><span className="pill warn">Not reporting</span><small>Stopped, or not restarted since an update</small></>;
    default: return <span className="pill">Never started</span>;
  }
}

export function SystemPage({ session, onSessionChange }: { session: Session; onSessionChange: (session: Session) => void }) {
  const ready = useResource(readiness, [], 60000);
  const settings = useResource(() => api<SettingsView>('/api/settings'), [], 30000, 'settings');
  const services = useResource(() => api<Service[]>('/api/services'), [], 30000, 'services');
  const starts = new Map((settings.data?.services || []).map((start) => [start.service, start]));
  const checks = Object.entries(ready.data?.checks || {}).sort(([a, x], [b, y]) => checkOrder[x.status] - checkOrder[y.status] || a.localeCompare(b));
  const failing = checks.filter(([, check]) => check.status === 'error').length;

  return (
    <div className="systemPage">
      <div className="systemHero">
        <div>
          <span className={`statusDot ${!ready.data ? 'off' : ready.data.ready ? 'ok' : 'error'}`} />
          <strong>{ready.data ? (ready.data.ready ? 'All required dependencies ready' : `${failing || 'A'} readiness check${failing === 1 ? '' : 's'} failing`) : 'Checking…'}</strong>
          <p>Readiness is evaluated by the admin daemon against live storage, network and security settings.</p>
        </div>
        <button className="button" onClick={() => ready.reload()} disabled={ready.loading}><RefreshCw size={16} className={ready.loading ? 'spin' : ''} />Run checks</button>
      </div>

      <section className="grid systemDetails">
        <Panel title="Readiness checks" subtitle={ready.data ? `${checks.filter(([, check]) => check.status === 'ok').length} of ${checks.length} operational` : undefined}>
          <ErrorBanner error={ready.error} />
          <div className="checkList">
            {checks.map(([name, check]) => (
              <div className={`checkRow ${check.status}`} key={name}>
                <span className={`statusDot ${check.status}`} />
                <div>
                  <strong>{name.replaceAll('_', ' ')}</strong>
                  {check.status === 'error' && <p className="errorText">{check.error || 'The readiness probe reported a failure.'}</p>}
                  {check.status === 'skipped' && <p>Optional; not configured.</p>}
                </div>
                <span className={`statusBadge ${check.status}`}>{check.status === 'ok' ? 'ok' : check.status === 'skipped' ? 'off' : 'failing'}</span>
              </div>
            ))}
            {!ready.data && !ready.error && <Empty>Running checks…</Empty>}
          </div>
        </Panel>
        <Panel title="Admin account" subtitle={session.user ? `Signed in as ${session.user}` : undefined}>
          <AdminCredentialsForm session={session} onChanged={(user) => onSessionChange({ ...session, user, authenticated: true, setup_required: false })} />
        </Panel>
        <AdminTwoFactorPanel />
      </section>

      <Panel title="Services" subtitle="Each service reports three times a minute; one that stops reporting shows as stopped after a minute and a half">
        <ErrorBanner error={services.error || settings.error} />
        <div className="tableScroll">
          <table>
            <thead><tr><th>Service</th><th>Status</th><th>Started</th><th>Process</th><th>Settings</th></tr></thead>
            <tbody>
              {!services.data && !services.error && <SkeletonRows rows={5} cols={5} />}
              {(services.data || []).map((service) => {
                const start = starts.get(service.service);
                return (
                  <tr key={service.service}>
                    <td><strong>{serviceLabels[service.service] || service.service}</strong><small><code>{service.service}</code>{service.importance === 'optional' ? ' · optional' : ''}</small></td>
                    <td className="nowrap"><ServicePill service={service} /></td>
                    <td className="nowrap" title={service.started_at ? formatDate(service.started_at) : undefined}>{formatRelative(service.started_at)}</td>
                    <td className="nowrap">{service.pid && service.status !== 'never_started' ? `pid ${service.pid}` : '—'}{service.host ? <span className="muted"> · {service.host}</span> : null}</td>
                    <td>{!start ? <span className="muted">—</span> : start.restart_required
                      ? <span className="pill warn" title={start.pending_changes.join(', ')}>Restart needed</span>
                      : <span className="pill ok">Current · rev {start.settings_revision}</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="Operator endpoints">
        <div className="endpointList">
          <div><code>/healthz</code><span>Process liveness (no authentication)</span></div>
          <div><code>/readyz</code><span>Dependency readiness (no authentication)</span></div>
          <div><code>/metrics</code><span>Prometheus telemetry (Basic authentication; an app password with two-factor sign-in on)</span></div>
          <div><code>/api/*</code><span>JSON API; state changes need the <code>X-Rmail-Admin: 1</code> header</span></div>
        </div>
      </Panel>
    </div>
  );
}
