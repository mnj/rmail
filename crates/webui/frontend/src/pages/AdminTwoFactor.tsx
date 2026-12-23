import React, { useState } from 'react';
import { KeyRound, ShieldCheck, Trash2 } from 'lucide-react';
import { AdminTwoFactor, api } from '../api';
import { ErrorBanner, Field, formatDate, formatRelative, Modal, Panel, useFeedback, useResource } from '../ui';

type Task = 'start' | 'disable' | 'recovery' | 'app';
type Step =
  | { kind: 'ask'; task: Task }
  | { kind: 'scan'; secret: string; qr: string }
  | { kind: 'codes'; codes: string[] }
  | { kind: 'app'; name: string; password: string };

const titles: Record<Task, string> = {
  start: 'Turn on two-factor sign-in',
  disable: 'Turn off two-factor sign-in',
  recovery: 'New recovery codes',
  app: 'New app password',
};

export function AdminTwoFactorPanel({ onChange }: { onChange?: () => void }) {
  const { run, confirm } = useFeedback();
  const state = useResource(() => api<AdminTwoFactor>('/api/admin/two-factor'), [], undefined, 'admin-two-factor');
  const [step, setStep] = useState<Step | null>(null);
  const view = state.data;

  function done() {
    setStep(null);
    state.reload();
    onChange?.();
  }

  async function revoke(id: number, name: string) {
    const ok = await confirm({ title: `Revoke ${name}?`, message: 'Whatever signs in with this app password stops working.', confirmLabel: 'Revoke', danger: true });
    if (ok && await run(() => api(`/api/admin/app-passwords/${id}`, 'DELETE'), 'App password revoked')) state.reload();
  }

  return (
    <Panel title="Two-factor sign-in" subtitle={view ? (view.enabled ? `On · ${view.recovery_left} recovery codes left` : 'Off') : undefined}>
      <ErrorBanner error={state.error} />
      <div className="formStack padded">
        <p className="muted">{view?.enabled
          ? 'The console asks for a code from your authenticator app after the password. Scripts and Prometheus sign in with an app password.'
          : 'Ask for a code from an authenticator app after the password. Scripts and Prometheus then need an app password, so make those first.'}</p>
        {view && (
          <div className="buttonRow">
            {!view.enabled && <button className="button primary" onClick={() => setStep({ kind: 'ask', task: 'start' })}><ShieldCheck size={16} />Turn on</button>}
            <button className="button" onClick={() => setStep({ kind: 'ask', task: 'app' })}><KeyRound size={16} />New app password</button>
            {view.enabled && <button className="button" onClick={() => setStep({ kind: 'ask', task: 'recovery' })}>New recovery codes</button>}
            {view.enabled && <button className="button danger" onClick={() => setStep({ kind: 'ask', task: 'disable' })}>Turn off</button>}
          </div>
        )}
      </div>
      {!!view?.app_passwords.length && (
        <div className="tableScroll">
          <table>
            <thead><tr><th>App password</th><th>Last used</th><th><span className="visuallyHidden">Actions</span></th></tr></thead>
            <tbody>
              {view.app_passwords.map((app) => (
                <tr key={app.id}>
                  <td><strong>{app.name}</strong><small>Made {formatDate(app.created_at)}</small></td>
                  <td className="nowrap">{app.last_used_at ? formatRelative(app.last_used_at) : 'Never'}</td>
                  <td className="rowActions"><button className="iconButton danger" title={`Revoke ${app.name}`} aria-label={`Revoke ${app.name}`} onClick={() => revoke(app.id, app.name)}><Trash2 size={15} /></button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {step?.kind === 'ask' && <AskDialog task={step.task} onNext={setStep} onDone={done} onClose={() => setStep(null)} />}
      {step?.kind === 'scan' && <ScanDialog secret={step.secret} qr={step.qr} onNext={setStep} onClose={() => setStep(null)} />}
      {step?.kind === 'codes' && (
        <Modal title="Recovery codes" onClose={done} footer={<button className="button primary" onClick={done}>I have saved them</button>}>
          <div className="formStack">
            <p>Each signs you in once if you lose your phone. They are shown only now, so keep them somewhere safe. Without phone and codes, <code>rmail_ctl two-factor reset-admin</code> on the server turns two-factor sign-in off.</p>
            <pre className="shownOnce">{step.codes.join('\n')}</pre>
          </div>
        </Modal>
      )}
      {step?.kind === 'app' && (
        <Modal title={`App password for ${step.name}`} onClose={done} footer={<button className="button primary" onClick={done}>Done</button>}>
          <div className="formStack">
            <p>Use it with your username for HTTP Basic sign-in. It is shown only now.</p>
            <pre className="shownOnce single">{step.password}</pre>
          </div>
        </Modal>
      )}
    </Panel>
  );
}

/** The password again, with what else the task needs. */
function AskDialog({ task, onNext, onDone, onClose }: { task: Task; onNext: (step: Step) => void; onDone: () => void; onClose: () => void }) {
  const { run } = useFeedback();
  const [password, setPassword] = useState('');
  const [extra, setExtra] = useState('');
  const needsCode = task === 'disable' || task === 'recovery';

  function submit(event: React.FormEvent) {
    event.preventDefault();
    run(async () => {
      if (task === 'start') {
        const made = await api<{ secret: string; qr_svg: string }>('/api/admin/two-factor/start', 'POST', { password });
        onNext({ kind: 'scan', secret: made.secret, qr: made.qr_svg });
      } else if (task === 'recovery') {
        const made = await api<{ recovery_codes: string[] }>('/api/admin/two-factor/recovery-codes', 'POST', { password, code: extra });
        onNext({ kind: 'codes', codes: made.recovery_codes });
      } else if (task === 'app') {
        const made = await api<{ password: string }>('/api/admin/app-passwords', 'POST', { password, name: extra });
        onNext({ kind: 'app', name: extra, password: made.password });
      } else {
        await api('/api/admin/two-factor/disable', 'POST', { password, code: extra });
        onDone();
      }
    }, task === 'disable' ? 'Two-factor sign-in is off' : undefined);
  }

  return (
    <Modal title={titles[task]} onClose={onClose}>
      <form className="formStack" onSubmit={submit}>
        {task === 'app' && <Field label="Name" hint="What will use it."><input value={extra} onChange={(event) => setExtra(event.target.value)} maxLength={100} placeholder="Prometheus" autoFocus required /></Field>}
        <Field label="Your password"><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" autoFocus={task !== 'app'} required /></Field>
        {needsCode && <Field label="Code" hint="From your authenticator app, or a recovery code."><input value={extra} onChange={(event) => setExtra(event.target.value)} autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} required /></Field>}
        <button className={`button ${task === 'disable' ? 'danger' : 'primary'}`}>{task === 'disable' ? 'Turn off' : 'Continue'}</button>
      </form>
    </Modal>
  );
}

function ScanDialog({ secret, qr, onNext, onClose }: { secret: string; qr: string; onNext: (step: Step) => void; onClose: () => void }) {
  const { run } = useFeedback();
  const [code, setCode] = useState('');

  function submit(event: React.FormEvent) {
    event.preventDefault();
    run(async () => {
      const on = await api<{ recovery_codes: string[] }>('/api/admin/two-factor/confirm', 'POST', { code });
      onNext({ kind: 'codes', codes: on.recovery_codes });
    }, 'Two-factor sign-in is on');
  }

  return (
    <Modal title={titles.start} onClose={onClose}>
      <form className="formStack" onSubmit={submit}>
        <div className="totpScan">
          <div className="totpQr" role="img" aria-label="QR code for your authenticator app" dangerouslySetInnerHTML={{ __html: qr }} />
          <p>Scan this with an authenticator app, or enter the key by hand: <code>{secret}</code></p>
        </div>
        <Field label="Code from the app"><input value={code} onChange={(event) => setCode(event.target.value)} inputMode="numeric" autoComplete="one-time-code" autoFocus required /></Field>
        <button className="button primary">Turn on</button>
      </form>
    </Modal>
  );
}
