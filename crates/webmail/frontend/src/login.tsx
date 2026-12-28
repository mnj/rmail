// Signing in: address and password, the second factor, or the organisation's
// own sign-in page.
import React, { useEffect, useState } from 'react';
import { isPassing } from './api';
import { Api, ApiError } from './types';

export type Session = { address: string; can_send: boolean; two_factor_setup: boolean; files: boolean; conversations?: boolean };

/** Why a single sign-on attempt came back without a session. */
const ssoErrors: Record<string, string> = {
  no_mailbox: 'That account has no mailbox here. Ask your administrator.',
  unverified: 'Your sign-in provider has not verified that email address.',
  cancelled: 'Sign-in was cancelled.',
  expired: 'That sign-in took too long or was already used. Try again.',
  busy: 'The mail server is busy. Try again in a moment.',
  provider: 'The sign-in provider could not be reached or refused the sign-in. Try again, or use your password.',
};

const placeKey = 'rmail-webmail-return';

/** The part of the address after `#` does not survive a visit to the sign-in provider, so it waits here. */
function rememberPlace() {
  try { sessionStorage.setItem(placeKey, window.location.hash); } catch { /* storage unavailable: it will be the Inbox */ }
}

/** The place is somebody's: gone when they sign out. */
export function forgetPlace() {
  try { sessionStorage.removeItem(placeKey); } catch { /* storage unavailable */ }
}

/** Back from the provider: the address as it was before. To be called before anything reads it. */
export function restorePlace() {
  try {
    const hash = sessionStorage.getItem(placeKey);
    sessionStorage.removeItem(placeKey);
    if (hash?.startsWith('#/') && !window.location.hash) window.history.replaceState(window.history.state, '', hash);
  } catch { /* storage unavailable */ }
}

export function Login({ api, onSession, note }: { api: Api; onSession: (session: Session) => void; note?: string }) {
  const [address, setAddress] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; label: string } | null>(null);

  useEffect(() => { document.title = 'Sign in - rMail'; }, []);
  useEffect(() => {
    api<{ enabled: boolean; label: string }>('/api/oidc').then(setSso).catch(() => undefined);
    // Back from the provider without signing in: say why, once.
    const reason = new URLSearchParams(window.location.search).get('sso_error');
    if (reason) {
      setError(ssoErrors[reason] ?? ssoErrors.provider);
      window.history.replaceState(window.history.state, '', `/${window.location.hash}`);
    }
  }, [api]);

  async function login(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      onSession(await api<Session>('/api/login', { method: 'POST', body: JSON.stringify({ address, password, ...(needCode ? { code } : {}) }) }));
    } catch (err) {
      if (err instanceof ApiError && err.message === 'two_factor') {
        setNeedCode(true);
      } else if (err instanceof ApiError && (err.status === 429 || isPassing(err))) {
        // What a proxy answers is a page of its own.
        setError(err.status > 500 ? ssoErrors.busy : err.message);
      } else {
        setError(needCode ? 'That code is not right. Try the newest one, or a recovery code.' : 'Invalid mailbox or password');
        setCode('');
      }
      setBusy(false);
    }
  }

  return (
    <main className="login-shell">
      <form className="login-panel" onSubmit={login}>
        <div className="brand"><div className="logo" aria-hidden="true">rM</div><h1>rMail</h1></div>
        {note && <p className="hint" role="status">{note}</p>}
        <label className="field"><span>Mailbox</span><input value={address} onChange={(e) => setAddress(e.target.value)} type="email" placeholder="you@example.com" autoComplete="username" autoFocus required readOnly={needCode} /></label>
        <label className="field"><span>Password</span><input value={password} onChange={(e) => setPassword(e.target.value)} type="password" autoComplete="current-password" disabled={needCode} required /></label>
        {needCode && (
          <label className="field"><span>Code from your authenticator app</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" placeholder="123456 or a recovery code" autoFocus />
          </label>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" className="primary" disabled={busy || (needCode && !code.trim())}>{busy ? 'Signing in…' : needCode ? 'Verify' : 'Sign in'}</button>
        {needCode && <button type="button" className="link" onClick={() => { setNeedCode(false); setCode(''); setPassword(''); setError(''); }}>Start over</button>}
        {sso?.enabled && !needCode && <>
          <div className="login-or"><span>or</span></div>
          <a className="secondary" href="/api/oidc/start" onClick={rememberPlace}>{sso.label}</a>
        </>}
      </form>
    </main>
  );
}
