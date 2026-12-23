// Who is signed in, and what they see before their mail: sign-in, or setting
// up the second factor their organisation asks for.
import { useCallback, useEffect, useState } from 'react';
import { WifiOff } from 'lucide-react';
import { useApi } from './api';
import { Asking } from './ask';
import { useOffline } from './connection';
import { Login, Session } from './login';
import { nav } from './navigation';
import { INBOX } from './routes';
import { SecurityRequired } from './security';
import { Shell } from './shell';
import { ApiError } from './types';

function OfflineBar() {
  const offline = useOffline();
  return <div className="offline-region" role="status">{offline && <div className="offline-bar"><WifiOff size={15} />Offline. Trying to reach the server again…</div>}</div>;
}

function Signed() {
  /** `undefined` until the server has said, `null` when nobody is signed in. */
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  const api = useApi(
    useCallback(() => setSession(null), []),
    useCallback(() => setSession((now) => now && { ...now, two_factor_setup: true }), []),
  );
  const offline = useOffline();
  const starting = session === undefined;
  useEffect(() => {
    // Not reaching the server is not being signed out: ask again once it is back.
    if (!starting || offline) return;
    api<Session>('/api/session').then(setSession).catch((err) => { if (!(err instanceof ApiError && err.status === 0)) setSession(null); });
  }, [api, starting, offline]);

  async function logout() {
    await api('/api/logout', { method: 'POST' }).catch(() => undefined);
    setSession(null);
    // The next to sign in here has other folders, and no business with these.
    nav().go(INBOX, { replace: true });
  }

  if (session === undefined) return <div className="boot">Loading…</div>;
  if (!session) return <Login api={api} onSession={setSession} />;
  if (session.two_factor_setup) {
    const recheck = () => { api<Session>('/api/session').then(setSession).catch(() => undefined); };
    return <main className="login-shell"><SecurityRequired api={api} address={session.address} onSignOut={logout} onChanged={recheck} /></main>;
  }
  return <Shell key={session.address} api={api} address={session.address} canSend={session.can_send} files={Boolean(session.files)} onLogout={logout} />;
}

export function App() {
  return <><OfflineBar /><Signed /><Asking /></>;
}
