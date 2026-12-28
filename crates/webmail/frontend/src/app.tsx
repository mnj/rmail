// Who is signed in, and what they see before their mail: sign-in, or setting
// up the second factor their organisation asks for.
import { useCallback, useEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { WifiOff } from 'lucide-react';
import { isPassing, useApi } from './api';
import { Asking } from './ask';
import type { Writing } from './compose';
import { retryDelay, useOffline } from './connection';
import { kept } from './kept';
import { Login, Session, forgetPlace } from './login';
import { nav } from './navigation';
import { SecurityRequired } from './security';
import { Shell } from './shell';

function OfflineBar() {
  const offline = useOffline();
  return <div className="offline-region" role="status">{offline && <div className="offline-bar"><WifiOff size={15} />Offline. Trying to reach the server again…</div>}</div>;
}

function Signed() {
  /** `undefined` until the server has said, `null` when nobody is signed in. */
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  /** The message being written when the session ended by itself: here until the same user is back, and nowhere else. */
  const [writing, setWriting] = useState<Writing | null>(null);
  const leaving = useRef<(() => Writing | null) | null>(null);
  const keepWriting = useCallback((refused?: string) => {
    // Several requests can say so; after the first the window is gone.
    const now = leaving.current?.();
    if (now === undefined) return;
    // That it is refused is an answer: the message is not sent.
    if (now && refused === '/api/send') now.typed.unanswered = false;
    setWriting(now);
  }, []);
  const api = useApi(
    useCallback((url: string) => { keepWriting(url); setSession(null); }, [keepWriting]),
    useCallback((url: string) => { keepWriting(url); setSession((now) => now && { ...now, two_factor_setup: true }); }, [keepWriting]),
  );
  // A reload would lose it.
  const away = writing !== null && (!session || session.two_factor_setup);
  useEffect(() => {
    if (!away) return;
    const unload = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', unload);
    return () => window.removeEventListener('beforeunload', unload);
  }, [away]);
  /** Signed in, now or already before the page was loaded. */
  const enter = useCallback((next: Session) => {
    // Somebody else than the last time: they have other folders, and no business with these.
    if (kept.belongTo(next.address)) nav().forget();
    setWriting((was) => (was?.address === next.address ? was : null));
    setSession(next);
  }, []);
  const offline = useOffline();
  const starting = session === undefined;
  /** How often the server was asked without telling who is signed in. */
  const [untold, setUntold] = useState(0);
  useEffect(() => {
    // Not reaching the server is not being signed out: ask again once it is back.
    if (!starting || offline) return;
    let retry: number | undefined;
    let left = false;
    api<Session>('/api/session').then(enter).catch((err) => {
      if (!isPassing(err)) setSession(null);
      else if (!left) retry = window.setTimeout(() => setUntold(untold + 1), retryDelay(untold + 1));
    });
    return () => { left = true; window.clearTimeout(retry); };
  }, [api, starting, offline, enter, untold]);

  async function logout() {
    await api('/api/logout', { method: 'POST' }).catch(() => undefined);
    // Off the screen first: what still shows a place would keep it again.
    flushSync(() => { setWriting(null); setSession(null); });
    // Back shows nothing of this account any more, neither here nor to the next to sign in.
    nav().forget();
    kept.forget();
    forgetPlace();
  }

  if (session === undefined) return <div className="boot">{untold && !offline ? 'The mail server is busy. Trying again…' : 'Loading…'}</div>;
  if (!session) return <Login api={api} onSession={enter} note={writing ? 'You were signed out. The message you were writing is kept in this page: sign in again to go on with it.' : undefined} />;
  if (session.two_factor_setup) {
    const recheck = () => { api<Session>('/api/session').then(setSession).catch(() => undefined); };
    return <main className="login-shell"><SecurityRequired api={api} address={session.address} onSignOut={logout} onChanged={recheck} /></main>;
  }
  return <Shell key={session.address} api={api} address={session.address} canSend={session.can_send} files={Boolean(session.files)} conversations={Boolean(session.conversations)} onLogout={logout} resume={writing ?? undefined} leaving={leaving} />;
}

export function App() {
  return <><OfflineBar /><Signed /><Asking /></>;
}
