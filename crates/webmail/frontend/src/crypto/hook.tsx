// The user's keys for the webmail app, and asking for a passphrase when a
// key is needed.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { KeyRound } from 'lucide-react';
import { retryDelay, useBusyTurn, useOffline } from '../connection';
import { Api } from '../types';
import { Modal } from '../ui';
import * as keys from './keys';

export type Crypto = {
  state: keys.CryptoState | null;
  reload: () => Promise<void>;
  /** As they are now, for what must not go by old ones; fails when that cannot be known. */
  latest: () => Promise<keys.CryptoState>;
  /** Look again when that was a while ago, without anybody waiting for it: they can change in another browser. */
  renew: () => void;
  ask: keys.AskPassphrase;
  address: string;
  api: Api;
};

function PassphraseDialog({ ownKey, onDone }: { ownKey: keys.OwnKey; onDone: (ok: boolean) => void }) {
  const [passphrase, setPassphrase] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await keys.unlock(ownKey, passphrase);
      onDone(true);
    } catch {
      setError('That passphrase does not unlock the key.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title="Unlock your key" label="Unlock key" icon={<KeyRound size={18} />} small onClose={() => onDone(false)} onSubmit={submit} footer={<>
      <button type="button" className="secondary" onClick={() => onDone(false)}>Cancel</button>
      <button type="submit" className="primary" disabled={busy || !passphrase}>{busy ? 'Unlocking…' : 'Unlock'}</button>
    </>}>
      <p className="muted small">{ownKey.kind === 'pgp' ? 'OpenPGP' : 'S/MIME'} key <strong>{ownKey.label}</strong>. It stays unlocked in this tab until you close or reload it.</p>
      <label className="field"><span>Passphrase</span><input type="password" autoFocus autoComplete="current-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></label>
      {error && <p className="error small" role="alert">{error}</p>}
    </Modal>
  );
}

/** How old the keys may be when a signature is judged by them. */
const FRESH = 60_000;

/** The user's keys, and an element to render that asks for passphrases. */
export function useCrypto(api: Api, address: string): [Crypto, React.ReactNode] {
  const [state, setState] = useState<keys.CryptoState | null>(null);
  const [asking, setAsking] = useState<{ key: keys.OwnKey; resolve: (ok: boolean) => void } | null>(null);
  const queue = useRef(Promise.resolve(true));
  const loads = useRef({ asked: 0, got: 0, at: 0 });
  /** How often in a row they could not be loaded. */
  const [failed, setFailed] = useState(0);
  const latest = useCallback(async () => {
    const mine = (loads.current.asked += 1);
    loads.current.at = Date.now();
    const next = await keys.load(api, address).catch((err) => { setFailed((n) => n + 1); throw err; });
    setFailed(0);
    // An answer that was overtaken says less than what is there; the same again changes nothing.
    if (mine > loads.current.got) {
      loads.current.got = mine;
      setState((before) => (JSON.stringify(before) === JSON.stringify(next) ? before : next));
    }
    return next;
  }, [api, address]);
  const reload = useCallback(async () => {
    try { await latest(); } catch { setState(null); }
  }, [latest]);
  const renew = useCallback(() => {
    if (Date.now() - loads.current.at > FRESH) latest().catch(() => undefined);
  }, [latest]);
  useEffect(() => { reload(); }, [reload]);
  // The mailbox may have been too busy to say which keys there are.
  const turn = useBusyTurn();
  useEffect(() => { if (turn) latest().catch(() => undefined); }, [latest, turn]);
  // Or not be reached: while nobody knows which there are, that is asked again.
  const offline = useOffline();
  const unknown = state === null;
  useEffect(() => {
    if (!unknown || !failed || offline) return;
    const timer = window.setTimeout(() => { latest().catch(() => undefined); }, retryDelay(failed));
    return () => window.clearTimeout(timer);
  }, [latest, unknown, failed, offline]);
  const ask = useCallback<keys.AskPassphrase>((key) => {
    // One prompt at a time.
    const next = queue.current.then(() => keys.isUnlocked(key.id) || new Promise<boolean>((resolve) => setAsking({ key, resolve })));
    queue.current = next.catch(() => false);
    return next;
  }, []);
  const element = asking && <PassphraseDialog ownKey={asking.key} onDone={(ok) => { asking.resolve(ok); setAsking(null); }} />;
  return [{ state, reload, latest, renew, ask, address, api }, element];
}
