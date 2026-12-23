// What the sections of the settings page have in common: a title, what it is
// about, and one bar to save with that says whether anything is unsaved.
import React, { useEffect, useState } from 'react';
import { useUnsaved } from '../ask';

export function Section({ title, intro, children, onSubmit, ...rest }: { title: string; intro?: React.ReactNode; children: React.ReactNode; onSubmit?: () => void } & Pick<React.HTMLAttributes<HTMLElement>, 'className'>) {
  const Box = (onSubmit ? 'form' : 'section') as 'form';
  return (
    <Box className={`section ${rest.className ?? ''}`} aria-label={title} onSubmit={onSubmit && ((event) => { event.preventDefault(); onSubmit(); })}>
      <header><h2 tabIndex={-1}>{title}</h2>{intro && <p className="intro">{intro}</p>}</header>
      {children}
    </Box>
  );
}

/** One setting on a line: what it is and does, and the control for it. */
export function Setting({ title, note, children }: { title: string; note?: React.ReactNode; children: React.ReactNode }) {
  return <div className="setting"><div><strong>{title}</strong>{note && <p className="hint">{note}</p>}</div>{children}</div>;
}

export const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** Runs `work` for the save button: busy meanwhile, then saved or what went wrong. */
export function useSaving() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  async function save(work: () => Promise<void>) {
    setBusy(true);
    setError('');
    setSaved(false);
    try {
      await work();
      setSaved(true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return { busy, error, saved, save, setError, clear: () => { setError(''); setSaved(false); } };
}

/** Leaving with unsaved changes (`dirty`) asks first; `what` names them there. */
export function SaveBar({ dirty, saving, what, label = 'Save', onReset, children }: { dirty: boolean; saving: ReturnType<typeof useSaving>; what: string; label?: string; onReset?: () => void; children?: React.ReactNode }) {
  useUnsaved(dirty, what);
  const { clear } = saving;
  // "Saved" is about what is on screen: another change takes it back.
  useEffect(() => { if (dirty && saving.saved) clear(); }, [dirty]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="save-bar">
      <button className="primary" disabled={!dirty || saving.busy}>{saving.busy ? 'Saving…' : label}</button>
      {dirty && onReset && <button type="button" className="secondary" disabled={saving.busy} onClick={() => { clear(); onReset(); }}>Undo changes</button>}
      {children}
      <p role="status">{saving.error ? <span className="error">{saving.error}</span> : dirty ? <span className="muted">Not saved yet</span> : saving.saved ? <span className="ok">Saved</span> : ''}</p>
    </div>
  );
}
