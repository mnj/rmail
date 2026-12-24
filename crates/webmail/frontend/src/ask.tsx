// Questions the app asks in a small dialog of its own rather than the
// browser's: "Delete this?", "What is the new folder called?". Callable from
// anywhere; `Asking` shows them, above everything else.
import React, { useEffect, useState, useSyncExternalStore } from 'react';
import { AlertTriangle } from 'lucide-react';
import { nav } from './navigation';
import { Modal } from './ui';

export type Prompt = {
  title: string; note?: string; confirm: string;
  /** More than a note. */
  body?: React.ReactNode;
  /** Asks for a text; without it this is a yes or no. */
  label?: string; initial?: string; placeholder?: string;
  /** Starts on Cancel, so that a key pressed too often does not go through with it. */
  danger?: boolean;
  /** Starts on Cancel as well, for something to read before it is answered. */
  careful?: boolean;
  /** What it throws is shown, and the dialog stays open. */
  onSubmit: (value: string) => Promise<void> | void;
  onCancel?: () => void;
};

let shown: { prompt: Prompt; id: number } | null = null;
let count = 0;
const listeners = new Set<() => void>();
function set(next: Prompt | null) {
  shown = next && { prompt: next, id: (count += 1) };
  listeners.forEach((listener) => listener());
}
const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};

export function prompt(next: Prompt) {
  shown?.prompt.onCancel?.();
  set(next);
}

/** Whether the user went for it. */
export const confirmed = (question: Omit<Prompt, 'label' | 'onSubmit' | 'onCancel'>) =>
  new Promise<boolean>((resolve) => prompt({ ...question, onSubmit: () => resolve(true), onCancel: () => resolve(false) }));

export function Asking() {
  const now = useSyncExternalStore(subscribe, () => shown);
  return now && <PromptDialog key={now.id} {...now.prompt} onClose={() => { if (shown?.id === now.id) set(null); }} />;
}

function PromptDialog({ title, label, note, body, initial, placeholder, confirm, danger, careful, onSubmit, onCancel, onClose }: Prompt & { onClose: () => void }) {
  const [value, setValue] = useState(initial || '');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const cancel = () => { onClose(); onCancel?.(); };
  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await onSubmit(value.trim());
      onClose();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Modal title={title} small onClose={cancel} onSubmit={submit} footer={<><button type="button" className="secondary" autoFocus={danger || careful} onClick={cancel}>Cancel</button><button className={danger ? 'danger' : 'primary'} disabled={busy || (!!label && !value.trim())} autoFocus={!label && !danger && !careful}>{danger && <AlertTriangle size={16} />}{confirm}</button></>}>
      {note && <p>{note}</p>}
      {body}
      {label && <label className="field"><span>{label}</span><input autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder={placeholder} /></label>}
      {error && <p className="error" role="alert">{error}</p>}
    </Modal>
  );
}

/** While `dirty`, leaving the view (or the page) asks first. */
export function useUnsaved(dirty: boolean, what: string) {
  useEffect(() => {
    if (!dirty) return;
    const release = nav().hold(() => confirmed({ title: 'Leave without saving?', note: `Your changes to ${what} are not saved.`, confirm: 'Leave', danger: true }));
    const unload = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', unload);
    return () => {
      release();
      window.removeEventListener('beforeunload', unload);
    };
  }, [dirty, what]);
}

/**
 * For a dialog with something to type in: `onClose` for its Close button,
 * Escape, Back and a click outside, which while `dirty` asks first.
 */
export function useAskToClose(dirty: boolean, what: string, onClose: () => void): () => Promise<boolean> {
  useUnsaved(dirty, what);
  return async () => {
    if (dirty && !(await confirmed({ title: 'Discard your changes?', note: `What you typed for ${what} is not saved.`, confirm: 'Discard', danger: true }))) return false;
    onClose();
    return true;
  };
}
