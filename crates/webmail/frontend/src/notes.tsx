// Notes: the account's Notes folder, the same notes iPhone and Mac Notes
// sync over IMAP and phones get over ActiveSync. The first line is the title.
import { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronLeft, Plus, Search, StickyNote, Trash2 } from 'lucide-react';
import { confirmed, useUnsaved } from './ask';
import { useBusyTurn, useOffline } from './connection';
import { nav } from './navigation';
import { formatRoute } from './routes';
import { Api } from './types';
import { plainClick, useBack } from './ui';

type Note = { id: string; title: string; text: string; created: number; modified: number };

function when(seconds: number): string {
  const date = new Date(seconds * 1000);
  const today = new Date();
  return date.toDateString() === today.toDateString()
    ? date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : date.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: date.getFullYear() !== today.getFullYear() ? 'numeric' : undefined });
}

/** What follows the title, for the list. */
function preview(note: Note): string {
  const lines = note.text.split('\n').map((l) => l.trim()).filter(Boolean);
  return (lines[0] === note.title ? lines.slice(1) : lines).join(' ').slice(0, 120);
}

export function NotesView({ api, id, flash }: { api: Api; /** The note in the address. */ id?: string; flash: (text: string) => void }) {
  const [notes, setNotes] = useState<Note[] | null>(null);
  const [writing, setWriting] = useState(false);
  const open = writing ? 'new' : id ?? null;
  const [draft, setDraft] = useState('');
  const [saved, setSaved] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');

  const load = useCallback(() => api<{ notes: Note[] }>('/api/notes')
    .then((data) => { setNotes(data.notes); setError(''); return data.notes; })
    .catch((err) => { setError((err as Error).message); return [] as Note[]; }), [api]);
  const offline = useOffline();
  const turn = useBusyTurn();
  useEffect(() => { if (!offline) load(); }, [load, offline, turn]);

  const dirty = draft !== saved && Boolean(draft.trim() || saved);
  useUnsaved(dirty, 'this note');
  const put = (text: string) => { setDraft(text); setSaved(text); setError(''); };
  const go = (note?: string, replace = false) => nav().go({ view: 'notes', ...(note ? { note } : {}) }, { replace });

  // The text of the note in the address, once it is there. What is being
  // typed is not replaced by a refresh.
  const note = notes?.find((n) => n.id === id);
  const shownId = useRef<string | null>(null);
  useEffect(() => {
    if (writing || shownId.current === (id ?? null)) return;
    if (id && !note) return;
    shownId.current = id ?? null;
    put(note?.text ?? '');
  }, [id, note, writing]);
  useEffect(() => { setWriting(false); }, [id]);

  /** Put a new note away; asks first when that loses something. */
  const stopWriting = async () => {
    if (dirty && !(await confirmed({ title: 'Discard this note?', note: 'It has not been saved.', confirm: 'Discard', danger: true }))) return false;
    shownId.current = null;
    put('');
    setWriting(false);
    return true;
  };
  useBack(writing ? stopWriting : undefined);
  async function start() {
    if (dirty && !(await confirmed({ title: 'Leave without saving?', note: 'Your changes to this note are not saved.', confirm: 'Leave', danger: true }))) return;
    put('');
    setWriting(true);
  }

  async function save() {
    if (busy || !dirty || !draft.trim()) return;
    setBusy(true);
    try {
      const reply = await api<{ note: Note }>(open && open !== 'new' ? `/api/notes/${encodeURIComponent(open)}` : '/api/notes', { method: open && open !== 'new' ? 'PUT' : 'POST', body: JSON.stringify({ text: draft }) });
      // Saving gives a note a new id.
      shownId.current = reply.note.id;
      put(reply.note.text);
      await load();
      setWriting(false);
      nav().settled();
      go(reply.note.id, true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (!open || open === 'new') { await stopWriting(); return; }
    if (!(await confirmed({ title: `Delete “${note?.title || 'this note'}”?`, confirm: 'Delete note', danger: true }))) return;
    try {
      await api(`/api/notes/${encodeURIComponent(open)}`, { method: 'DELETE' });
      put('');
      nav().settled();
      go(undefined, true);
      flash('Note deleted.');
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const needle = query.trim().toLowerCase();
  const shown = (notes ?? []).filter((n) => !needle || n.text.toLowerCase().includes(needle));

  const known = open === 'new' || Boolean(note);

  return (
    <section className="page" aria-label="Notes">
      <header className="page-bar">
        <h1>Notes</h1>
        {notes && <span className="muted small">{notes.length}</span>}
        <span className="spacer" />
        <button className="primary" onClick={start}><Plus size={16} />New note</button>
      </header>
      {error && <p className="error page-error" role="alert">{error}</p>}
      <div className={`split ${open ? 'detail' : ''}`}>
        <div className="split-list">
          <div className="split-tools"><label className="search-field"><Search size={16} /><input type="search" aria-label="Search notes" placeholder="Search notes" value={query} onChange={(e) => setQuery(e.target.value)} /></label></div>
          {notes === null && !error && <p className="muted part-loading">Loading…</p>}
          {notes && shown.length === 0 && <p className="muted" role="status">{needle ? 'No notes match.' : 'No notes yet. Notes from iPhone and Mac Notes show here too.'}</p>}
          <ul role="list">
            {shown.map((one) => (
              <li key={one.id}>
                <a className="split-item" href={formatRoute({ view: 'notes', note: one.id })} aria-current={open === one.id ? 'true' : undefined}
                  onClick={(event) => { if (plainClick(event)) { event.preventDefault(); if (writing && one.id === id) stopWriting(); else go(one.id); } }}>
                  <span><strong>{one.title || '(untitled)'}</strong><small><time>{when(one.modified)}</time> · {preview(one)}</small></span>
                </a>
              </li>
            ))}
          </ul>
        </div>
        <div className="split-detail note-editor">
          {known ? <>
            <div className="note-actions">
              <button className="icon only-narrow" aria-label="Back to notes" title="Back" onClick={() => (writing ? stopWriting() : go(undefined, true))}><ChevronLeft size={20} /></button>
              <span className="muted small" role="status">{open === 'new' ? 'New note' : dirty ? 'Not saved yet' : 'Saved'}</span>
              <span className="spacer" />
              <button className="quiet danger-quiet" onClick={remove}><Trash2 size={16} />{open === 'new' ? 'Discard' : 'Delete'}</button>
              <button className="primary" disabled={busy || !dirty || !draft.trim()} onClick={save}>{busy ? 'Saving…' : 'Save'}</button>
            </div>
            <textarea key={open} aria-label="Note" autoFocus={open === 'new'} value={draft} maxLength={100000} placeholder="Title on the first line, then the note" onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if ((e.metaKey || e.ctrlKey) && e.key === 's') { e.preventDefault(); save(); } }} />
          </> : <div className="empty"><StickyNote size={28} strokeWidth={1.5} /><p>{id && notes ? 'This note is no longer there' : 'No note selected'}</p></div>}
        </div>
      </div>
    </section>
  );
}
