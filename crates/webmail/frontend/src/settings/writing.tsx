// The sections about writing: format, spelling, undo send and suggestions;
// names and signatures; and what waits to be sent or is shared as a link.
import { useEffect, useRef, useState } from 'react';
import { Copy, Trash2 } from 'lucide-react';
import { confirmed } from '../ask';
import { FileListing, SharedFile } from '../filelinks';
import { EditorHandle, RichEditor } from '../editor';
import { Api, ComposePrefs, Identity, Scheduled, formatFullDate, formatSize } from '../types';
import { IconButton } from '../ui';
import { SaveBar, Section, same, useSaving } from './section';

/** Languages offered for spellchecking; the browser needs a dictionary for the one chosen. */
const LANGUAGES = ['en', 'en-US', 'en-GB', 'da', 'de', 'nl', 'fr', 'es', 'it', 'pt', 'pt-BR', 'sv', 'nb', 'nn', 'fi', 'is', 'pl', 'cs', 'uk', 'ru', 'el', 'tr', 'ja', 'zh'];

function languageName(tag: string): string {
  try {
    return new Intl.DisplayNames(undefined, { type: 'language' }).of(tag) || tag;
  } catch {
    return tag;
  }
}

function SignatureEditor({ identity, editorRef, onName, onChange, lang }: { identity: Identity; editorRef: (handle: EditorHandle | null) => void; onName: (name: string) => void; onChange: () => void; lang: string }) {
  return (
    <div className="identity">
      <label className="field"><span>Name shown to recipients ({identity.email})</span><input value={identity.name} onChange={(e) => onName(e.target.value)} placeholder="Your name" /></label>
      <div className="field">
        <span>Signature</span>
        <RichEditor ref={editorRef} compact initialHtml={identity.html_signature || identity.text_signature.split('\n').map((l) => `<div>${l.replace(/&/g, '&amp;').replace(/</g, '&lt;') || '<br>'}</div>`).join('')} lang={lang} label={`Signature for ${identity.email}`} className="signature-editor" onChange={onChange} />
      </div>
    </div>
  );
}

export function WritingSettings({ api, prefs, onSaved }: { api: Api; prefs: ComposePrefs; onSaved: () => void }) {
  const [draft, setDraft] = useState(prefs);
  const [stored, setStored] = useState(prefs);
  const saving = useSaving();
  const save = () => saving.save(async () => {
    await api('/api/compose/settings', { method: 'PUT', body: JSON.stringify(draft) });
    setStored(draft);
    onSaved();
  });
  return (
    <Section title="Writing" onSubmit={save}>
      <div className="field-grid">
        <label className="field"><span>Format of new messages</span>
          <select value={draft.format} onChange={(e) => setDraft({ ...draft, format: e.target.value as ComposePrefs['format'] })}>
            <option value="html">Formatted text (HTML)</option>
            <option value="text">Plain text</option>
          </select>
        </label>
        <label className="field"><span>Spellchecking language</span>
          <select value={draft.language} onChange={(e) => setDraft({ ...draft, language: e.target.value })}>
            <option value="">Browser default</option>
            {LANGUAGES.map((tag) => <option key={tag} value={tag}>{languageName(tag)}</option>)}
          </select>
        </label>
        <label className="field"><span>Undo send</span>
          <select value={draft.undo_seconds} onChange={(e) => setDraft({ ...draft, undo_seconds: Number(e.target.value) })}>
            <option value={0}>Off</option>
            {[5, 10, 20, 30, 60].map((s) => <option key={s} value={s}>{s} seconds</option>)}
          </select>
        </label>
      </div>
      <p className="hint">Spelling is checked by your browser, in the language chosen here when the browser has a dictionary for it. With undo send, messages wait on the server for the chosen time (up to 15 seconds more) before they go out.</p>
      {prefs.ai?.available && <>
        <h3>Writing suggestions</h3>
        <label className="check-row">
          <input type="checkbox" checked={draft.ai_suggestions} onChange={(e) => setDraft({ ...draft, ai_suggestions: e.target.checked })} />
          <span>Suggest text while I write</span>
        </label>
        <p className="hint">
          Grey suggestions appear after the cursor when you pause typing; Tab (or a tap) accepts them, Esc or typing on dismisses them. The rewrite button makes selected text shorter, more formal, friendlier or fixes its grammar.
          {' '}While this is on, the text around the cursor, the subject and the message you reply to are sent to {prefs.ai.provider ? <strong>{prefs.ai.provider}</strong> : 'the AI service'} through this server. Nothing else from your mailbox is sent.
        </p>
      </>}
      <SaveBar dirty={!same(draft, stored)} saving={saving} what="the settings for writing" onReset={() => setDraft(stored)} />
    </Section>
  );
}

export function SignatureSettings({ api, prefs, identities, onSaved }: { api: Api; prefs: ComposePrefs; identities: Identity[]; onSaved: () => void }) {
  const [names, setNames] = useState<Record<string, string>>(() => Object.fromEntries(identities.map((i) => [i.id, i.name])));
  const [dirty, setDirty] = useState(false);
  const editors = useRef<Record<string, EditorHandle | null>>({});
  // As they were when the page opened: the editors keep what is typed themselves.
  const [shown] = useState(identities);
  const saving = useSaving();
  const save = () => saving.save(async () => {
    for (const identity of shown) {
      const handle = editors.current[identity.id];
      const html = handle?.getHTML() ?? identity.html_signature;
      // The text version follows what is in the editor, so clearing the
      // signature clears it for plain-text messages too.
      const text = handle ? handle.getText().replace(/\n+$/, '') : identity.text_signature;
      await api(`/api/identities/${encodeURIComponent(identity.id)}`, { method: 'PUT', body: JSON.stringify({ name: names[identity.id] ?? identity.name, html_signature: html, text_signature: text }) });
    }
    setDirty(false);
    onSaved();
  });
  return (
    <Section title="Names and signatures" onSubmit={save}>
      {shown.map((identity) => (
        <SignatureEditor key={identity.id} identity={{ ...identity, name: names[identity.id] ?? identity.name }} lang={prefs.language} editorRef={(handle) => { editors.current[identity.id] = handle; }}
          onName={(name) => { setNames({ ...names, [identity.id]: name }); setDirty(true); }} onChange={() => setDirty(true)} />
      ))}
      <SaveBar dirty={dirty} saving={saving} what="your signatures" />
    </Section>
  );
}

export function ScheduledSettings({ api, onOpenDraft }: { api: Api; onOpenDraft: (folder: string, uid: number) => void }) {
  const [scheduled, setScheduled] = useState<Scheduled[] | null>(null);
  const [files, setFiles] = useState<FileListing | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    api<Scheduled[]>('/api/scheduled').then(setScheduled).catch((err) => { setScheduled([]); setError((err as Error).message); });
    api<FileListing>('/api/files').then(setFiles).catch(() => setFiles(null));
  }, [api]);

  async function removeFile(file: SharedFile) {
    if (!(await confirmed({ title: `Delete ${file.name}?`, note: 'Its link stops working.', confirm: 'Delete', danger: true }))) return;
    try {
      await api(`/api/files/${file.id}`, { method: 'DELETE' });
      setFiles((current) => current && { ...current, files: current.files.filter((f) => f.id !== file.id), used: current.used - file.size });
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function stop(item: Scheduled) {
    try {
      await api(`/api/scheduled/${item.id}/stop`, { method: 'POST' });
      setScheduled(await api<Scheduled[]>('/api/scheduled'));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function cancel(item: Scheduled) {
    try {
      const draftAt = await api<{ folder: string; uid: number }>(`/api/scheduled/${item.id}/cancel`, { method: 'POST' });
      setScheduled((list) => (list || []).filter((s) => s.id !== item.id));
      onOpenDraft(draftAt.folder, draftAt.uid);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Section title="Scheduled and shared files">
      {error && <p className="error" role="alert">{error}</p>}
      <h3>Scheduled messages</h3>
      {scheduled === null ? <p className="muted">Loading…</p> : scheduled.length === 0 ? <p className="muted">Nothing is waiting to be sent.</p> : (
        <ul className="item-list">
          {scheduled.map((item) => (
            <li key={item.id}>
              <span><strong>{item.subject || '(no subject)'}</strong><small>{formatFullDate(item.send_at)} · to {item.recipients.join(', ')}</small>{item.problem && <small className="danger-text">{item.problem}</small>}</span>
              {item.cancellable && <button type="button" className="secondary small-button" onClick={() => cancel(item)} title="Stop sending and open it as a draft">Edit</button>}
              {item.stoppable && <button type="button" className="secondary small-button" onClick={() => stop(item)} title="Do not send it again">Stop</button>}
            </li>
          ))}
        </ul>
      )}
      {files?.enabled && <>
        <h3>Large files shared as links</h3>
        <p className="hint">Files too large to attach are sent as download links. Anyone with a link can download the file until it expires. {formatSize(files.used)} of {formatSize(files.per_user_bytes)} used.</p>
        {files.files.length === 0 ? <p className="muted">No shared files.</p> : (
          <ul className="item-list">
            {files.files.map((file) => (
              <li key={file.id}>
                <span><strong>{file.name}</strong><small>{formatSize(file.size)} · until {formatFullDate(file.expires)} · {file.downloads} download{file.downloads === 1 ? '' : 's'}</small></span>
                <IconButton label={`Copy the link to ${file.name}`} onClick={() => navigator.clipboard?.writeText(`${window.location.origin}${file.url}`)}><Copy size={16} /></IconButton>
                <IconButton label={`Delete ${file.name}`} onClick={() => removeFile(file)}><Trash2 size={16} /></IconButton>
              </li>
            ))}
          </ul>
        )}
      </>}
    </Section>
  );
}
