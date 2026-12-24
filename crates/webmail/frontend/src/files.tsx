// The user's own files (file storage over WebDAV), in webmail: browse,
// upload, make folders, rename, delete and download. The same files are
// reachable from file managers and sync apps at /webdav/.

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ChevronRight, Download, File, Folder, FolderOpen, FolderPlus, MoreHorizontal, Pencil, Trash2, Upload } from 'lucide-react';
import { confirmed, prompt } from './ask';
import { busy, isBusy, useBusyTurn } from './connection';
import { nav } from './navigation';
import { formatRoute } from './routes';
import { formatFullDate, formatSize } from './types';
import { Menu, plainClick } from './ui';

type Entry = { name: string; folder: boolean; size: number; modified: number };
type Listing = { entries: Entry[]; used: number | null; available: number | null };

const BUSY = 'The mailbox is busy. Try again in a moment.';
const HEADERS = { 'X-Rmail-Webmail': '1' };
const enc = (segments: string[]) => '/webdav/' + segments.map(encodeURIComponent).join('/');

async function list(path: string[]): Promise<Listing> {
  const res = await fetch(enc(path) + (path.length ? '/' : ''), { method: 'PROPFIND', credentials: 'same-origin', headers: { ...HEADERS, Depth: '1' } });
  if (isBusy(res)) busy();
  if (!res.ok) throw new Error(isBusy(res) ? BUSY : res.status === 404 ? 'This folder no longer exists.' : `The files could not be listed (${res.status}).`);
  const doc = new DOMParser().parseFromString(await res.text(), 'application/xml');
  const ns = 'DAV:';
  const text = (node: Element, name: string) => node.getElementsByTagNameNS(ns, name)[0]?.textContent ?? '';
  const responses = Array.from(doc.getElementsByTagNameNS(ns, 'response'));
  const self = responses[0];
  const number = (value: string) => (value === '' ? null : Number(value));
  const entries = responses.slice(1).map((response) => {
    const href = decodeURIComponent(text(response, 'href').replace(/\/$/, ''));
    return {
      name: href.split('/').pop() || '',
      folder: response.getElementsByTagNameNS(ns, 'collection').length > 0,
      size: Number(text(response, 'getcontentlength') || 0),
      modified: Date.parse(text(response, 'getlastmodified')) / 1000 || 0,
    };
  });
  entries.sort((a, b) => Number(b.folder) - Number(a.folder) || a.name.localeCompare(b.name));
  return { entries, used: self ? number(text(self, 'quota-used-bytes')) : null, available: self ? number(text(self, 'quota-available-bytes')) : null };
}

async function dav(method: string, path: string[], headers: Record<string, string> = {}): Promise<void> {
  const res = await fetch(enc(path), { method, credentials: 'same-origin', headers: { ...HEADERS, ...headers } });
  if (!res.ok) {
    const reasons: Record<number, string> = { 405: 'Something with that name already exists.', 409: 'The folder it goes in is missing.', 412: 'Something with that name already exists.', 507: 'There is not enough room left in your storage.', 503: BUSY };
    throw new Error(reasons[res.status] ?? `That did not work (${res.status}).`);
  }
}

/** PUT a file with progress (fetch cannot report upload progress). */
function upload(path: string[], file: globalThis.File, progress: (sent: number) => void): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', enc(path));
    xhr.setRequestHeader('X-Rmail-Webmail', '1');
    xhr.upload.onprogress = (event) => progress(event.loaded);
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) resolve();
      else reject(new Error(xhr.status === 503 ? BUSY : xhr.status === 507 ? `${file.name} does not fit in your storage.` : xhr.status === 413 ? `${file.name} is larger than this server allows.` : `${file.name} could not be uploaded (${xhr.status}).`));
    };
    xhr.onerror = () => reject(new Error(`${file.name} could not be uploaded.`));
    xhr.send(file);
  });
}

/** A link to a folder of the user's files. */
function To({ path, current, children }: { path: string[]; current?: boolean; children: React.ReactNode }) {
  const route = { view: 'files' as const, path };
  return <a href={formatRoute(route)} aria-current={current ? 'page' : undefined} onClick={(event) => { if (plainClick(event)) { event.preventDefault(); nav().go(route); } }}>{children}</a>;
}

export function FilesView({ address, path }: { address: string; path: string[] }) {
  const place = path.join('/');
  const [listing, setListing] = useState<Listing | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [dropping, setDropping] = useState(false);
  const [sending, setSending] = useState<{ name: string; sent: number; size: number } | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  // The answer for a folder that was left since is dropped.
  const now = useRef(place);
  now.current = place;
  const load = useCallback(() => list(place ? place.split('/') : []).then((next) => { if (now.current === place) { setListing(next); setError(''); } }, (err) => { if (now.current === place) setError((err as Error).message); }), [place]);
  useEffect(() => { setListing(null); setError(''); load(); }, [load]);
  const turn = useBusyTurn();
  useEffect(() => { if (turn) load(); }, [turn]); // eslint-disable-line react-hooks/exhaustive-deps

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setError('');
    try { await work(); await load(); } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };
  const valid = (name: string) => name && !/[\\/]/.test(name) && name !== '.' && name !== '..';

  async function uploadFiles(files: globalThis.File[]) {
    await run(async () => {
      for (const file of files) {
        setSending({ name: file.name, sent: 0, size: file.size });
        await upload([...path, file.name], file, (sent) => setSending({ name: file.name, sent, size: file.size }));
      }
    });
    setSending(null);
  }
  /** What `label` asks for, as long as it can be the name of a file. */
  const askName = (title: string, confirm: string, initial: string, use: (name: string) => Promise<void>) => prompt({
    title, label: 'Name', confirm, initial,
    onSubmit: async (name) => {
      if (!valid(name)) throw new Error('A name cannot have a slash in it.');
      if (name !== initial) await use(name);
      await load();
    },
  });
  const newFolder = () => askName('New folder', 'Create', '', (name) => dav('MKCOL', [...path, name]));
  const rename = (entry: Entry) => askName(`Rename ${entry.name}`, 'Rename', entry.name, (name) => dav('MOVE', [...path, entry.name], { Destination: enc([...path, name]), Overwrite: 'F' }));
  async function remove(entry: Entry) {
    if (await confirmed({ title: `Delete ${entry.name}?`, note: entry.folder ? 'Everything in it is deleted too.' : undefined, confirm: 'Delete', danger: true })) run(() => dav('DELETE', [...path, entry.name]));
  }

  const used = listing?.used ?? null;
  const total = used !== null && listing?.available !== null && listing?.available !== undefined ? used + listing.available : null;
  return (
    <section className={`page ${dropping ? 'dropping' : ''}`} aria-label="Files"
      onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDropping(true); } }}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDropping(false); }}
      onDrop={(e) => { e.preventDefault(); setDropping(false); uploadFiles(Array.from(e.dataTransfer.files)); }}>
      <header className="page-bar">
        <h1 className="sr-only">Files</h1>
        <nav className="files-path" aria-label="Path">
          <To path={[]} current={!path.length}>Files</To>
          {path.map((name, index) => <React.Fragment key={index}><ChevronRight size={14} /><To path={path.slice(0, index + 1)} current={index === path.length - 1}>{name}</To></React.Fragment>)}
        </nav>
        <span className="spacer" />
        <button type="button" className="secondary" disabled={busy} onClick={newFolder}><FolderPlus size={16} />New folder</button>
        <button type="button" className="primary" disabled={busy} onClick={() => fileRef.current?.click()}><Upload size={16} />Upload</button>
        <input ref={fileRef} type="file" multiple hidden onChange={(e) => { uploadFiles(Array.from(e.target.files || [])); e.target.value = ''; }} />
      </header>
      <div className="page-body">
        {sending && <div className="files-progress" role="status">Uploading {sending.name}… {Math.round((sending.sent / Math.max(1, sending.size)) * 100)}%<progress max={sending.size} value={sending.sent} /></div>}
        {error && <p className="error page-error" role="alert">{error}</p>}
        {listing === null && !error && <p className="muted pane-status part-loading">Loading…</p>}
        {listing && listing.entries.length === 0 && <div className="empty"><FolderOpen size={28} strokeWidth={1.5} /><p>Nothing here yet</p><span className="small">Upload files, or drop them here.</span></div>}
        {listing && listing.entries.length > 0 && (
          <ul className="files-list" role="list">
            {listing.entries.map((entry) => (
              <li key={entry.name}>
                {entry.folder
                  ? <To path={[...path, entry.name]}><Folder size={18} /><span>{entry.name}</span></To>
                  : <a href={enc([...path, entry.name])} download={entry.name}><File size={18} /><span>{entry.name}</span></a>}
                <small className="muted">{entry.folder ? '' : formatSize(entry.size)}</small>
                <small className="muted">{entry.modified ? formatFullDate(entry.modified) : ''}</small>
                <Menu label={`Actions for ${entry.name}`} icon={<MoreHorizontal size={16} />} right>
                  {(close) => <>
                    {!entry.folder && <a role="menuitem" href={enc([...path, entry.name])} download={entry.name} onClick={close}><Download size={16} />Download</a>}
                    <button role="menuitem" onClick={() => { close(); rename(entry); }}><Pencil size={16} />Rename…</button>
                    <button role="menuitem" className="danger-quiet" onClick={() => { close(); remove(entry); }}><Trash2 size={16} />Delete…</button>
                  </>}
                </Menu>
              </li>
            ))}
          </ul>
        )}
      </div>
      <footer className="page-foot">
        {used !== null && total !== null ? `${formatSize(used)} of ${formatSize(total)} used. ` : ''}
        Your file manager or sync app can connect to <code>{window.location.origin}/webdav/</code> as {address}, with an app password from Settings.
      </footer>
    </section>
  );
}
