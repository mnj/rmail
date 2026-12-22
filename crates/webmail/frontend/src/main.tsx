import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  AlertOctagon, AlertTriangle, Archive, ChevronLeft, Code2, Download, File, FileText, FolderInput, FolderPlus, FolderTree, Image as ImageIcon,
  Forward, Inbox, LogOut, Mail, MailOpen, Menu as MenuIcon, Monitor, Moon, MoreHorizontal, Paperclip, Pencil, PenSquare, RefreshCw, Reply,
  ListChecks, PenLine, ReplyAll, StickyNote, Search, Send, Share2, Sparkles, Star, Sun, Tag, Trash2, Users, WifiOff, X, CalendarDays, BookUser, ShieldCheck, Lock, HardDrive,
} from 'lucide-react';
import { useCrypto } from './crypto/hook';
const FilesDialog = lazyPart(() => import('./files').then((m) => m.FilesDialog));
const EncryptionDialog = lazyPart(() => import('./crypto/settings').then((m) => m.EncryptionDialog));
import { ENCRYPTED, ProtectedMessage } from './crypto/reader';
const OrganizeDialog = lazyPart(() => import('./organize').then((m) => m.OrganizeDialog));
import { ComposeSeed, ComposeWindow, draftSeed, forwardSeed, replySeed } from './compose';
const ComposeSettingsDialog = lazyPart(() => import('./settings').then((m) => m.ComposeSettingsDialog));
import type { ContactSeed } from './contacts';
const ContactsDialog = lazyPart(() => import('./contacts').then((m) => m.ContactsDialog));
const CalendarView = lazyPart(() => import('./calendar').then((m) => m.CalendarView));
const TasksView = lazyPart(() => import('./tasks').then((m) => m.TasksView));
const NotesView = lazyPart(() => import('./notes').then((m) => m.NotesView));
import { SecurityDialog } from './security';
import { isGatewayError, reached, suspect, unreachable, useOffline } from './connection';
import { Latest, MailList, MessageRef, OpenMessage, Row, View, appendPage, emptyList, fetchShown, recipients, refKey, refreshList, removeRows, rowAfter, updateRows, withFlag } from './maillist';
import { IconButton, Menu, Modal, Part, ignoreHeldEnter, lazyPart, overlayOpen } from './ui';
import { BookingCard, InvitationCard } from './invitation';
import { RelatedPanel } from './related';
import { FilterIcon, FiltersDialog, Vacation, VacationDialog, VacationIcon, vacationNote } from './rules';
import {
  Api, ApiError, Attachment, BulkMoved, CalendarListing, ComposePrefs, DavCollection, Folder, Grant, Identity, Label, LabelPreview, MessageDetail, MessagePage, Organize, SendResult,
  can, formatFullDate, formatListDate, formatSize, hasFlag, isTrash, isUserFolder, methodLabel, providerName, sharedFolderName, sortFolders, splitAddress,
} from './types';
import './style.css';

const PAGE = 50;

type Notice = { text: string; action?: { label: string; run: () => void }; error?: boolean };

// ---------------------------------------------------------------------------
// Theme: follows the OS unless the user picks one (per browser).

type Theme = 'system' | 'light' | 'dark';
const themeKey = 'rmail-webmail-theme';

function storedTheme(): Theme {
  try {
    const value = localStorage.getItem(themeKey);
    return value === 'light' || value === 'dark' ? value : 'system';
  } catch {
    return 'system';
  }
}

function applyTheme(theme: Theme) {
  if (theme === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', theme);
}

applyTheme(storedTheme());

function ThemeSwitch() {
  const [theme, setTheme] = useState<Theme>(storedTheme);
  const choose = (next: Theme) => {
    setTheme(next);
    applyTheme(next);
    try {
      if (next === 'system') localStorage.removeItem(themeKey);
      else localStorage.setItem(themeKey, next);
    } catch {
      // storage unavailable: lasts for this page load
    }
  };
  const options: [Theme, string, React.ElementType][] = [['light', 'Light theme', Sun], ['system', 'Match system theme', Monitor], ['dark', 'Dark theme', Moon]];
  return (
    <div className="theme-switch" role="group" aria-label="Theme">
      {options.map(([id, label, Icon]) => (
        <button key={id} type="button" aria-pressed={theme === id} aria-label={label} title={label} onClick={() => choose(id)}><Icon size={14} /></button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Small pieces

function useApi(onUnauthorized: () => void, onSetupRequired?: () => void): Api {
  return useCallback(async <T,>(url: string, options?: RequestInit): Promise<T> => {
    // X-Rmail-Webmail marks the request as same-origin (CSRF protection).
    let res: Response;
    try {
      res = await fetch(url, { ...options, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-Rmail-Webmail': '1', ...(options?.headers || {}) } });
    } catch (err) {
      if (options?.signal?.aborted) throw err;
      unreachable();
      throw new ApiError('The server can’t be reached.', 0);
    }
    if (isGatewayError(res.status)) suspect();
    else reached();
    if (res.status === 401 && !url.startsWith('/api/login') && !url.startsWith('/api/session')) onUnauthorized();
    if (!res.ok) {
      const text = await res.text();
      // Errors meant for the user come as {"error": "..."}; show just that.
      let message = text || res.statusText;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed.error === 'string') message = parsed.error;
        else if (parsed && parsed.two_factor === true) message = 'two_factor';
        // The domain started requiring 2FA while the app was open.
        if (res.status === 403 && parsed && parsed.two_factor_setup === true) onSetupRequired?.();
      } catch { /* plain text */ }
      throw new ApiError(message, res.status);
    }
    if (res.status === 204 || res.status === 201) return undefined as T;
    const type = res.headers.get('content-type') || '';
    return (type.includes('json') ? res.json() : res.text()) as Promise<T>;
  }, [onUnauthorized, onSetupRequired]) as Api;
}

function folderIcon(folder: Folder) {
  if (folder.owner) return Users;
  if (folder.name === 'INBOX') return Inbox;
  switch (folder.special_use) {
    case '\\Sent': return Send;
    case '\\Drafts': return Pencil;
    case '\\Archive': return Archive;
    case '\\Junk': return AlertOctagon;
    case '\\Trash': return Trash2;
    default: return FolderTree;
  }
}

const folderLabel = (folder: Folder) => (folder.owner ? sharedFolderName(folder) : folder.name === 'INBOX' ? 'Inbox' : folder.name);

/** Whether a bulk action is possible in `folder`: always in the user's own folders, by the rights in a shared one. */
function allowed(folder: Folder | undefined, action: string) {
  if (!folder?.owner) return true;
  switch (action) {
    case 'mark_read': case 'mark_unread': return can(folder, 's');
    case 'flag': case 'unflag': return can(folder, 'w');
    case 'delete': return can(folder, 't') && can(folder, 'e');
    default: return false;
  }
}

const accessLabel: Record<string, string> = { read: 'Can read', edit: 'Can read and change' };

/** Who one of the user's own folders is shared with, and changes to that. */
function FolderShareDialog({ api, folder, onClose }: { api: Api; folder: string; onClose: () => void }) {
  const base = `/api/folders/${encodeURIComponent(folder)}/sharing`;
  const load = useCallback(() => api<Grant[]>(base), [api, base]);
  return (
    <ShareDialog api={api} base={base} load={load} name={folder === 'INBOX' ? 'Inbox' : folder} onClose={onClose}
      intro="People on this server you share with see the folder under “Shared with me” in webmail and under Other Users in mail apps. Read and starred marks are shared with them." />
  );
}

const davIntro = 'People on this server you share with see it in their calendar or contacts app (CalDAV/CardDAV) next to their own, read-only or with changes allowed. With changes allowed, invitations they send from a shared calendar come from you.';

/** The user's calendars and address books, shared from here since most calendar apps cannot share. */
function CalendarsDialog({ api, onClose }: { api: Api; onClose: () => void }) {
  const [listing, setListing] = useState<CalendarListing | null>(null);
  const [error, setError] = useState('');
  const [sharing, setSharing] = useState<DavCollection | null>(null);
  const load = useCallback(() => api<CalendarListing>('/api/calendars').then(setListing).catch((err) => setError((err as Error).message)), [api]);
  useEffect(() => { load(); }, [load]);
  const grantsOf = useCallback(async () => {
    const fresh = await api<CalendarListing>('/api/calendars');
    setListing(fresh);
    const found = fresh.own.find((c) => c.kind === sharing?.kind && c.name === sharing?.name);
    return (found?.grants ?? []).map((grant) => ({ ...grant, rights: '' }));
  }, [api, sharing]);
  if (sharing) {
    return (
      <ShareDialog api={api} base={`/api/calendars/${sharing.kind}/${encodeURIComponent(sharing.name)}/sharing`} load={grantsOf}
        name={sharing.displayname} intro={davIntro} onClose={() => setSharing(null)} />
    );
  }
  const icon = (kind: string) => (kind === 'calendar' ? <CalendarDays size={16} /> : <BookUser size={16} />);
  return (
    <Modal title="Calendar sharing" onClose={onClose}>
      <p className="dialog-intro">Share your calendars and address books with other people on this server.</p>
      {error && <p className="error">{error}</p>}
      {listing === null ? <p className="muted">Loading…</p> : (
        <>
          <ul className="share-list">
            {listing.own.map((collection) => (
              <li key={`${collection.kind} ${collection.name}`}>
                {icon(collection.kind)}
                <span className="share-who" title={collection.displayname}>
                  {collection.displayname}
                  <small className="muted"> {collection.grants.length === 0 ? 'not shared' : `shared with ${collection.grants.length}`}</small>
                </span>
                <IconButton label={`Share ${collection.displayname}`} onClick={() => setSharing(collection)}><Share2 size={14} /></IconButton>
              </li>
            ))}
          </ul>
          {listing.shared.length > 0 && <h3 className="folder-group">Shared with me</h3>}
          <ul className="share-list">
            {listing.shared.map((collection) => (
              <li key={`${collection.kind} ${collection.owner} ${collection.name}`}>
                {icon(collection.kind)}
                <span className="share-who">{collection.displayname}<small className="muted"> from {collection.owner}{collection.access === 'read' ? ', read only' : ''}</small></span>
              </li>
            ))}
          </ul>
        </>
      )}
    </Modal>
  );
}

/** Who something of the user's is shared with (grants loaded by `load`, changed by PUT to `base`). */
function ShareDialog({ api, base, load: fetchGrants, name, intro, onClose }: { api: Api; base: string; load: () => Promise<Grant[]>; name: string; intro: string; onClose: () => void }) {
  const [grants, setGrants] = useState<Grant[] | null>(null);
  const [address, setAddress] = useState('');
  const [access, setAccess] = useState<'read' | 'edit'>('read');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => fetchGrants().then(setGrants).catch((err) => setError((err as Error).message)), [fetchGrants]);
  useEffect(() => { load(); }, [load]);
  async function change(who: string, next: string) {
    setBusy(true);
    setError('');
    try {
      await api(base, { method: 'PUT', body: JSON.stringify({ address: who, access: next }) });
      await load();
      return true;
    } catch (err) {
      setError((err as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }
  async function add(event: React.FormEvent) {
    event.preventDefault();
    if (await change(address.trim(), access)) setAddress('');
  }
  return (
    <Modal title={`Share ${name}`} onClose={onClose}>
      <p className="dialog-intro">{intro}</p>
      <form className="share-add" onSubmit={add}>
        <input aria-label="Address to share with" placeholder="colleague@example.com" value={address} onChange={(e) => setAddress(e.target.value)} />
        <select aria-label="Access" value={access} onChange={(e) => setAccess(e.target.value as 'read' | 'edit')}>
          <option value="read">{accessLabel.read}</option>
          <option value="edit">{accessLabel.edit}</option>
        </select>
        <button className="primary" disabled={busy || !address.trim()}>Share</button>
      </form>
      {error && <p className="error">{error}</p>}
      {grants === null ? <p className="muted">Loading…</p> : grants.length === 0 ? <p className="muted">Not shared with anyone.</p> : (
        <ul className="share-list">
          {grants.map((grant) => (
            <li key={grant.address}>
              <span className="share-who" title={grant.address}>{grant.address}</span>
              <select aria-label={`Access for ${grant.address}`} value={grant.access ?? ''} disabled={busy} onChange={(e) => change(grant.address, e.target.value)}>
                {!grant.access && <option value="">Custom ({grant.rights})</option>}
                <option value="read">{accessLabel.read}</option>
                <option value="edit">{accessLabel.edit}</option>
              </select>
              <IconButton label={`Stop sharing with ${grant.address}`} disabled={busy} onClick={() => change(grant.address, 'none')}><X size={14} /></IconButton>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}

function LabelChips({ labels, onRemove }: { labels: Label[]; onRemove?: (label: Label) => void }) {
  if (!labels.length) return null;
  return (
    <div className="label-chips">
      {labels.map((label) => (
        <span className="label-chip" key={label.keyword} title={label.description || label.name}>
          <Tag size={11} />{label.name}
          {onRemove && <button aria-label={`Remove label ${label.name}`} title="Remove label" onClick={(e) => { e.stopPropagation(); onRemove(label); }}><X size={11} /></button>}
        </span>
      ))}
    </div>
  );
}

/** A small modal: a text prompt (folder names) or a confirmation. */
function PromptDialog({ title, label, note, initial, confirm, danger, onSubmit, onClose }: { title: string; label?: string; note?: string; initial?: string; confirm: string; danger?: boolean; onSubmit: (value: string) => Promise<void> | void; onClose: () => void }) {
  const [value, setValue] = useState(initial || '');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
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
    <Modal title={title} small onClose={onClose} onSubmit={submit} footer={<><button type="button" className="secondary" autoFocus={danger} onClick={onClose}>Cancel</button><button className={danger ? 'danger' : 'primary'} disabled={busy || (!!label && !value.trim())} autoFocus={!label && !danger}>{confirm}</button></>}>
      {note && <p>{note}</p>}
      {label && <label className="field"><span>{label}</span><input autoFocus value={value} onChange={(e) => setValue(e.target.value)} placeholder="Folder name, e.g. Projects or Projects/2026" /></label>}
      {error && <p className="error">{error}</p>}
    </Modal>
  );
}

function RawDialog({ api, folder, uid, onClose }: { api: Api; folder: string; uid: number; onClose: () => void }) {
  const [raw, setRaw] = useState<string | null>(null);
  const [error, setError] = useState('');
  const base = `/api/folders/${encodeURIComponent(folder)}/messages/${uid}/raw`;
  useEffect(() => {
    api<string>(base).then(setRaw).catch((err) => setError((err as Error).message));
  }, [api, base]);
  return (
    <Modal title="Message source" wide onClose={onClose} actions={<>
      <button type="button" className="secondary" disabled={!raw} onClick={() => raw && navigator.clipboard?.writeText(raw)}>Copy</button>
      <a className="button secondary" href={`${base}?download=1`} download><Download size={14} />Download .eml</a>
    </>}>
      {error && <p className="error">{error}</p>}
      <pre className="raw-source" tabIndex={0}>{raw ?? 'Loading…'}</pre>
    </Modal>
  );
}

function attachmentIcon(attachment: Attachment) {
  if (attachment.content_type.startsWith('image/')) return ImageIcon;
  if (attachment.content_type.startsWith('text/') || attachment.content_type === 'application/pdf') return FileText;
  return File;
}

function Attachments({ folder, uid, attachments }: { folder: string; uid: number; attachments: Attachment[] }) {
  if (!attachments.length) return null;
  const url = (a: Attachment, inline = false) => `/api/folders/${encodeURIComponent(folder)}/messages/${uid}/attachments/${a.index}${inline ? '?inline=1' : ''}`;
  const previewable = (a: Attachment) => ['image/png', 'image/jpeg', 'image/gif', 'image/webp'].includes(a.content_type);
  const total = attachments.reduce((sum, a) => sum + a.size, 0);
  return (
    <section className="attachments" aria-label="Attachments">
      <h3><Paperclip size={14} />{attachments.length} attachment{attachments.length === 1 ? '' : 's'} <small>{formatSize(total)}</small></h3>
      <div className="attachment-grid">
        {attachments.map((a) => {
          const Icon = attachmentIcon(a);
          return (
            <a key={a.index} className="attachment" href={url(a)} download={a.filename} title={`Download ${a.filename}`}>
              {previewable(a) ? <img src={url(a, true)} alt="" loading="lazy" /> : <span className="attachment-icon"><Icon size={20} /></span>}
              <span className="attachment-meta"><strong>{a.filename}</strong><small>{formatSize(a.size)}</small></span>
              <Download size={14} className="attachment-download" />
            </a>
          );
        })}
      </div>
    </section>
  );
}

/** On-demand AI actions for one message, when the server offers them. */
type FoundEvent = { title: string; date: string; start: string | null; end: string | null; location: string | null };
type FoundContact = { name: string | null; email: string | null; phone: string | null; organization: string | null; title: string | null };
type Found = { events: FoundEvent[]; contact: FoundContact | null };

/** Unix seconds for a found event: its times in the user's zone, or the whole day. */
function eventTimes(event: FoundEvent): { start: number; end: number; all_day: boolean } {
  const [y, m, d] = event.date.split('-').map(Number);
  if (!event.start) {
    const start = Date.UTC(y, m - 1, d) / 1000;
    return { start, end: start + 86_400, all_day: true };
  }
  const at = (time: string) => { const [h, min] = time.split(':').map(Number); return new Date(y, m - 1, d, h, min).getTime() / 1000; };
  const start = at(event.start);
  const end = event.end ? at(event.end) : start + 3600;
  return { start, end: end > start ? end : start + 3600, all_day: false };
}

function describeEvent(event: FoundEvent): string {
  const [y, m, d] = event.date.split('-').map(Number);
  const day = new Date(y, m - 1, d).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
  return event.start ? `${day}, ${event.start}${event.end ? `–${event.end}` : ''}` : `${day}, all day`;
}

function AiPanel({ api, folder, message, organize, onLabelsChanged, onOpenSettings, onSaveContact }: { api: Api; folder: string; message: MessageDetail; organize: Organize | null; onLabelsChanged: () => void; onOpenSettings: () => void; onSaveContact: (seed: ContactSeed) => void }) {
  const [busy, setBusy] = useState<'summary' | 'labels' | 'extract' | null>(null);
  const [summary, setSummary] = useState<string | null>(null);
  const [preview, setPreview] = useState<LabelPreview | null>(null);
  const [found, setFound] = useState<Found | null>(null);
  const [added, setAdded] = useState<number[]>([]);
  const [adding, setAdding] = useState<number | null>(null);
  const [error, setError] = useState('');
  const [consentNeeded, setConsentNeeded] = useState<string | null>(null);
  useEffect(() => { setSummary(null); setPreview(null); setFound(null); setAdded([]); setAdding(null); setError(''); setConsentNeeded(null); }, [folder, message.uid]);
  if (!organize || (!organize.ai_labels && !organize.ai_summary)) return null;
  const base = `/api/folders/${encodeURIComponent(folder)}/messages/${message.uid}`;
  // The fallback model's provider, when it is a cloud one.
  const cloud = organize.labels_cloud ? organize.cloud_providers[organize.cloud_providers.length - 1] : null;

  async function run(action: 'summary' | 'labels' | 'extract') {
    setBusy(action);
    setError('');
    setConsentNeeded(null);
    try {
      const result = await api<{ summary?: string } & LabelPreview & Found>(`${base}/ai`, { method: 'POST', body: JSON.stringify({ action }) });
      if (action === 'summary') setSummary(result.summary || '');
      else if (action === 'extract') setFound({ events: result.events ?? [], contact: result.contact ?? null });
      else setPreview(result);
    } catch (err) {
      const text = (err as Error).message;
      if (err instanceof ApiError && err.status === 403 && text.startsWith('consent:')) setConsentNeeded(text.slice('consent:'.length));
      else setError(text);
    } finally {
      setBusy(null);
    }
  }

  async function addEvent(event: FoundEvent, index: number) {
    // One event per click, however fast the clicks come.
    if (adding !== null) return;
    setAdding(index);
    try {
      await api('/api/events/own:default', { method: 'POST', body: JSON.stringify({
        summary: event.title, location: event.location ?? '',
        description: `From the message "${message.subject}" from ${message.from}.`,
        ...eventTimes(event), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, repeat: 'none', attendees: [],
      }) });
      setAdded((list) => [...list, index]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setAdding(null);
    }
  }

  const setLabel = (keyword: string, present: boolean) => api(base, { method: 'PATCH', body: JSON.stringify({ keywords: { [keyword]: present }, uidvalidity: message.uidvalidity }) });

  async function apply(keyword: string, present: boolean) {
    try {
      await setLabel(keyword, present);
    } catch (err) {
      setError((err as Error).message);
      return;
    }
    setPreview((p) => p && { ...p, labels: p.labels.map((l) => (l.keyword === keyword ? { ...l, applied: present } : l)) });
    onLabelsChanged();
  }

  async function addProposed() {
    if (!preview?.proposed) return;
    try {
      const made = await api<Label>('/api/organize/labels', { method: 'POST', body: JSON.stringify(preview.proposed) });
      await setLabel(made.keyword, true);
      setPreview({ ...preview, proposed: null, labels: [{ name: made.name, keyword: made.keyword, probability: 1, applied: true }, ...preview.labels] });
      onLabelsChanged();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const sends = cloud ? `Sends this message's sender, subject and start of the body to ${providerName(cloud)}.` : 'Runs on this server.';
  const shown = preview ? preview.labels.filter((l) => l.probability >= 0.15).slice(0, 6) : [];
  return (
    <section className="ai-panel" aria-label="AI">
      <div className="ai-actions">
        <Sparkles size={15} className="ai-mark" />
        {organize.ai_summary && <button className="chip-button" disabled={busy !== null} onClick={() => run('summary')} title={sends}>{busy === 'summary' ? 'Summarizing…' : 'Summarize'}</button>}
        {organize.ai_labels && <button className="chip-button" disabled={busy !== null} onClick={() => run('labels')} title={sends}>{busy === 'labels' ? 'Thinking…' : 'Suggest labels'}</button>}
        {organize.ai_summary && <button className="chip-button" disabled={busy !== null} onClick={() => run('extract')} title={sends}>{busy === 'extract' ? 'Looking…' : 'Find dates and contacts'}</button>}
      </div>
      {found && (
        <div className="ai-found">
          {found.events.length === 0 && !found.contact && <span className="muted">No dates or contact details found.</span>}
          {found.events.map((event, index) => (
            <div key={index} className="ai-found-item">
              <CalendarDays size={15} />
              <span><strong>{event.title}</strong><small className="muted">{describeEvent(event)}{event.location ? ` · ${event.location}` : ''}</small></span>
              {added.includes(index)
                ? <span className="muted small">Added to your calendar</span>
                : <button className="secondary small-button" disabled={adding !== null} onClick={() => addEvent(event, index)}>{adding === index ? 'Adding…' : 'Add to calendar'}</button>}
            </div>
          ))}
          {found.contact && (
            <div className="ai-found-item">
              <BookUser size={15} />
              <span><strong>{found.contact.name || found.contact.email || found.contact.phone}</strong>
                <small className="muted">{[found.contact.title, found.contact.organization, found.contact.email, found.contact.phone].filter(Boolean).join(' · ')}</small></span>
              <button className="secondary small-button" onClick={() => onSaveContact({
                name: found.contact!.name ?? undefined, email: found.contact!.email ?? (splitAddress(message.from).address || undefined),
                phone: found.contact!.phone ?? undefined, org: found.contact!.organization ?? undefined, title: found.contact!.title ?? undefined,
              })}>Save contact</button>
            </div>
          )}
        </div>
      )}
      {consentNeeded && (
        <p className="ai-note">This uses {providerName(consentNeeded)}, which only receives your mail if you agree. <button className="link" onClick={onOpenSettings}>Review in Organize my mail</button></p>
      )}
      {error && <p className="error">{error}</p>}
      {summary !== null && <p className="ai-summary">{summary || 'The model returned no summary.'}</p>}
      {preview && (
        <div className="ai-labels">
          {shown.length === 0 && !preview.proposed && <span className="muted">No label fits this message.</span>}
          {shown.map((guess) => (
            <button key={guess.name} className={`guess ${guess.applied ? 'applied' : ''} ${guess.probability >= preview.threshold ? 'likely' : ''}`} disabled={!guess.keyword} onClick={() => guess.keyword && apply(guess.keyword, !guess.applied)} title={guess.applied ? 'Remove this label' : 'Add this label'}>
              <Tag size={11} />{guess.name}<small>{Math.round(guess.probability * 100)}%</small>
            </button>
          ))}
          {preview.proposed && (
            <button className="guess proposed" onClick={addProposed} title={preview.proposed.description}>
              <Sparkles size={11} />New label: {preview.proposed.name}
            </button>
          )}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// Mailbox

const isAborted = (err: unknown) => err instanceof DOMException && err.name === 'AbortError';
/** Failures shown elsewhere already: nothing went wrong, the offline bar is up, or the sign-in page is. */
const isShownElsewhere = (err: unknown) => isAborted(err) || (err instanceof ApiError && (err.status === 0 || err.status === 401));
const narrowScreen = () => window.matchMedia('(max-width: 860px)').matches;
const messageCount = (n: number) => `${n} message${n === 1 ? '' : 's'}`;
const folderPath = (folder: string) => `/api/folders/${encodeURIComponent(folder)}`;

/** The message in the reader, from the moment it is chosen: its row says which, `detail` follows. */
type Open = { folder: string; uid: number; uidvalidity?: number; subject: string; flags: string[]; detail: OpenMessage | null; error: string };
type Mode = 'mail' | 'calendar' | 'tasks' | 'notes';

function Mailbox({ api, address, canSend, files, onLogout }: { api: Api; address: string; canSend: boolean; files: boolean; onLogout: () => void }) {
  const [folders, setFolders] = useState<Folder[]>([]);
  const [list, setList] = useState<MailList>(() => emptyList({ folder: 'INBOX', query: '', meaning: false }));
  const [listError, setListError] = useState('');
  /** Why the last refresh in the background failed, other than being offline. */
  const [syncError, setSyncError] = useState('');
  const [loading, setLoading] = useState(false);
  const [open, setOpenState] = useState<Open | null>(null);
  /** The ticked rows, by `refKey`. */
  const [checked, setChecked] = useState<string[]>([]);
  const [query, setQuery] = useState('');
  /** Search by meaning (the user's index) rather than by words. */
  const [byMeaning, setByMeaning] = useState(false);
  const [view, setView] = useState<'folders' | 'list' | 'message'>('list');
  const [mode, setMode] = useState<Mode>('mail');
  const [organize, setOrganize] = useState<Organize | null>(null);
  const [organizing, setOrganizing] = useState(false);
  const [prompt, setPrompt] = useState<React.ComponentProps<typeof PromptDialog> | null>(null);
  const [rawFor, setRawFor] = useState<MessageRef | null>(null);
  const [sharing, setSharing] = useState<string | null>(null);
  const [calendars, setCalendars] = useState(false);
  /** The message's "More" menu shows the folders to move to (narrow screens). */
  const [moreMoves, setMoreMoves] = useState(false);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [compose, setCompose] = useState<ComposeSeed | null>(null);
  const [prefs, setPrefs] = useState<ComposePrefs>({ format: 'html', language: '', undo_seconds: 10, ai_suggestions: false });
  const [identities, setIdentities] = useState<Identity[]>([]);
  const [composeSettings, setComposeSettings] = useState(false);
  const [contacts, setContacts] = useState<ContactSeed | null | false>(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [encryptionOpen, setEncryptionOpen] = useState(false);
  const [filesOpen, setFilesOpen] = useState(false);
  const [crypto, cryptoPrompt] = useCrypto(api, address);
  const [vacation, setVacation] = useState<Vacation | null>(null);
  const [vacationOpen, setVacationOpen] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [remoteLoaded, setRemoteLoaded] = useState(false);
  /** Counts returns of the server, to load again what could not be. */
  const [returns, setReturns] = useState(0);
  const offline = useOffline();
  const searchRef = useRef<HTMLInputElement>(null);
  const listEl = useRef<HTMLDivElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  // What is on screen now, for code that continues after a response: by then
  // the state it closed over may be of another folder or message.
  const listNow = useRef(list);
  const openNow = useRef(open);
  const foldersNow = useRef(folders);
  const viewNow = useRef(view);
  viewNow.current = view;
  const [requests] = useState(() => ({ list: new Latest(), open: new Latest(), folders: new Latest() }));
  const [gone] = useState(() => new Set<string>());
  /** Messages a move or delete is under way for. */
  const [moving] = useState(() => new Set<string>());
  /** Counts changes applied to the list, so a refresh from before one is not used. */
  const changes = useRef(0);

  // -- Notices ---------------------------------------------------------------

  const flash = (text: string, action?: Notice['action'], seconds = 4) => {
    const next = { text, action };
    setNotice(next);
    window.setTimeout(() => setNotice((current) => (current === next ? null : current)), seconds * 1000);
  };

  /** Say that something the user asked for failed. It stays until dismissed. */
  const fail = (err: unknown, what?: string, retry?: () => void) => {
    if (isAborted(err) || (err instanceof ApiError && err.status === 401)) return;
    const reason = (err as Error).message;
    // Asking again does not change a refusal.
    const refused = err instanceof ApiError && err.status >= 400 && err.status < 500;
    setNotice({ text: what ? `${what}: ${reason}` : reason, error: true, action: retry && !refused ? { label: 'Try again', run: retry } : undefined });
  };

  /** Track work nobody asked for: its failure shows above the list until some later work succeeds. */
  const background = (work: Promise<unknown>) => work.then(() => setSyncError(''), (err) => { if (!isShownElsewhere(err)) setSyncError((err as Error).message); });

  // -- The list --------------------------------------------------------------

  const rowElement = (key: string) => listEl.current?.querySelector<HTMLElement>(`[data-ref="${CSS.escape(key)}"]`);

  /** Where the visible rows are, to put them back there after the list changes around them. */
  const held = useRef<{ key: string; top: number }[]>([]);
  const updateList = (change: (list: MailList) => MailList) => {
    const box = listEl.current;
    // At the very top, new mail should push the rest down instead.
    held.current = !box || box.scrollTop === 0 ? [] : Array.from(box.querySelectorAll<HTMLElement>('[data-ref]'))
      .map((row) => ({ key: row.dataset.ref!, rect: row.getBoundingClientRect() }))
      .filter(({ rect }) => rect.bottom > box.getBoundingClientRect().top)
      .slice(0, 30).map(({ key, rect }) => ({ key, top: rect.top }));
    listNow.current = change(listNow.current);
    setList(listNow.current);
  };
  useLayoutEffect(() => {
    for (const { key, top } of held.current) {
      const row = rowElement(key);
      if (!row) continue;
      listEl.current!.scrollTop += row.getBoundingClientRect().top - top;
      break;
    }
    held.current = [];
  }, [list.rows]);

  const loadFolders = async () => {
    const ticket = requests.folders.begin();
    try {
      const next = sortFolders(await api<Folder[]>('/api/folders'));
      if (!ticket.current()) return;
      foldersNow.current = next;
      setFolders(next);
    } finally {
      ticket.end();
    }
  };

  const fetchPage = (shown: View, limit: number, offset: number, signal: AbortSignal) => {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (shown.query) params.set('q', shown.query);
    if (shown.query && shown.meaning) params.set('semantic', '1');
    return api<MessagePage>(`${folderPath(shown.folder)}/messages?${params}`, { signal });
  };

  /** Bring the list up to date with the server, keeping what is loaded, ticked and in view. */
  async function syncList(): Promise<void> {
    const ticket = requests.list.begin();
    setLoading(true);
    const shown = listNow.current;
    if (!shown.loaded) setListError('');
    try {
      let page: MessagePage;
      let seen: number;
      do {
        seen = changes.current;
        page = await fetchShown(listNow.current, PAGE, (limit, offset) => fetchPage(shown, limit, offset, ticket.signal));
        if (!ticket.current()) return;
      } while (seen !== changes.current);
      updateList((current) => refreshList(current, page, gone));
    } catch (err) {
      if (!ticket.current()) return;
      if (err instanceof ApiError && err.status === 404 && shown.folder !== 'INBOX') {
        // Gone, or just failing?
        const was = folderNamed(shown.folder);
        await loadFolders().catch(() => undefined);
        if (ticket.current() && !folderNamed(shown.folder)) {
          await leaveFolder(shown.folder, was);
          return;
        }
      }
      if (!ticket.current()) return;
      if (shown.loaded) throw err;
      setListError((err as Error).message);
    } finally {
      if (ticket.end()) setLoading(false);
    }
  }

  /** Go to the Inbox from a folder that was deleted or renamed elsewhere, or is not shared any more. */
  function leaveFolder(name: string, was?: Folder): Promise<void> {
    if (openNow.current?.folder === name) leaveMessage();
    setQuery('');
    flash(`The folder ${was ? folderLabel(was) : name} is no longer there. This is your Inbox.`, undefined, 10);
    focusRow({ folder: name, uid: 0 });
    return show({ folder: 'INBOX', query: '', meaning: false });
  }

  /** Show another folder or search. The rows go at once, so nothing can be done to the ones before. */
  function show(next: View): Promise<void> {
    updateList(() => emptyList(next));
    setChecked([]);
    return syncList().catch(fail);
  }

  async function loadMore() {
    const ticket = requests.list.begin();
    setLoading(true);
    const seen = changes.current;
    let complete = true;
    try {
      const page = await fetchPage(listNow.current, PAGE, listNow.current.rows.length, ticket.signal);
      if (!ticket.current()) return;
      const more = appendPage(listNow.current, page, gone);
      updateList(() => more.list);
      complete = more.complete && seen === changes.current;
    } catch (err) {
      if (ticket.current()) fail(err, 'Could not load more');
    } finally {
      if (ticket.end()) setLoading(false);
    }
    if (!complete) background(syncList());
  }

  const refresh = () => background(Promise.all([loadFolders(), syncList()]));

  // -- Everything else that is loaded ----------------------------------------

  const loadComposeSettings = useCallback(() => {
    if (!canSend) return;
    api<ComposePrefs>('/api/compose/settings').then(setPrefs).catch(() => undefined);
    api<Identity[]>('/api/identities').then(setIdentities).catch(() => undefined);
  }, [api, canSend]);
  const loadOrganize = useCallback(() => api<Organize>('/api/organize').then(setOrganize).catch((err) => { if (!isShownElsewhere(err)) setOrganize(null); }), [api]);
  useEffect(() => { loadComposeSettings(); }, [loadComposeSettings, returns]);
  useEffect(() => { api<Vacation>('/api/vacation').then(setVacation).catch(() => undefined); }, [api, returns]);
  useEffect(() => { loadOrganize(); }, [loadOrganize, returns]);
  const awayNote = vacationNote(vacation);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { refresh(); }, []);

  // The server is back: catch up with what was missed.
  const wasOffline = useRef(false);
  useEffect(() => {
    if (offline) {
      wasOffline.current = true;
    } else if (wasOffline.current) {
      wasOffline.current = false;
      setReturns((count) => count + 1);
      refresh();
      if (openNow.current?.error) retryOpen();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offline]);

  // New mail without a manual refresh.
  const poll = useRef(() => {});
  poll.current = () => {
    if (document.visibilityState !== 'visible' || offline || listNow.current.query) return;
    // A page the user asked for is on its way: it is fresh enough.
    background(requests.list.pending ? loadFolders() : Promise.all([loadFolders(), syncList()]));
  };
  useEffect(() => {
    const id = window.setInterval(() => poll.current(), 60000);
    return () => window.clearInterval(id);
  }, []);

  // -- What is on screen -----------------------------------------------------

  const folder = list.folder;
  const messages = list.rows;
  const total = list.total;
  const folderNamed = (name: string) => foldersNow.current.find((f) => f.name === name);
  const current = useMemo(() => folders.find((f) => f.name === folder), [folders, folder]);
  const userFolders = useMemo(() => folders.filter(isUserFolder), [folders]);
  const checkedRows = messages.filter((m) => checked.includes(refKey(m)));
  const suggested = messages.filter((m) => m.suggestion).length;
  /** Sent and Drafts list who a message is for; the sender is always the user. */
  const outgoing = current?.special_use === '\\Sent' || current?.special_use === '\\Drafts';

  const selected = open?.detail ?? null;
  const openIs = (ref: MessageRef) => open !== null && open.uid === ref.uid && open.folder === ref.folder && (open.uidvalidity ?? ref.uidvalidity) === ref.uidvalidity;
  /** The open message, for acting on it (a related message's UIDVALIDITY comes with it). */
  const openRef: MessageRef | null = open && open.uidvalidity !== undefined ? { folder: open.folder, uid: open.uid, uidvalidity: open.uidvalidity } : null;
  const openFolder = open ? folders.find((f) => f.name === open.folder) : undefined;
  const openRow = messages.find(openIs);
  const openFlags = selected?.flags ?? open?.flags ?? [];

  // -- Reading ---------------------------------------------------------------

  const setOpen = (next: Open | null) => {
    openNow.current = next;
    setOpenState(next);
  };

  async function openMessage(target: { folder: string; uid: number; uidvalidity?: number; subject?: string; flags?: string[] }) {
    const ticket = requests.open.begin();
    const { folder: name, uid, uidvalidity } = target;
    const next: Open = { folder: name, uid, uidvalidity, subject: target.subject ?? '', flags: target.flags ?? [], detail: null, error: '' };
    // Chosen from here on: what the keys and buttons act on is what is marked in the list.
    setOpen(next);
    setRemoteLoaded(false);
    setView('message');
    let detail: MessageDetail;
    try {
      detail = await api<MessageDetail>(`${folderPath(name)}/messages/${uid}`, { signal: ticket.signal });
      if (!ticket.current()) return;
      if (uidvalidity !== undefined && detail.uidvalidity !== uidvalidity) throw new ApiError('', 404);
    } catch (err) {
      if (!ticket.current()) return;
      const missing = err instanceof ApiError && err.status === 404;
      setOpen({ ...next, error: missing ? 'This message is no longer in this folder.' : (err as Error).message });
      if (!missing) return;
      // Not into `gone`: the refresh brings it back if it is there after all.
      if (uidvalidity !== undefined) {
        changes.current += 1;
        updateList((now) => removeRows(now, [{ folder: name, uid, uidvalidity }]));
      }
      refresh();
      return;
    } finally {
      ticket.end();
    }
    const ref = { folder: name, uid, uidvalidity: detail.uidvalidity };
    setOpen({ ...next, uidvalidity: detail.uidvalidity, detail: { ...detail, folder: name } });
    if (hasFlag(detail.flags, '\\Seen') || !can(folderNamed(name), 's')) return;
    try {
      await api(`${folderPath(name)}/messages/${uid}`, { method: 'PATCH', body: JSON.stringify({ seen: true, uidvalidity: ref.uidvalidity }) });
    } catch {
      return; // It stays unread, as the list shows.
    }
    changed([ref], (flags) => withFlag(flags, '\\Seen', true));
    background(loadFolders());
  }

  function retryOpen() {
    if (openNow.current) openMessage(openNow.current);
  }

  /** Open a related message, in its own folder. */
  function openRelated(target: string, uid: number) {
    if (target !== listNow.current.folder) chooseFolder(target);
    openMessage({ folder: target, uid });
  }

  /** Focus the row of `ref`, or the list when it is gone, unless the user has gone elsewhere. */
  function focusRow(ref: { folder: string; uid: number }) {
    requestAnimationFrame(() => {
      const active = document.activeElement;
      if (overlayOpen() || (active && active !== document.body && !active.closest('.reader'))) return;
      const row = listNow.current.rows.find((r) => r.uid === ref.uid && r.folder === ref.folder);
      const target = row && rowElement(refKey(row))?.querySelector<HTMLElement>('.row-main');
      (target ?? listEl.current)?.focus();
    });
  }

  function closeMessage() {
    const was = openNow.current;
    requests.open.cancel();
    setOpen(null);
    setView('list');
    if (was) focusRow(was);
  }

  // A message that has been opened from the list takes the focus, for the
  // keyboard and screen readers; other places keep it.
  const readKey = selected ? refKey(selected) : '';
  useEffect(() => {
    const active = document.activeElement;
    if (!readKey || overlayOpen()) return;
    if (!active || active === document.body || active.closest('.message-list, .reader-scroll')) headingRef.current?.focus({ preventScroll: true });
  }, [readKey]);
  const openRowKey = openRow ? refKey(openRow) : '';
  useEffect(() => { if (openRowKey) rowElement(openRowKey)?.scrollIntoView({ block: 'nearest' }); }, [openRowKey]);

  async function loadRemoteContent() {
    const now = openNow.current;
    if (!now?.detail) return;
    const ticket = requests.open.begin();
    try {
      const detail = await api<MessageDetail>(`${folderPath(now.folder)}/messages/${now.uid}?remote_content=1`, { signal: ticket.signal });
      if (!ticket.current()) return;
      setOpen({ ...now, detail: { ...detail, folder: now.folder, has_remote_content: false } });
      setRemoteLoaded(true);
    } catch (err) {
      if (ticket.current()) fail(err, 'The images could not be loaded');
    } finally {
      ticket.end();
    }
  }

  // -- Going places ----------------------------------------------------------

  function leaveMessage() {
    requests.open.cancel();
    setOpen(null);
    setView('list');
  }

  function enter(next: Mode) {
    setMode(next);
    leaveMessage();
    setChecked([]);
  }

  function chooseFolder(name: string): Promise<void> {
    setMode('mail');
    leaveMessage();
    setQuery('');
    const now = listNow.current;
    if (now.folder === name && !now.query && now.loaded) {
      setChecked([]);
      if (listEl.current) listEl.current.scrollTop = 0;
      return refresh();
    }
    return show({ folder: name, query: '', meaning: false });
  }

  function search(event: React.FormEvent) {
    event.preventDefault();
    const text = query.trim();
    requests.open.cancel();
    setOpen(null);
    show({ folder: listNow.current.folder, query: text, meaning: byMeaning && Boolean(organize?.search_enabled) && Boolean(text) });
  }

  // -- Writing ---------------------------------------------------------------

  /** Open the compose window once its seed (which may fetch the original's HTML) is ready. */
  const startCompose = (seed: ComposeSeed | Promise<ComposeSeed>) => {
    Promise.resolve(seed).then((ready) => { setCompose(ready); setView('list'); }).catch((err) => fail(err));
  };

  /** Sending, saving and discarding change Sent and Drafts. */
  function mailWritten() {
    background(loadFolders());
    const special = folderNamed(listNow.current.folder)?.special_use;
    if (special === '\\Drafts' || special === '\\Sent') background(syncList());
  }

  async function openDraft(draftFolder: string, uid: number) {
    try {
      const detail = await api<MessageDetail>(`${folderPath(draftFolder)}/messages/${uid}`);
      startCompose(draftSeed(api, detail, draftFolder));
    } catch (err) {
      fail(err, 'The draft could not be opened');
    }
    mailWritten();
  }

  /** After sending: offer to undo a message that waits (undo send, or send later). */
  function sent(result?: SendResult) {
    // The draft it was opened from is gone.
    const shown = openNow.current;
    if (shown && shown.uid === compose?.draft_uid && folderNamed(shown.folder)?.special_use === '\\Drafts') leaveMessage();
    mailWritten();
    const scheduled = result?.scheduled;
    if (!scheduled) return;
    const undo = async () => {
      setNotice(null);
      try {
        const draft = await api<{ folder: string; uid: number }>(`/api/scheduled/${scheduled.id}/cancel`, { method: 'POST' });
        await openDraft(draft.folder, draft.uid);
      } catch (err) {
        fail(err, 'Sending could not be undone', undo);
      }
    };
    const wait = scheduled.send_at - Date.now() / 1000;
    if (wait <= 120) flash('Sending…', { label: 'Undo', run: undo }, Math.max(3, Math.ceil(wait)));
    else flash(`Scheduled for ${formatFullDate(scheduled.send_at)}`, { label: 'Undo', run: undo }, 8);
  }

  // -- Acting on messages ----------------------------------------------------

  /** Apply a change of flags or labels the server has made, wherever the messages show. */
  function changed(refs: MessageRef[], flags: (flags: string[]) => string[], labels?: Label[]) {
    changes.current += 1;
    updateList((now) => updateRows(now, refs, (row) => ({ ...row, flags: flags(row.flags), labels: labels ?? row.labels })));
    const now = openNow.current;
    if (!now || !refs.some((ref) => ref.uid === now.uid && ref.folder === now.folder && ref.uidvalidity === now.uidvalidity)) return;
    setOpen({ ...now, flags: flags(now.flags), detail: now.detail && { ...now.detail, flags: flags(now.detail.flags), labels: labels ?? now.detail.labels } });
  }

  /** Take messages that left their folder off the screen; the reader goes on to the next one. */
  function removed(refs: MessageRef[]) {
    changes.current += 1;
    refs.forEach((ref) => gone.add(refKey(ref)));
    const now = openNow.current;
    const wasOpen = now && refs.find((ref) => ref.uid === now.uid && ref.folder === now.folder && ref.uidvalidity === now.uidvalidity);
    const next = wasOpen ? rowAfter(listNow.current.rows, refs, wasOpen) : undefined;
    updateList((rows) => removeRows(rows, refs));
    if (!listNow.current.rows.length && listNow.current.total) background(syncList());
    if (!wasOpen) return;
    // On a phone the reader is behind the list when acting from there.
    if (next && !(narrowScreen() && viewNow.current !== 'message')) openMessage(next);
    else closeMessage();
  }

  /**
   * Apply a bulk action to messages of one folder: the one they are listed
   * under, which need not be the one on screen by the time this runs.
   */
  function act(action: string, refs: MessageRef[], target?: string) {
    if (!refs.length) return;
    const name = refs[0].folder;
    const from = folderNamed(name);
    if (!allowed(from, action)) {
      flash('Not possible in this shared folder');
    } else if (action === 'delete' && isTrash(from)) {
      setPrompt({
        title: refs.length === 1 ? 'Delete this message for good?' : `Delete ${messageCount(refs.length)} for good?`,
        note: 'Messages deleted from Trash cannot be brought back.',
        confirm: 'Delete for good', danger: true, onClose: () => setPrompt(null), onSubmit: () => { carryOut(action, refs); },
      });
    } else {
      carryOut(action, refs, target);
    }
  }

  async function carryOut(action: string, wanted: MessageRef[], target?: string) {
    // A second press while the first is under way.
    const refs = wanted.filter((ref) => !moving.has(refKey(ref)));
    if (!refs.length) return;
    const { folder: name, uidvalidity } = refs[0];
    const removes = ['archive', 'delete', 'junk', 'move'].includes(action);
    if (removes) refs.forEach((ref) => moving.add(refKey(ref)));
    let result: BulkMoved | undefined;
    try {
      result = await api<BulkMoved | undefined>(`${folderPath(name)}/messages/bulk`, { method: 'POST', body: JSON.stringify({ action, uids: refs.map((ref) => ref.uid), uidvalidity, ...(target ? { target } : {}) }) });
    } catch (err) {
      const failed: Record<string, string> = { archive: 'Not archived', delete: 'Not deleted', junk: 'Not moved to Junk', move: 'Not moved' };
      fail(err, failed[action] ?? 'Not changed');
      // The folder may no longer be what the list says.
      if (!isShownElsewhere(err)) refresh();
      return;
    } finally {
      refs.forEach((ref) => moving.delete(refKey(ref)));
    }
    if (!removes || !result) {
      const flag = action.endsWith('flag') ? '\\Flagged' : '\\Seen';
      const present = action === 'flag' || action === 'mark_read';
      changed(refs, (flags) => withFlag(flags, flag, present));
      background(loadFolders());
      return;
    }
    const { done, moved_to: movedTo } = result;
    if (movedTo?.folder === name) {
      flash(`Already in ${name}`);
      return;
    }
    // Those not in `done` had left the folder before.
    removed(refs);
    // Only these: others may have been ticked since.
    const acted = new Set(refs.map(refKey));
    setChecked((keys) => keys.filter((key) => !acted.has(key)));
    const verb = action === 'archive' ? 'Archived' : action === 'junk' ? 'Moved to Junk' : action === 'move' ? `Moved to ${target === 'INBOX' ? 'Inbox' : target}` : movedTo || folderNamed(name)?.owner ? 'Deleted' : 'Deleted for good';
    const missed = refs.length - done.length;
    const text = !done.length ? `${missed === 1 ? 'That message is' : 'Those messages are'} no longer in this folder`
      : `${verb}: ${missed ? `${done.length} of ${messageCount(refs.length)}; the rest were no longer here` : messageCount(done.length)}`;
    if (movedTo && done.length) flash(text, { label: 'Undo', run: () => undoMove(movedTo, name) }, 10);
    else flash(text);
    background(loadFolders());
  }

  /** Move messages back to where a bulk action took them from. */
  async function undoMove(from: NonNullable<BulkMoved['moved_to']>, to: string) {
    setNotice(null);
    let back: BulkMoved;
    try {
      back = await api<BulkMoved>(`${folderPath(from.folder)}/messages/bulk`, { method: 'POST', body: JSON.stringify({ action: 'move', uids: from.uids, uidvalidity: from.uidvalidity, target: to }) });
    } catch (err) {
      fail(err, 'Could not undo', () => undoMove(from, to));
      return;
    }
    removed(from.uids.map((uid) => ({ folder: from.folder, uidvalidity: from.uidvalidity, uid })));
    const missed = from.uids.length - back.done.length;
    if (missed) fail(new Error(`${back.done.length} of ${messageCount(from.uids.length)} moved back; the rest are no longer in ${from.folder}`));
    else flash(`Moved back: ${messageCount(back.done.length)}`);
    refresh();
  }

  async function resolveSuggestion(row: Row, action: 'accept' | 'dismiss') {
    try {
      await api(`/api/suggestions/${row.uid}/${action}`, { method: 'POST' });
    } catch (err) {
      fail(err);
      refresh();
      return;
    }
    if (action === 'accept') {
      removed([row]);
      flash(`Moved to ${row.suggestion?.folder ?? 'its folder'}`);
    } else {
      changes.current += 1;
      updateList((now) => updateRows(now, [row], (r) => ({ ...r, suggestion: undefined })));
    }
    refresh();
  }

  async function acceptAll() {
    try {
      const { moved } = await api<{ moved: number }>('/api/suggestions/accept-all', { method: 'POST' });
      flash(`Moved: ${messageCount(moved)}`);
    } catch (err) {
      fail(err);
    }
    changes.current += 1;
    leaveMessage();
    refresh();
  }

  /** Refresh one message's labels and flags in the list and the reader. */
  async function reloadMessage(ref: MessageRef) {
    const detail = await api<MessageDetail>(`${folderPath(ref.folder)}/messages/${ref.uid}`).catch(() => null);
    if (detail && detail.uidvalidity === ref.uidvalidity) changed([ref], () => detail.flags, detail.labels);
  }

  async function removeLabel(ref: MessageRef, label: Label) {
    try {
      await api(`${folderPath(ref.folder)}/messages/${ref.uid}`, { method: 'PATCH', body: JSON.stringify({ keywords: { [label.keyword]: false }, uidvalidity: ref.uidvalidity }) });
    } catch (err) {
      fail(err, 'The label was not removed');
    }
    await reloadMessage(ref);
  }

  // -- Folders ---------------------------------------------------------------

  function newFolder() {
    setPrompt({
      title: 'New folder', label: 'Name', confirm: 'Create', onClose: () => setPrompt(null),
      onSubmit: async (name) => { await api('/api/folders', { method: 'POST', body: JSON.stringify({ name }) }); background(loadFolders()); },
    });
  }

  function renameFolder(name: string) {
    setPrompt({
      title: `Rename ${name}`, label: 'New name', initial: name, confirm: 'Rename', onClose: () => setPrompt(null),
      onSubmit: async (next) => {
        await api(folderPath(name), { method: 'PATCH', body: JSON.stringify({ name: next }) });
        background(loadFolders());
        if (listNow.current.folder === name) chooseFolder(next);
      },
    });
  }

  function deleteFolder(name: string) {
    setPrompt({
      title: `Delete ${name}?`, confirm: 'Delete folder', danger: true, onClose: () => setPrompt(null),
      onSubmit: async () => {
        await api(folderPath(name), { method: 'DELETE' });
        background(loadFolders());
        if (listNow.current.folder === name) chooseFolder('INBOX');
      },
    });
  }

  // Keyboard shortcuts, like most mail clients. They act on the message on
  // screen, so not while a dialog, a menu or the compose window covers it.
  // Compose may have closed on this very key: then only the target tells.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement;
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      if (mode !== 'mail' || compose || overlayOpen() || target.closest('input, textarea, select, [contenteditable], .compose')) return;
      const move = (delta: number) => {
        const index = openRow ? messages.indexOf(openRow) + delta : delta > 0 ? 0 : messages.length - 1;
        if (messages[index]) openMessage(messages[index]);
      };
      const refs = openRef ? [openRef] : open ? [] : checkedRows;
      // Holding a key down is not asking for the next message to go too.
      if (event.repeat && event.key !== 'j' && event.key !== 'k') return;
      const remove = (action: string) => act(action, refs);
      const write = (kind: 'reply' | 'all' | 'forward') => { if (canSend && selected) { event.preventDefault(); answer(kind); } };
      switch (event.key) {
        case 'j': move(1); break;
        case 'k': move(-1); break;
        case 'e': remove('archive'); break;
        case '#': case 'Delete': remove('delete'); break;
        case '!': remove('junk'); break;
        case 's': if (openRef) act(hasFlag(openFlags, '\\Flagged') ? 'unflag' : 'flag', [openRef]); break;
        case 'u': if (openRef && allowed(openFolder, 'mark_unread')) markUnread(openRef); break;
        case 'c': if (canSend) { event.preventDefault(); setCompose({}); } break;
        case 'r': write('reply'); break;
        case 'a': write('all'); break;
        case 'f': write('forward'); break;
        case '/': event.preventDefault(); searchRef.current?.focus(); break;
        case 'Escape': closeMessage(); break;
        default: return;
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  function answer(kind: 'reply' | 'all' | 'forward') {
    if (!selected) return;
    startCompose(kind === 'forward' ? forwardSeed(api, selected, selected.folder, remoteLoaded) : replySeed(api, selected, selected.folder, address, kind === 'all', remoteLoaded));
  }

  function markUnread(ref: MessageRef) {
    act('mark_unread', [ref]);
    closeMessage();
  }

  const allChecked = messages.length > 0 && checkedRows.length === messages.length;
  const shared = !!current?.owner;
  const ownFolders = folders.filter((f) => !f.owner);
  const sharedFolders = folders.filter((f) => f.owner);

  const moveItems = (refs: MessageRef[], close: () => void) => {
    const go = (name: string) => { close(); act('move', refs, name); };
    return (
      <>
        {userFolders.filter((f) => f.name !== refs[0]?.folder).map((f) => <button key={f.name} role="menuitem" onClick={() => go(f.name)}><FolderTree size={14} />{f.name}</button>)}
        {folders.filter((f) => !isUserFolder(f) && !f.owner && f.name !== refs[0]?.folder && f.special_use !== '\\Drafts' && f.special_use !== '\\Sent').map((f) => {
          const Icon = folderIcon(f);
          return <button key={f.name} role="menuitem" onClick={() => go(f.name)}><Icon size={14} />{folderLabel(f)}</button>;
        })}
        {userFolders.length === 0 && <p className="menu-empty">No folders yet.</p>}
        <button role="menuitem" className="menu-new" onClick={() => { close(); newFolder(); }}><FolderPlus size={14} />New folder…</button>
      </>
    );
  };

  return (
    <main className={`app view-${view} ${mode !== 'mail' ? 'calendar-mode' : ''}`}>
      <aside className="sidebar">
        <div className="brand"><div className="logo">rM</div><div><strong>rMail</strong><span title={address}>{address}</span></div></div>
        {canSend && <button className="compose-button" onClick={() => { setCompose({}); setView('list'); }}><PenSquare size={16} />Compose</button>}
        <nav aria-label="Folders">
          {ownFolders.map((f) => {
            const Icon = folderIcon(f);
            return (
              <div key={f.name} className={`folder ${f.name === folder ? 'active' : ''}`}>
                <button className="folder-name" onClick={() => chooseFolder(f.name)} aria-current={f.name === folder ? 'page' : undefined}>
                  <Icon size={16} /><span>{folderLabel(f)}</span>{f.unread > 0 && <small className="count">{f.unread}</small>}
                </button>
                <span className="folder-actions">
                  <button aria-label={`Share ${folderLabel(f)}`} title="Share" onClick={() => setSharing(f.name)}><Share2 size={12} /></button>
                  {isUserFolder(f) && <>
                    <button aria-label={`Rename ${f.name}`} title="Rename" onClick={() => renameFolder(f.name)}><Pencil size={12} /></button>
                    <button aria-label={`Delete ${f.name}`} title="Delete" onClick={() => deleteFolder(f.name)}><Trash2 size={12} /></button>
                  </>}
                </span>
              </div>
            );
          })}
          <button className="new-folder" onClick={newFolder}><FolderPlus size={15} />New folder</button>
          {sharedFolders.length > 0 && <h3 className="folder-group">Shared with me</h3>}
          {sharedFolders.map((f) => (
            <div key={f.name} className={`folder ${f.name === folder ? 'active' : ''}`}>
              <button className="folder-name shared" onClick={() => chooseFolder(f.name)} aria-current={f.name === folder ? 'page' : undefined} title={`${sharedFolderName(f)}, shared by ${f.owner}${can(f, 'w') || can(f, 't') ? '' : ' (read only)'}`}>
                <Users size={16} /><span>{folderLabel(f)}<small>{f.owner}</small></span>{f.unread > 0 && <small className="count">{f.unread}</small>}
              </button>
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          {canSend && <button className="sidebar-link" onClick={() => setComposeSettings(true)}><PenLine size={15} />Compose settings</button>}
          <button className="sidebar-link" onClick={() => setOrganizing(true)}><Sparkles size={15} />Organize my mail</button>
          <button className={`sidebar-link ${mode === 'calendar' ? 'active' : ''}`} aria-current={mode === 'calendar' ? 'page' : undefined} onClick={() => enter('calendar')}><CalendarDays size={15} />Calendar</button>
          <button className={`sidebar-link ${mode === 'tasks' ? 'active' : ''}`} aria-current={mode === 'tasks' ? 'page' : undefined} onClick={() => enter('tasks')}><ListChecks size={15} />Tasks</button>
          <button className={`sidebar-link ${mode === 'notes' ? 'active' : ''}`} aria-current={mode === 'notes' ? 'page' : undefined} onClick={() => enter('notes')}><StickyNote size={15} />Notes</button>
          <button className="sidebar-link" onClick={() => setContacts(null)}><BookUser size={15} />Contacts</button>
          <button className="sidebar-link" onClick={() => setCalendars(true)}><CalendarDays size={15} />Calendar sharing</button>
          <button className="sidebar-link" onClick={() => setVacationOpen(true)} disabled={!vacation}><VacationIcon size={15} />Out of office{awayNote && <span className="sidebar-dot" aria-label="on" />}</button>
          <button className="sidebar-link" onClick={() => setFiltersOpen(true)}><FilterIcon size={15} />Filters</button>
          <button className="sidebar-link" onClick={() => setSecurityOpen(true)}><ShieldCheck size={15} />Security</button>
          <button className="sidebar-link" onClick={() => setEncryptionOpen(true)}><Lock size={15} />Encryption</button>
          {files && <button className="sidebar-link" onClick={() => setFilesOpen(true)}><HardDrive size={15} />Files</button>}
          <ThemeSwitch />
          <button className="sidebar-link" onClick={onLogout}><LogOut size={15} />Sign out</button>
        </div>
      </aside>

      <section className="mailbox">
        <header className="topbar">
          <IconButton label="Folders" className="mobile-only" onClick={() => setView('folders')}><MenuIcon size={18} /></IconButton>
          <form className="search" onSubmit={search} role="search">
            <Search size={16} />
            <input ref={searchRef} value={query} onChange={(e) => setQuery(e.target.value)} placeholder={`Search ${current ? folderLabel(current) : 'mail'}`} aria-label="Search mail" />
            {list.query && <button type="button" className="clear" aria-label="Clear search" onClick={() => { setQuery(''); show({ folder, query: '', meaning: false }); }}><X size={14} /></button>}
            {organize?.search_enabled && !current?.owner && <button type="button" className={`meaning ${byMeaning ? 'on' : ''}`} aria-pressed={byMeaning} aria-label="By meaning" title={byMeaning ? 'Searching by meaning (click for words)' : 'Search by words (click to search by meaning)'} onClick={() => setByMeaning(!byMeaning)}><Sparkles size={13} /><span>By meaning</span></button>}
          </form>
          <IconButton label="Refresh" onClick={refresh}><RefreshCw size={16} className={loading ? 'spin' : ''} /></IconButton>
        </header>
        {awayNote && <div className="away-banner"><VacationIcon size={15} /><span>{awayNote}</span><button className="link" onClick={() => setVacationOpen(true)}>Change</button></div>}
        {syncError && !offline && <div className="away-banner" role="status"><AlertTriangle size={15} /><span>Could not refresh: {syncError}</span><button className="link" onClick={refresh}>Try again</button></div>}
        <div className="toolbar">
          <label className="tick"><input type="checkbox" aria-label="Select all" checked={allChecked} ref={(el) => { if (el) el.indeterminate = checkedRows.length > 0 && !allChecked; }} onChange={(e) => setChecked(e.target.checked ? messages.map(refKey) : [])} /></label>
          {checkedRows.length > 0 ? (
            <div className="bulk">
              <span>{checkedRows.length} selected</span>
              {!shared && <IconButton label="Archive (e)" onClick={() => act('archive', checkedRows)}><Archive size={16} /></IconButton>}
              {allowed(current, 'delete') && <IconButton label="Delete (#)" onClick={() => act('delete', checkedRows)}><Trash2 size={16} /></IconButton>}
              {!shared && <>
                <IconButton label="Junk (!)" onClick={() => act('junk', checkedRows)}><AlertOctagon size={16} /></IconButton>
                <Menu label="Move to…" icon={<FolderInput size={16} />}>{(close) => moveItems(checkedRows, close)}</Menu>
              </>}
              {allowed(current, 'mark_read') && <>
                {/* A phone has room for the one that changes something. */}
                <IconButton label="Mark read" className={checkedRows.some((m) => !hasFlag(m.flags, '\\Seen')) ? '' : 'when-wide'} onClick={() => act('mark_read', checkedRows)}><MailOpen size={16} /></IconButton>
                <IconButton label="Mark unread" className={checkedRows.some((m) => !hasFlag(m.flags, '\\Seen')) ? 'when-wide' : ''} onClick={() => act('mark_unread', checkedRows)}><Mail size={16} /></IconButton>
              </>}
              {allowed(current, 'flag') && <IconButton label="Star" onClick={() => act('flag', checkedRows)}><Star size={16} /></IconButton>}
            </div>
          ) : (
            <strong className="folder-title">{list.query ? `${list.meaning ? 'Closest to' : 'Results for'} “${list.query}”` : current ? folderLabel(current) : folder}</strong>
          )}
          {folder === 'INBOX' && suggested > 0 && !checkedRows.length && <button className="accept-all" onClick={acceptAll} title="Move every suggested message to its suggested folder"><FolderInput size={14} />Move {suggested} suggested</button>}
          <span className="total">{total ? `${messages.length < total ? `${messages.length} of ` : ''}${total}` : ''}</span>
        </div>
        <div className="message-list" role="list" aria-label="Messages" aria-busy={loading} tabIndex={-1} ref={listEl}>
          {messages.map((m) => {
            const key = refKey(m);
            const from = splitAddress(m.from);
            const unread = !hasFlag(m.flags, '\\Seen');
            const starred = hasFlag(m.flags, '\\Flagged');
            const ticked = checked.includes(key);
            return (
              <div key={key} data-ref={key} role="listitem" className={`row ${unread ? 'unread' : ''} ${openIs(m) ? 'selected' : ''} ${ticked ? 'checked' : ''}`}>
                <label className="tick"><input type="checkbox" aria-label={`Select ${m.subject || 'message'}`} checked={ticked} onChange={(e) => setChecked(e.target.checked ? [...checked, key] : checked.filter((other) => other !== key))} /></label>
                <button className={`star ${starred ? 'on' : ''}`} aria-label={starred ? 'Unstar' : 'Star'} aria-pressed={starred} disabled={!allowed(current, 'flag')} onClick={() => act(starred ? 'unflag' : 'flag', [m])}><Star size={15} /></button>
                <button className="row-main" onClick={() => openMessage(m)}>
                  {outgoing
                    ? <span className="from" title={m.to}>To: {recipients(m.to)}</span>
                    : <span className="from" title={from.address}>{from.name || '(unknown)'}</span>}
                  <span className="date">{m.has_attachments && <Paperclip size={12} aria-label="Has attachments" />}{formatListDate(m.internal_date)}</span>
                  <span className="subject">{m.subject || '(no subject)'}</span>
                  <span className="snippet">{m.snippet}</span>
                </button>
                {(m.labels?.length || m.suggestion) ? (
                  <div className="row-extra">
                    <LabelChips labels={m.labels || []} onRemove={can(current, 'w') ? (label) => removeLabel(m, label) : undefined} />
                    {m.suggestion && <div className="suggestion-chip"><button className="chip-move" onClick={() => resolveSuggestion(m, 'accept')} title={`Suggested from ${methodLabel[m.suggestion.method]}`}><FolderInput size={12} />{m.suggestion.folder}</button><button className="chip-dismiss" onClick={() => resolveSuggestion(m, 'dismiss')} aria-label="Not this folder" title="Not this folder"><X size={12} /></button></div>}
                  </div>
                ) : null}
              </div>
            );
          })}
          {!list.loaded && (listError
            ? <div className="empty-list" role="alert"><p>{listError}</p><button className="secondary" onClick={() => syncList()}>Try again</button></div>
            : <div className="empty-list part-loading" role="status">Loading…</div>)}
          {list.loaded && messages.length === 0 && total === 0 && <div className="empty-list">{list.query ? 'No messages match your search.' : 'No messages here.'}</div>}
          {messages.length < total && <button className="load-more" disabled={loading} onClick={loadMore}>{loading ? 'Loading…' : `Load ${Math.min(PAGE, total - messages.length)} more`}</button>}
        </div>
        {canSend && <button className="compose-float" aria-label="Compose" title="Compose" onClick={() => setCompose({})}><PenSquare size={20} /></button>}
      </section>

      {mode === 'calendar' && <Part title="Calendar"><CalendarView api={api} flash={flash} onShowFolders={() => setView('folders')} /></Part>}
      {mode === 'tasks' && <Part title="Tasks"><TasksView api={api} flash={flash} onShowFolders={() => setView('folders')} /></Part>}
      {mode === 'notes' && <Part title="Notes"><NotesView api={api} flash={flash} onShowFolders={() => setView('folders')} /></Part>}
      <article className="reader">
        {open ? (
          <>
            <div className="reader-actions">
              <IconButton label="Back" className="mobile-only" onClick={() => { setView('list'); focusRow(open); }}><ChevronLeft size={18} /></IconButton>
              {canSend && (openFolder?.special_use === '\\Drafts' || hasFlag(openFlags, '\\Draft')
                ? <button className="secondary small-button" disabled={!selected} onClick={() => selected && startCompose(draftSeed(api, selected, selected.folder))}><Pencil size={14} />Edit draft</button>
                : <>
                  <IconButton label="Reply (r)" disabled={!selected} onClick={() => answer('reply')}><Reply size={16} /></IconButton>
                  <IconButton label="Reply all (a)" className="when-wide" disabled={!selected} onClick={() => answer('all')}><ReplyAll size={16} /></IconButton>
                  <IconButton label="Forward (f)" className="when-wide" disabled={!selected} onClick={() => answer('forward')}><Forward size={16} /></IconButton>
                  <span className="divider when-wide" />
                </>)}
              {openRef && <>
                {!openFolder?.owner && <IconButton label="Archive (e)" onClick={() => act('archive', [openRef])}><Archive size={16} /></IconButton>}
                {allowed(openFolder, 'delete') && <IconButton label="Delete (#)" onClick={() => act('delete', [openRef])}><Trash2 size={16} /></IconButton>}
                {!openFolder?.owner && <>
                  <IconButton label="Junk (!)" className="when-wide" onClick={() => act('junk', [openRef])}><AlertOctagon size={16} /></IconButton>
                  <Menu label="Move to…" icon={<FolderInput size={16} />} className="when-wide">{(close) => moveItems([openRef], close)}</Menu>
                </>}
                {allowed(openFolder, 'flag') && <IconButton label={hasFlag(openFlags, '\\Flagged') ? 'Unstar (s)' : 'Star (s)'} active={hasFlag(openFlags, '\\Flagged')} onClick={() => act(hasFlag(openFlags, '\\Flagged') ? 'unflag' : 'flag', [openRef])}><Star size={16} /></IconButton>}
                {allowed(openFolder, 'mark_unread') && <IconButton label="Mark unread (u)" className="when-wide" onClick={() => markUnread(openRef)}><Mail size={16} /></IconButton>}
                <span className="spacer" />
                <Menu label="More" icon={<MoreHorizontal size={16} />} right onOpen={() => setMoreMoves(false)}>
                  {(close) => (moreMoves ? moveItems([openRef], close) : <>
                    {canSend && selected && <>
                      <button role="menuitem" className="when-narrow" onClick={() => { close(); answer('all'); }}><ReplyAll size={14} />Reply all</button>
                      <button role="menuitem" className="when-narrow" onClick={() => { close(); answer('forward'); }}><Forward size={14} />Forward</button>
                    </>}
                    {!openFolder?.owner && <>
                      <button role="menuitem" className="when-narrow" onClick={() => setMoreMoves(true)}><FolderInput size={14} />Move to…</button>
                      <button role="menuitem" className="when-narrow" onClick={() => { close(); act('junk', [openRef]); }}><AlertOctagon size={14} />Junk</button>
                    </>}
                    {allowed(openFolder, 'mark_unread') && <button role="menuitem" className="when-narrow" onClick={() => { close(); markUnread(openRef); }}><Mail size={14} />Mark unread</button>}
                    <button role="menuitem" onClick={() => { close(); setRawFor(openRef); }}><Code2 size={14} />View source</button>
                    <a role="menuitem" href={`${folderPath(openRef.folder)}/messages/${openRef.uid}/raw?download=1`} download onClick={close}><Download size={14} />Download .eml</a>
                  </>)}
                </Menu>
              </>}
            </div>
            <div className="reader-scroll" key={`${open.folder}/${open.uid}`}>
              {!selected && <>
                {open.subject && <p className="subject-line">{open.subject}</p>}
                {open.error
                  ? <div className="reader-error" role="alert"><p>{open.error}</p><button className="secondary" onClick={retryOpen}>Try again</button></div>
                  : <p className="muted part-loading" role="status">Loading…</p>}
              </>}
              {selected && <>
                {openRow?.suggestion && (
                  <div className="suggestion-banner"><FolderInput size={16} /><span>Suggested folder: <strong>{openRow.suggestion.folder}</strong>, based on {methodLabel[openRow.suggestion.method]}.</span><button onClick={() => resolveSuggestion(openRow, 'accept')}>Move</button><button onClick={() => resolveSuggestion(openRow, 'dismiss')}>Not this</button></div>
                )}
                <h1 className="subject-line" tabIndex={-1} ref={headingRef}>{selected.subject || '(no subject)'}</h1>
                <LabelChips labels={selected.labels} onRemove={can(openFolder, 'w') ? (label) => removeLabel(selected, label) : undefined} />
                <div className="message-head">
                  <div className="avatar" aria-hidden="true">{(splitAddress(selected.from).name || '?').charAt(0).toUpperCase()}</div>
                  <div className="head-text">
                    <div><strong>{splitAddress(selected.from).name}</strong> <span className="muted">&lt;{splitAddress(selected.from).address}&gt;</span> <button className="link small" onClick={() => setContacts({ name: splitAddress(selected.from).name, email: splitAddress(selected.from).address })}>Add to contacts</button></div>
                    <div className="muted small">To {selected.to || address}{selected.cc && <> · Cc {selected.cc}</>}</div>
                    {selected.reply_to && selected.reply_to !== selected.from && <div className="muted small">Reply to {selected.reply_to}</div>}
                  </div>
                  <time className="muted small" title={selected.date}>{formatFullDate(selected.internal_date)}</time>
                </div>
                {!openFolder?.owner && <AiPanel api={api} folder={selected.folder} message={selected} organize={organize} onLabelsChanged={() => reloadMessage(selected)} onOpenSettings={() => setOrganizing(true)} onSaveContact={setContacts} />}
                {selected.invitation && <InvitationCard api={api} folder={selected.folder} uid={selected.uid} invitation={selected.invitation} />}
                {selected.booking && <BookingCard api={api} booking={selected.booking} />}
                {selected.protection && <ProtectedMessage crypto={crypto} folder={selected.folder} uid={selected.uid} protection={selected.protection} from={selected.from} textBody={selected.text_body} />}
                {selected.protection && ENCRYPTED.has(selected.protection) ? null : <>
                {selected.html_body && selected.has_remote_content && <div className="remote-banner"><ImageIcon size={16} /><span>Remote images are blocked to protect your privacy.</span><button onClick={loadRemoteContent}>Load images</button></div>}
                {selected.html_body
                  ? <iframe className="html-message" title="Message" sandbox="allow-popups allow-popups-to-escape-sandbox" srcDoc={selected.html_body} />
                  : <pre className="text-message">{selected.text_body}</pre>}
                <Attachments folder={selected.folder} uid={selected.uid} attachments={selected.attachments} />
                </>}
                {!openFolder?.owner && organize?.search_enabled && <RelatedPanel api={api} folder={selected.folder} uid={selected.uid} onOpen={openRelated} />}
              </>}
            </div>
          </>
        ) : (
          <div className="empty"><Mail size={32} /><p>Select a message</p><small>Shortcuts: j/k next and previous · e archive · # delete · s star · / search{canSend ? ' · c compose · r reply · a reply all · f forward' : ''}</small></div>
        )}
      </article>

      {compose && (
        <ComposeWindow
          key={JSON.stringify(compose.source ?? compose.draft_uid ?? 'new')}
          api={api}
          from={address}
          seed={compose}
          prefs={prefs}
          identities={identities}
          onClose={(note) => { setCompose(null); if (note) { flash(note); mailWritten(); } }}
          onSent={sent}
          crypto={crypto}
        />
      )}
      <div className="toast-region" role="status">
        {notice && (
          <div className={`toast ${notice.error ? 'error' : ''}`} role={notice.error ? 'alert' : undefined}>
            <span>{notice.text}</span>
            {notice.action && <button className="toast-action" onClick={notice.action.run}>{notice.action.label}</button>}
            {notice.error && <button className="toast-close" aria-label="Dismiss" title="Dismiss" onClick={() => setNotice(null)}><X size={14} /></button>}
          </div>
        )}
      </div>
      {composeSettings && <Part title="Compose settings" onClose={() => setComposeSettings(false)}><ComposeSettingsDialog api={api} prefs={prefs} identities={identities} onClose={() => setComposeSettings(false)} onSaved={loadComposeSettings} onOpenDraft={(f, uid) => { setComposeSettings(false); openDraft(f, uid); }} /></Part>}
      {organizing && <Part title="Organize my mail" onClose={() => setOrganizing(false)}><OrganizeDialog api={api} onClose={() => setOrganizing(false)} onSaved={() => { refresh(); loadOrganize(); }} /></Part>}
      {prompt && <PromptDialog key={prompt.title} {...prompt} />}
      {sharing !== null && <FolderShareDialog api={api} folder={sharing} onClose={() => setSharing(null)} />}
      {calendars && <CalendarsDialog api={api} onClose={() => setCalendars(false)} />}
      {securityOpen && <SecurityDialog api={api} address={address} onClose={() => setSecurityOpen(false)} />}
      {encryptionOpen && <Part title="Encryption" onClose={() => setEncryptionOpen(false)}><EncryptionDialog crypto={crypto} onClose={() => setEncryptionOpen(false)} /></Part>}
      {cryptoPrompt}
      {filesOpen && <Part title="Files" onClose={() => setFilesOpen(false)}><FilesDialog address={address} onClose={() => setFilesOpen(false)} /></Part>}
      {contacts !== false && <Part title="Contacts" onClose={() => setContacts(false)}><ContactsDialog api={api} seed={contacts} onClose={() => setContacts(false)} onWrite={(to, name) => { setContacts(false); if (canSend) startCompose({ to: name ? `${name} <${to}>` : to }); }} /></Part>}
      {vacationOpen && vacation && <VacationDialog api={api} initial={vacation} onClose={() => setVacationOpen(false)} onSaved={setVacation} />}
      {filtersOpen && <FiltersDialog api={api} folders={folders} labels={organize?.labels ?? []} onClose={() => setFiltersOpen(false)} />}
      {rawFor && <RawDialog api={api} folder={rawFor.folder} uid={rawFor.uid} onClose={() => setRawFor(null)} />}
    </main>
  );
}

// ---------------------------------------------------------------------------
// Sign-in

/** Why a single sign-on attempt came back without a session. */
const ssoErrors: Record<string, string> = {
  no_mailbox: 'That account has no mailbox here. Ask your administrator.',
  unverified: 'Your sign-in provider has not verified that email address.',
  cancelled: 'Sign-in was cancelled.',
  expired: 'That sign-in took too long or was already used. Try again.',
  provider: 'The sign-in provider could not be reached or refused the sign-in. Try again, or use your password.',
};

function App() {
  const [address, setAddress] = useState<string | null | undefined>(undefined);
  const [setupRequired, setSetupRequired] = useState(false);
  const [canSend, setCanSend] = useState(false);
  const [files, setFiles] = useState(false);
  const [loginAddress, setLoginAddress] = useState('');
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ enabled: boolean; label: string } | null>(null);
  const api = useApi(useCallback(() => setAddress(null), []), useCallback(() => setSetupRequired(true), []));

  const offline = useOffline();
  const starting = address === undefined;
  useEffect(() => {
    // Not reaching the server is not being signed out: ask again once it is back.
    if (!starting || offline) return;
    api<{ address: string; can_send: boolean; two_factor_setup: boolean; files: boolean }>('/api/session').then((s) => { setCanSend(s.can_send); setFiles(Boolean(s.files)); setSetupRequired(s.two_factor_setup); setAddress(s.address); }).catch((err) => { if (!(err instanceof ApiError && err.status === 0)) setAddress(null); });
  }, [api, starting, offline]);

  useEffect(() => {
    api<{ enabled: boolean; label: string }>('/api/oidc').then(setSso).catch(() => undefined);
    // Back from the provider without signing in: say why, once.
    const reason = new URLSearchParams(window.location.search).get('sso_error');
    if (reason) {
      setError(ssoErrors[reason] ?? ssoErrors.provider);
      window.history.replaceState(null, '', '/');
    }
  }, [api]);

  async function login(event: React.FormEvent) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      const session = await api<{ address: string; can_send: boolean; two_factor_setup: boolean; files: boolean }>('/api/login', { method: 'POST', body: JSON.stringify({ address: loginAddress, password, ...(needCode ? { code } : {}) }) });
      setPassword('');
      setCode('');
      setNeedCode(false);
      setCanSend(session.can_send);
      setFiles(Boolean(session.files));
      setSetupRequired(session.two_factor_setup);
      setAddress(session.address);
    } catch (err) {
      if (err instanceof ApiError && err.message === 'two_factor') {
        setNeedCode(true);
      } else if (err instanceof ApiError && err.status === 429) {
        setError(err.message);
      } else {
        setError(needCode ? 'That code is not right. Try the newest one, or a recovery code.' : 'Invalid mailbox or password');
        setCode('');
      }
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    await api('/api/logout', { method: 'POST' }).catch(() => undefined);
    setAddress(null);
  }

  if (address === undefined) return <div className="boot">Loading…</div>;
  if (!address) {
    return (
      <main className="login-shell">
        <form className="login-panel" onSubmit={login}>
          <div className="brand"><div className="logo">rM</div><div><strong>rMail</strong><span>Webmail</span></div></div>
          <label className="field"><span>Mailbox</span><input value={loginAddress} onChange={(e) => setLoginAddress(e.target.value)} placeholder="you@example.com" autoComplete="username" autoFocus /></label>
          <label className="field"><span>Password</span><input value={password} onChange={(e) => setPassword(e.target.value)} type="password" autoComplete="current-password" disabled={needCode} /></label>
          {needCode && (
            <label className="field"><span>Code from your authenticator app</span>
              <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" placeholder="123456 or a recovery code" autoFocus />
            </label>
          )}
          {error && <p className="error">{error}</p>}
          <button type="submit" className="primary" disabled={busy || (needCode && !code.trim())}>{busy ? 'Signing in…' : needCode ? 'Verify' : 'Sign in'}</button>
          {needCode && <button type="button" className="link" onClick={() => { setNeedCode(false); setCode(''); setPassword(''); setError(''); }}>Start over</button>}
          {sso?.enabled && !needCode && <>
            <div className="login-or"><span>or</span></div>
            <a className="button sso-button" href="/api/oidc/start">{sso.label}</a>
          </>}
        </form>
      </main>
    );
  }
  if (setupRequired) {
    const recheck = () => api<{ two_factor_setup: boolean }>('/api/session').then((s) => setSetupRequired(s.two_factor_setup)).catch(() => undefined);
    return <main className="login-shell"><SecurityDialog api={api} address={address} required onClose={logout} onChanged={recheck} /></main>;
  }
  return <Mailbox api={api} address={address} canSend={canSend} files={files} onLogout={logout} />;
}

function OfflineBar() {
  const offline = useOffline();
  return <div className="offline-region" role="status">{offline && <div className="offline-bar"><WifiOff size={15} />Offline. Trying to reach the server again…</div>}</div>;
}

document.addEventListener('keydown', ignoreHeldEnter, true);
createRoot(document.getElementById('root')!).render(<><OfflineBar /><App /></>);
