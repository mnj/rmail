import React, { useEffect, useId, useImperativeHandle, useLayoutEffect, useRef, useState } from 'react';
import { flushSync } from 'react-dom';
import { CalendarClock, ChevronDown, Link2, Lock, Minus, Paperclip, PenSquare, Send, Sparkles, Trash2, Type, X } from 'lucide-react';
import { FileListing, Linked, uploadAsLink } from './filelinks';
import { Crypto } from './crypto/hook';
import { Chosen, Technology, encrypts, protect, technologies } from './crypto/compose';
import { cleanHtml, fetchRaw } from './crypto/content';
import { Protection, changedInWindow, changedNote, isSealed, onceKnown, openDraft, protectionOf, protectionOfAnswer, uploadsOf } from './crypto/draft';
import { REWRITE_STYLES, RewriteStyle, assist, attachTextareaGhost, ghostTextPlugin, insertIntoTextarea } from './assist';
import { EditorHandle, EditorPlugin, RichEditor, escapeHtml, textToHtml } from './editor';
import {
  Api, ApiError, Attachment, ComposePrefs, Contact, Identity, MessageDetail, SendResult, addressList, addressParts, entriesBefore, formatAddress, formatFullDate, formatSize, otherRecipients, splitAddress, trimLines,
} from './types';
import { Stored, Upload, filesAfterSave } from './draftfiles';
import { Sender, resolveSender, senderNote, senderOf, senderProblem, shortSender, usualIdentity } from './identity';
import { answerTo } from './mail/sender';
import { UNANSWERED, leftBehind, notSent } from './sent';
import { FORWARDED, aroundSignature, changeSignature, signatureText, withSignature } from './signature';
import { useBack } from './ui';

/** Until the server's own limit is known. */
const DEFAULT_MAX_BYTES = 10 * 1024 * 1024;
/** Seconds between automatic draft saves while there are unsaved changes. */
const AUTOSAVE_SECONDS = 20;
/** Seconds after which one need not wait any longer for a message to be sent. */
const PATIENCE_SECONDS = 30;
/** Longest selection a rewrite takes (rmail_common::compose_ai::MAX_SELECTION_CHARS). */
const MAX_REWRITE_CHARS = 4000;

/** What to wait for. Said until it is over. */
const READING = 'Wait until the files have been attached.';
const UPLOADING = 'Wait until the file has been uploaded, or remove it.';
const ON_ITS_WAY = 'Wait until the message has been sent.';

type Format = 'html' | 'text';
/** Selected text, and how to replace exactly it later (false when it has changed since). */
type SelectedText = { text: string; replace: (text: string) => boolean };
/** An AI rewrite of the selection, shown before it replaces anything. */
type Rewrite = { style: RewriteStyle; label: string; selection: SelectedText; result: string | null; error: string; controller: AbortController };

/** What the compose window starts from: blank, a reply, a forward or a draft. */
export type ComposeSeed = {
  /** Who a draft is from. Without it: from the user's usual address. */
  from?: string;
  to?: string; cc?: string; bcc?: string; subject?: string;
  /** The body as plain text, and as editor HTML when there is any. */
  text?: string; html?: string;
  /** A draft keeps its format; otherwise the user's default applies. */
  format?: Format;
  in_reply_to?: string; references?: string;
  stored?: Stored[];
  /** Files that are nowhere on the server as they are. */
  uploads?: Upload[];
  source?: { folder: string; uid: number; kind: 'reply' | 'forward' };
  /** The saved draft this continues, its folder and the UIDVALIDITY of that. */
  draft_uid?: number;
  draft_uidvalidity?: number;
  draft_folder?: string;
  /** What to say about it at the start. */
  note?: string;
  /** How a draft is to be protected, and what to say about that. */
  security?: Chosen; technology?: Technology | null;
  /** That is only so because it was not known which keys the user has. */
  assumed?: boolean;
  changed?: string;
};

/**
 * What was typed and chosen in a window that failed, to go on with in a new
 * one. Also how it was to be protected: it must not go out open for that.
 */
export type Typed = {
  to: string; cc: string; bcc: string; subject: string; format: Format; text: string; html: string;
  sender: Sender; security: Chosen; technology: Technology | null; assumed: boolean;
  uploads: Upload[]; stored: Stored[]; links: Linked[];
  draft: { uid?: number; uidvalidity?: number; folder?: string }; drafts: Set<string>;
  /** The server had it, to be sent, and has not said what became of it. */
  unanswered: boolean;
};

/** A message being written whose window goes with the session, and whose it is. */
export type Writing = { address: string; seed: ComposeSeed; typed: Typed };

const prefixed = (subject: string, prefix: 'Re' | 'Fwd') =>
  new RegExp(`^${prefix}:`, 'i').test(subject.trim()) ? subject.trim() : `${prefix}: ${subject.trim()}`;

/** The original's HTML cleaned for the editor (inline images included, remote ones only if the user loaded them). */
async function sourceHtml(api: Api, folder: string, uid: number, remote: boolean): Promise<string | null> {
  try {
    const result = await api<{ html: string | null }>(`/api/folders/${encodeURIComponent(folder)}/messages/${uid}/compose${remote ? '?remote_content=1' : ''}`);
    return result.html;
  } catch {
    return null;
  }
}

/** Seed for replying to `message`; reply-all adds the other recipients, never yourself. */
export async function replySeed(api: Api, message: MessageDetail, folder: string, self: string, all: boolean, crypto: Pick<Crypto, 'state'>, remote = false): Promise<ComposeSeed> {
  const answers = answerTo(message);
  const others = all ? otherRecipients(message, self, answers) : [];
  const intro = `On ${formatFullDate(message.internal_date)}, ${message.from} wrote:`;
  const original = message.html_body ? await sourceHtml(api, folder, message.uid, remote) : null;
  return {
    to: answers.join(', '),
    note: answers.length ? undefined : 'The message has no valid address to answer to. Add a recipient.',
    cc: others.join(', '),
    subject: prefixed(message.subject, 'Re'),
    text: `\n\n${intro}\n${message.text_body.split('\n').map((line) => `> ${line}`).join('\n')}\n`,
    html: `<div><br></div><div>${escapeHtml(intro)}</div><blockquote type="cite">${original || textToHtml(message.text_body)}</blockquote>`,
    in_reply_to: message.message_id || undefined,
    references: [message.references, message.message_id].filter(Boolean).join(' ') || undefined,
    source: { folder, uid: message.uid, kind: 'reply' },
    ...protectionOfAnswer(message, crypto.state && technologies(crypto)),
  };
}

export async function forwardSeed(api: Api, message: MessageDetail, folder: string, remote = false): Promise<ComposeSeed> {
  const head: [string, string][] = [['From', message.from], ['Date', formatFullDate(message.internal_date)], ['Subject', message.subject], ['To', message.to]];
  if (message.cc) head.push(['Cc', message.cc]);
  const original = message.html_body ? await sourceHtml(api, folder, message.uid, remote) : null;
  return {
    subject: prefixed(message.subject, 'Fwd'),
    text: `\n\n${FORWARDED}\n${head.map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${message.text_body}\n`,
    html: `<div><br></div><div>${FORWARDED}</div>${head.map(([k, v]) => `<div>${k}: ${escapeHtml(v)}</div>`).join('')}<div><br></div>${original || textToHtml(message.text_body)}`,
    // Inline images travel in the HTML; only real attachments are re-attached.
    stored: message.attachments.map((a: Attachment) => ({ folder, uid: message.uid, uidvalidity: message.uidvalidity, index: a.index, filename: a.filename, size: a.size })),
    source: { folder, uid: message.uid, kind: 'forward' },
  };
}

/** Continue editing a saved draft, in the format it was saved in and to be protected as was chosen. */
export async function draftSeed(api: Api, message: MessageDetail, folder: string, crypto: Crypto): Promise<ComposeSeed> {
  const seed: ComposeSeed = {
    from: message.from, to: message.to, cc: message.cc, bcc: message.bcc, subject: message.subject,
    in_reply_to: message.in_reply_to || undefined, references: message.references || undefined,
    draft_uid: message.uid, draft_uidvalidity: message.uidvalidity, draft_folder: folder,
    changed: changedNote(message),
  };
  if (isSealed(message)) {
    const { shown, signed } = await openDraft(crypto, message, () => fetchRaw(folder, message.uid));
    return {
      ...seed, ...protectionOf(message, signed),
      text: shown.text, html: shown.html ? cleanHtml(shown) : undefined, format: shown.html ? 'html' : 'text', uploads: uploadsOf(shown),
    };
  }
  const html = message.html_body ? await sourceHtml(api, folder, message.uid, true) : null;
  return {
    ...seed, ...protectionOf(message),
    text: message.text_body, html: html ?? undefined, format: html ? 'html' : 'text',
    stored: message.attachments.map((a) => ({ folder, uid: message.uid, uidvalidity: message.uidvalidity, index: a.index, filename: a.filename, size: a.size })),
  };
}

/**
 * Plain text from the editor's HTML, keeping where links go: a link whose
 * text is not its address gets the address after it (a reopened draft's
 * file links, say, would otherwise lose their URLs).
 */
function htmlToTextWithLinks(html: string): string {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  for (const link of Array.from(doc.querySelectorAll('a[href]'))) {
    const href = link.getAttribute('href') || '';
    if (/^(https?:|mailto:)/i.test(href) && link.textContent?.trim() !== href.replace(/^mailto:/i, '')) {
      link.after(doc.createTextNode(` <${href}>`));
    }
  }
  for (const br of Array.from(doc.querySelectorAll('br'))) br.replaceWith(doc.createTextNode('\n'));
  for (const block of Array.from(doc.querySelectorAll('p, div, li, h1, h2, h3, h4, h5, h6, blockquote, tr, pre'))) {
    if (block.tagName === 'LI') block.prepend(doc.createTextNode('- '));
    block.append(doc.createTextNode('\n'));
  }
  // What is quoted is marked as in a plain message; the innermost comes last in the document.
  for (const quote of Array.from(doc.querySelectorAll('blockquote')).reverse()) {
    quote.textContent = `${(quote.textContent || '').trim().split('\n').map((line) => `> ${line}`).join('\n')}\n`;
  }
  return trimLines((doc.body.textContent || '').replace(/\u00a0/g, ' ')).trim();
}

function readFile(file: File): Promise<Upload> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = String(reader.result);
      resolve({ filename: file.name, content_type: file.type || 'application/octet-stream', data: result.slice(result.indexOf(',') + 1), size: file.size });
    };
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

const signatureHtml = (identity?: Identity) =>
  identity && (identity.html_signature || identity.text_signature)
    ? `<div data-rmail-signature="1"><div>-- </div>${identity.html_signature || textToHtml(identity.text_signature)}</div>`
    : '';
/** The signatures that a text can have: that of an identity, and what is left of its formatted one in plain text. */
const textSignatures = (identities: Identity[]) => identities.flatMap((one) => [one.text_signature, htmlToTextWithLinks(one.html_signature)]);

/** An address field that suggests people from the address books and recent recipients while typing. */
function AddressInput({ api, label, value, onChange, autoFocus, lang, describedBy }: { api: Api; label: string; value: string; onChange: (value: string) => void; autoFocus?: boolean; lang?: string; describedBy?: string }) {
  const [suggestions, setSuggestions] = useState<Contact[]>([]);
  const [active, setActive] = useState(0);
  const timer = useRef<number | undefined>(undefined);
  const query = (text: string) => addressParts(text).pop()!.trim().replace(/^"/, '');
  // As high as what is in it, so that every recipient is seen; where CSS cannot do that, from here.
  const field = useRef<HTMLTextAreaElement>(null);
  useLayoutEffect(() => {
    const el = field.current!;
    if (CSS.supports('field-sizing', 'content')) return;
    const fit = () => { el.style.height = 'auto'; el.style.height = `${el.scrollHeight}px`; };
    fit();
    const watch = new ResizeObserver(fit);
    watch.observe(el);
    return () => watch.disconnect();
  }, [value]);

  function changed(text: string) {
    onChange(text);
    window.clearTimeout(timer.current);
    const q = query(text);
    if (q.length < 1) { setSuggestions([]); return; }
    timer.current = window.setTimeout(() => {
      api<Contact[]>(`/api/contacts?q=${encodeURIComponent(q)}`)
        .then((list) => {
          const chosen = addressList(text).map((a) => splitAddress(a).address.toLowerCase());
          setSuggestions(list.filter((c) => !chosen.slice(0, -1).includes(c.email.toLowerCase())));
          setActive(0);
        })
        .catch(() => setSuggestions([]));
    }, 120);
  }

  function choose(contact: Contact) {
    onChange([...entriesBefore(value), formatAddress(contact.name, contact.email)].join(', ') + ', ');
    setSuggestions([]);
  }

  return (
    <label className="address-field">
      <span>{label}</span>
      <textarea
        ref={field}
        rows={1}
        value={value}
        lang={lang}
        onChange={(e) => changed(e.target.value.replace(/\s*[\r\n]+\s*/g, ', '))}
        onBlur={() => window.setTimeout(() => setSuggestions([]), 150)}
        onKeyDown={(e) => {
          // It has lines, but none of its own making.
          if (!suggestions.length) { if (e.key === 'Enter' && !e.ctrlKey && !e.metaKey) e.preventDefault(); return; }
          if (e.key === 'ArrowDown') { e.preventDefault(); setActive((active + 1) % suggestions.length); }
          else if (e.key === 'ArrowUp') { e.preventDefault(); setActive((active - 1 + suggestions.length) % suggestions.length); }
          else if (e.key === 'Enter' || e.key === 'Tab') { if (!e.ctrlKey && !e.metaKey) { e.preventDefault(); choose(suggestions[active]); } }
          else if (e.key === 'Escape') { e.stopPropagation(); setSuggestions([]); }
        }}
        autoFocus={autoFocus}
        autoComplete="off"
        spellCheck={false}
        placeholder={label === 'To' ? 'name@example.com, …' : undefined}
        role="combobox"
        aria-expanded={suggestions.length > 0}
        aria-autocomplete="list"
        aria-label={label}
        aria-describedby={describedBy}
      />
      {suggestions.length > 0 && (
        <ul className="suggestions" role="listbox">
          {suggestions.map((contact, i) => (
            <li key={contact.email} role="option" aria-selected={i === active} className={i === active ? 'active' : ''} onMouseDown={(e) => { e.preventDefault(); choose(contact); }}>
              <strong>{contact.name || contact.email}</strong>{contact.name && <small>{contact.email}</small>}
              {contact.source === 'recent' && <em>recent</em>}
            </li>
          ))}
        </ul>
      )}
    </label>
  );
}

function localInput(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Suggested times for "send later": tomorrow morning and next Monday morning. */
function laterChoices(): [string, Date][] {
  const tomorrow = new Date();
  tomorrow.setDate(tomorrow.getDate() + 1);
  tomorrow.setHours(8, 0, 0, 0);
  const monday = new Date();
  monday.setDate(monday.getDate() + (((8 - monday.getDay()) % 7) || 7));
  monday.setHours(8, 0, 0, 0);
  const fmt = (d: Date) => d.toLocaleString(undefined, { weekday: 'short', hour: '2-digit', minute: '2-digit' });
  return [[`Tomorrow, ${fmt(tomorrow)}`, tomorrow], [`Monday, ${fmt(monday)}`, monday]];
}

/** For whoever wants to put another message in its place. */
export type ComposeHandle = {
  /** Save what is unsaved, if anything. `stuck`: not possible now, and why is in the window. */
  putAway: () => Promise<'saved' | 'nothing' | 'stuck'>;
  /** Whether that draft is the message being written, as it is or as it was saved before. */
  writes: (folder: string, uid: number) => boolean;
  typed: () => Typed;
  focus: () => void;
};

export function ComposeWindow({ api, from, seed, prefs, identities, onClose, onSent, crypto, minimized, full, onMinimize, handle, typed }: {
  api: Api; from: string; seed: ComposeSeed;
  /** What a window that failed had in it, in place of what the seed says. */
  typed?: Typed;
  prefs: ComposePrefs;
  /** Null as long as they are not known. */
  identities: Identity[] | null;
  onClose: (note?: string) => void;
  /** Sent, or saved; `replaced` is the draft that is gone with it, `problem` what did not go with it. */
  onSent: (result?: SendResult, replaced?: number, problem?: string) => void;
  /** Put aside: only a bar shows, and everything is kept. */
  minimized: boolean; onMinimize: (minimized: boolean) => void;
  /** It covers the screen (a phone), so Back puts it aside. */
  full: boolean;
  handle: React.Ref<ComposeHandle>;
  /** The user's keys, for signing and encrypting. */
  crypto?: Crypto;
}) {
  const kinds = crypto ? technologies(crypto) : [];
  /** Whose keys were in use when this was begun: with others nothing is encrypted without a word. */
  const seenKeys = useRef(crypto?.state?.publicKeys);
  seenKeys.current ??= crypto?.state?.publicKeys;
  const [security, setSecurity] = useState<Chosen>(typed?.security ?? seed.security ?? 'none');
  /** The kind of key it was chosen with; another one is only used when the user says so. */
  const [technology, setTechnology] = useState<Technology | null>(typed ? typed.technology : seed.technology ?? null);
  /** Nobody chose that yet: it goes when it turns out that there is no key for it. Not when that cannot be known. */
  const [assumed, setAssumed] = useState(typed?.assumed ?? Boolean(seed.assumed));
  useEffect(() => {
    if (!assumed || !crypto?.state) return;
    const known = onceKnown({ security, technology }, technologies(crypto));
    setAssumed(false);
    setSecurity(known.security);
    setTechnology(known.technology);
    // A copy that is saved already says that it is to be asked.
    if (draft.folder || busyRef.current === 'draft') touch();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [assumed, crypto?.state]);
  /** What there is to say about a draft that was changed elsewhere. */
  const [changed, setChanged] = useState(seed.changed);
  /** What was chosen elsewhere, once the user is told. */
  const seen = useRef<Protection | undefined>(seed.changed ? { security: seed.security ?? 'none', technology: seed.technology ?? null } : undefined);
  /** Another window has saved the draft since, to be protected more than here: that counts until the user says otherwise. */
  function takeOver(theirs: Protection) {
    seen.current = theirs;
    setAssumed(false);
    setSecurity(theirs.security);
    setTechnology(theirs.technology);
    setChanged(changedInWindow(theirs));
  }
  const gone = kinds.length > 0 && technology !== null && !kinds.includes(technology);
  const all = identities ?? [];
  const usual = usualIdentity(all, from);
  const [sender, setSender] = useState<Sender>(typed?.sender ?? { id: '', from: seed.from ?? '' });
  const resolved = resolveSender(sender, identities, from);
  const { identity, stranger } = resolved;
  const isDraft = seed.draft_uid !== undefined;
  const [format, setFormat] = useState<Format>(typed?.format ?? (seed.format || prefs.format));
  const [to, setTo] = useState(typed?.to ?? (seed.to || ''));
  const [cc, setCc] = useState(typed?.cc ?? (seed.cc || ''));
  const [bcc, setBcc] = useState(typed?.bcc ?? (seed.bcc || ''));
  const [showCopies, setShowCopies] = useState(Boolean(cc || bcc));
  const [subject, setSubject] = useState(typed?.subject ?? (seed.subject || ''));
  const [text, setText] = useState(() => {
    if (typed) return typed.text;
    if (isDraft) return seed.text || '';
    // New text: the signature goes above a quote.
    return signatureText(usual) + (seed.text || '');
  });
  const initialHtml = useRef(typed ? typed.html : isDraft ? seed.html || textToHtml(seed.text || '') : `<div><br></div>${signatureHtml(usual)}${seed.html || ''}`);
  const [uploads, setUploads] = useState<Upload[]>(typed?.uploads ?? seed.uploads ?? []);
  // Files too large to attach, sent as download links instead.
  const [linkSettings, setLinkSettings] = useState<FileListing | null>(null);
  const [links, setLinks] = useState<Linked[]>(typed?.links ?? []);
  const [offer, setOffer] = useState<File[] | null>(null);
  const [linking, setLinking] = useState<{ name: string; sent: number; size: number } | null>(null);
  useEffect(() => { api<FileListing>('/api/files').then(setLinkSettings).catch(() => setLinkSettings(null)); }, [api]);
  const [stored, setStored] = useState<Stored[]>(typed?.stored ?? (seed.stored || []));
  /** The draft this is saved as; `folder` once this window has saved it. */
  const [draft, setDraft] = useState<{ uid?: number; uidvalidity?: number; folder?: string }>(typed?.draft ?? { uid: seed.draft_uid, uidvalidity: seed.draft_uidvalidity });
  const draftUid = draft.uid;
  const [busy, setBusy] = useState<'send' | 'draft' | null>(null);
  /** On its way: what is changed now would not go with it, so nothing can be. */
  const sending = busy === 'send';
  /** The message on its way: what ends the waiting for it, and whether the server has been given it. */
  const way = useRef<{ stop: AbortController; asked: boolean } | null>(null);
  /** That takes long. Nothing ends it but the user, as large files need their time. */
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    if (!sending) return;
    const timer = window.setTimeout(() => setSlow(true), PATIENCE_SECONDS * 1000);
    return () => { window.clearTimeout(timer); setSlow(false); };
  }, [sending]);
  /** How many times files are being read, to be attached or for the text. */
  const reading = useRef(0);
  const fromNoteId = useId();
  const noteId = useId();
  const draftNoteId = useId();
  const [error, setError] = useState(typed?.unanswered ? UNANSWERED : '');
  /** As of the last render. */
  const said = useRef(error);
  said.current = error;
  const [savedAt, setSavedAt] = useState<Date | null>(null);
  const [laterOpen, setLaterOpen] = useState(false);
  const [laterValue, setLaterValue] = useState(() => localInput(laterChoices()[0][1]));
  const [dragging, setDragging] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const bodyRef = useRef<HTMLTextAreaElement>(null);
  const editorRef = useRef<EditorHandle>(null);
  /** Counts changes: what is typed while a save is under way is not in it. */
  const revision = useRef(typed ? 1 : 0);
  const savedRevision = useRef(0);
  const unsaved = () => revision.current !== savedRevision.current;
  /** Every draft this message has been, by folder and UID: the list may still show one that was replaced. */
  const [drafts] = useState(() => typed?.drafts ?? new Set(seed.draft_uid !== undefined && seed.draft_folder ? [`${seed.draft_uid}/${seed.draft_folder}`] : []));
  // AI writing suggestions: offered by the server and turned on by the user.
  const aiOn = Boolean(prefs.ai?.available && prefs.ai_suggestions);
  /** Nothing of a message that is to be encrypted goes to the AI service. */
  const aiHere = aiOn && (security === 'none' || security === 'sign');
  /** The subject for a suggestion, null when none is to be asked for. */
  const subjectRef = useRef<string | null>(null);
  subjectRef.current = aiHere ? subject : null;
  // The editor attaches plugins once, when it is created.
  const plugins = useRef<EditorPlugin[] | null>(null);
  plugins.current ??= aiOn ? [ghostTextPlugin(api, () => subjectRef.current)] : [];
  const [rewriteOpen, setRewriteOpen] = useState(false);
  const [rewrite, setRewrite] = useState<Rewrite | null>(null);
  const busyRef = useRef(busy);
  busyRef.current = busy;
  const total = uploads.reduce((sum, u) => sum + u.size, 0) + stored.reduce((sum, s) => sum + s.size, 0);
  const touch = () => { revision.current += 1; };

  useEffect(() => {
    // Replies start typing above the quote.
    if (!seed.to) return;
    if (format === 'html') editorRef.current?.focus('start');
    else if (bodyRef.current) { bodyRef.current.focus(); bodyRef.current.setSelectionRange(0, 0); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!aiOn || format !== 'text' || !bodyRef.current) return;
    return attachTextareaGhost(api, () => subjectRef.current, bodyRef.current);
  }, [aiOn, format, api]);

  /** The selection in whichever editor is showing. */
  function captureSelection(): SelectedText | null {
    if (format === 'html') return editorRef.current?.captureSelection() ?? null;
    const textarea = bodyRef.current;
    if (!textarea) return null;
    const [start, end] = [textarea.selectionStart, textarea.selectionEnd];
    const selected = textarea.value.slice(start, end);
    if (!selected.trim()) return null;
    return {
      text: selected,
      replace: (value) => {
        if (textarea.value.slice(start, end) !== selected) return false;
        insertIntoTextarea(textarea, value, start, end);
        return true;
      },
    };
  }

  async function runRewrite(style: RewriteStyle, label: string, selection: SelectedText | null) {
    setRewriteOpen(false);
    if (!aiHere) {
      setError('Nothing of a message that is to be encrypted goes to the writing suggestions service.');
      return;
    }
    if (!selection) {
      setError('Select the text to rewrite first.');
      return;
    }
    // The server refuses longer selections rather than rewriting only their
    // start, which would drop the rest on replace. UTF-16 length is at least
    // the character count the server checks.
    if (selection.text.trim().length > MAX_REWRITE_CHARS) {
      setError(`Select at most ${MAX_REWRITE_CHARS} characters to rewrite.`);
      return;
    }
    setError('');
    rewrite?.controller.abort();
    const controller = new AbortController();
    const settle = (change: Partial<Rewrite>) => setRewrite((current) => (current?.controller === controller ? { ...current, ...change } : current));
    setRewrite({ style, label, selection, result: null, error: '', controller });
    try {
      const text = await assist(api, { kind: 'rewrite', style, selection: selection.text, subject }, controller.signal);
      if (!controller.signal.aborted) settle(text.trim() ? { result: text } : { error: 'No rewrite came back; try again.' });
    } catch (err) {
      if (!controller.signal.aborted) settle({ error: (err as Error).message });
    }
  }

  function closeRewrite() {
    rewrite?.controller.abort();
    setRewrite(null);
  }

  function applyRewrite() {
    if (!rewrite?.result) return;
    if (!rewrite.selection.replace(rewrite.result)) {
      setRewrite({ ...rewrite, result: null, error: 'The selected text has changed; select it again.' });
      return;
    }
    touch();
    setRewrite(null);
  }

  /** The links to large files, after the message's own text. */
  const until = () => new Date(Math.min(...links.map((l) => l.expires)) * 1000).toLocaleDateString();
  const linksText = () => links.length
    ? `\n\nFiles (download until ${until()}):\n${links.map((l) => `${l.name} (${formatSize(l.size)}): ${l.url}`).join('\n')}`
    : '';
  const linksHtml = () => links.length
    ? `<p>Files (download until ${escapeHtml(until())}):<br>${links.map((l) => `<a href="${escapeHtml(l.url)}">${escapeHtml(l.name)}</a> (${formatSize(l.size)})`).join('<br>')}</p>`
    : '';
  const body = () => (format === 'html' ? { html: (editorRef.current?.getHTML() || '') + linksHtml(), text: '' } : { text: text + linksText() });
  const hasContent = () => Boolean(to.trim() || subject.trim() || (format === 'html' ? editorRef.current?.getText().trim() : text.trim()) || uploads.length || links.length);

  const payload = () => ({
    to: addressList(to), cc: addressList(cc), bcc: addressList(bcc), subject, ...body(),
    identity_id: identity?.id, draft_from: (identity ? senderOf(identity).from : stranger) || undefined,
    in_reply_to: seed.in_reply_to, references: seed.references,
    attachments: uploads.map(({ filename, content_type, data }) => ({ filename, content_type, data })),
    stored_attachments: stored.map(({ folder, uid, uidvalidity, index }) => ({ folder, uid, uidvalidity, index })),
    source: seed.source, draft_uid: draftUid, draft_uidvalidity: draft.uidvalidity,
    protection: { security, technology }, seen_protection: seen.current,
  });

  const maxBytes = prefs.max_attachment_bytes ?? DEFAULT_MAX_BYTES;
  const maxSize = `${Math.floor(maxBytes / (1024 * 1024))} MB`;

  /** Something that is waited for is over: that is not to be said any longer. */
  const over = (what: string) => setError((now) => (now === what ? '' : now));

  /** Files are read from now on, until what this returns is called; null when nothing can be added. */
  function beginReading(): ((failure?: unknown) => void) | null {
    if (busyRef.current === 'send') {
      setError('The message is being sent, and nothing can be added to it now.');
      return null;
    }
    reading.current += 1;
    return (failure) => {
      reading.current -= 1;
      if (!reading.current) over(READING);
      if (failure) setError(`Nothing was attached, as a file could not be read: ${(failure as Error).message}`);
    };
  }

  async function addFiles(files: File[]) {
    if (!files.length) return;
    const done = beginReading();
    if (!done) return;
    if (total + files.reduce((sum, f) => sum + f.size, 0) > maxBytes) {
      if (linkSettings?.enabled) setOffer(files);
      else setError(`Attachments can be at most ${maxSize} in total.`);
      done();
      return;
    }
    try {
      const added = await Promise.all(files.map(readFile));
      touch();
      // At once: nobody waits for them any longer.
      flushSync(() => setUploads((list) => [...list, ...added]));
      done();
    } catch (err) {
      done(err);
    }
  }

  async function sendAsLinks(files: File[]) {
    setOffer(null);
    setError('');
    const chunk = linkSettings?.chunk_bytes ?? 8 * 1024 * 1024;
    for (const file of files) {
      if (linkSettings && file.size > linkSettings.max_file_bytes) {
        setError(`${file.name} is larger than ${formatSize(linkSettings.max_file_bytes)}, the most this server shares.`);
        continue;
      }
      setLinking({ name: file.name, sent: 0, size: file.size });
      try {
        const linked = await uploadAsLink(api, file, chunk, (sent) => setLinking({ name: file.name, sent, size: file.size }));
        touch();
        setLinks((list) => [...list, linked]);
      } catch (err) {
        setError((err as Error).message);
      }
    }
    setLinking(null);
    over(UPLOADING);
  }

  async function removeLink(link: Linked) {
    // At once: a message that is sent meanwhile must not name a file that is gone.
    touch();
    setLinks((list) => list.filter((l) => l.id !== link.id));
    try {
      await api(`/api/files/${link.id}`, { method: 'DELETE' });
    } catch (err) {
      touch();
      setLinks((list) => [...list, link]);
      setError(`${link.name} could not be removed: ${(err as Error).message}`);
    }
  }

  // The button is off while this is sent, and a question on the way has nowhere to give the focus back to.
  // Meanwhile it is in the window: keys must not go to what is behind it.
  const pressed = useRef<Element | null>(null);
  const windowRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const active = document.activeElement;
    if (sending && !minimized && (active === document.body || windowRef.current?.contains(active))) windowRef.current?.focus({ preventScroll: true });
  }, [sending, minimized]);
  useEffect(() => {
    if (busy || !pressed.current) return;
    const button = pressed.current;
    pressed.current = null;
    if ((document.activeElement === document.body || document.activeElement === windowRef.current) && !minimized) (document.contains(button) ? button as HTMLElement : sendButton.current)?.focus();
  }, [busy, minimized]);
  const sendButton = useRef<HTMLButtonElement>(null);
  const fromRef = useRef<HTMLSelectElement>(null);

  async function send(sendAt?: Date) {
    if (busyRef.current || closing.current) return;
    if (linking) {
      setError(UPLOADING);
      return;
    }
    if (!addressList(to).length && !addressList(cc).length && !addressList(bcc).length) {
      setError('Add at least one recipient.');
      return;
    }
    if (reading.current) {
      setError(READING);
      return;
    }
    const problem = senderProblem(resolved, identities, from);
    if (problem) {
      setError(problem);
      fromRef.current?.focus();
      return;
    }
    // It is what the user saw when they sent it.
    setAssumed(false);
    busyRef.current = 'send';
    pressed.current = document.activeElement;
    setBusy('send');
    setError('');
    setLaterOpen(false);
    const mine = { stop: new AbortController(), asked: false };
    way.current = mine;
    const { signal } = mine.stop;
    const stopped = new Promise<never>((_, reject) => signal.addEventListener('abort', () => reject(signal.reason)));
    // Nobody may be waiting for it.
    stopped.catch(() => undefined);
    try {
      const timing = sendAt ? { send_at: Math.floor(sendAt.getTime() / 1000) } : prefs.undo_seconds > 0 ? { delay: prefs.undo_seconds } : {};
      // Once: what is protected and what is sent are the same.
      const message = payload();
      // Once stopped it goes no further, so that it asks nothing any more.
      const mayStop = crypto && { ...crypto, api: ((url, options) => api(url, { ...options, signal })) as Api, latest: () => Promise.race([crypto.latest(), stopped]) };
      const entity = security === 'none' ? undefined : await Promise.race([protect(mayStop, message, security, technology, seenKeys), stopped]);
      mine.asked = true;
      const result = await api<SendResult>('/api/send', { method: 'POST', signal, body: JSON.stringify({ ...message, ...timing, ...(entity ? { entity } : {}) }) });
      savedRevision.current = revision.current;
      const problem = leftBehind(result, encrypts(security));
      onSent(result, draftUid, problem);
      onClose(result.scheduled || problem ? undefined : 'Message sent');
    } catch (err) {
      const theirs = err instanceof ApiError && err.status === 409 ? err.more?.draft_protection : undefined;
      if (theirs) takeOver(protectionOf({ draft_protection: theirs as MessageDetail['draft_protection'] }));
      const cancelled = (err as Error).message === 'cancelled';
      setError(cancelled ? '' : mine.asked ? notSent(err) : signal.aborted ? 'Nothing was sent, as you stopped waiting.' : (err as Error).message);
      // Whoever put it aside has to know.
      onMinimize(false);
    } finally {
      way.current = null;
      setBusy(null);
    }
  }

  /** A save under way, for one who has to wait for it. */
  const saving = useRef<Promise<boolean>>(Promise.resolve(true));

  /** `away`: the window goes after it, so nothing may be left that is not saved. */
  function saveDraft(away: boolean, quiet = false): Promise<boolean> {
    if (busyRef.current || linking) return Promise.resolve(false);
    busyRef.current = 'draft';
    setBusy('draft');
    if (!quiet) setError('');
    saving.current = (async () => {
      try {
        do await latest.current.store(away); while (away && unsaved());
        return true;
      } catch (err) {
        if (!quiet) setError((err as Error).message);
        return false;
      } finally {
        busyRef.current = null;
        setBusy(null);
      }
    })();
    return saving.current;
  }

  async function storeDraft(away: boolean) {
    const at = revision.current;
    const sent = { stored, uploads };
    const message = payload();
    // Nobody has chosen that: whoever opens the draft again is asked.
    if (assumed) message.protection = { security: 'ask', technology: null };
    const saved = await api<{ folder: string; uid: number; changed_elsewhere?: MessageDetail['draft_protection'] | null }>('/api/drafts', { method: 'POST', body: JSON.stringify(message) });
    drafts.add(`${saved.uid}/${saved.folder}`);
    if (saved.changed_elsewhere) takeOver(protectionOf({ draft_protection: saved.changed_elsewhere }));
    onSent(undefined, draftUid);
    if (away && at === revision.current) {
      savedRevision.current = at;
      return;
    }
    // Keep editing the saved copy; its attachments now live there.
    const draft = await api<MessageDetail>(`/api/folders/${encodeURIComponent(saved.folder)}/messages/${saved.uid}`);
    const files = filesAfterSave(sent, latest.current.files, draft.attachments.map((a) => ({ folder: saved.folder, uid: saved.uid, uidvalidity: draft.uidvalidity, index: a.index, filename: a.filename, size: a.size })));
    // At once: another save may follow, and replaces this one.
    flushSync(() => {
      setStored(files.stored);
      setUploads(files.uploads);
      setDraft({ uid: saved.uid, uidvalidity: draft.uidvalidity, folder: saved.folder });
      setSavedAt(new Date());
    });
    savedRevision.current = at;
  }

  /** As of the last render, for what goes on after a response or from a timer. */
  const latest = useRef({ store: storeDraft, save: saveDraft, hasContent, files: { stored, uploads }, draft, linking });
  latest.current = { store: storeDraft, save: saveDraft, hasContent, files: { stored, uploads }, draft, linking };

  // Autosave: a draft is written while there are unsaved changes.
  useEffect(() => {
    const id = window.setInterval(() => {
      if (unsaved() && !busyRef.current && latest.current.hasContent()) latest.current.save(false, true);
    }, AUTOSAVE_SECONDS * 1000);
    return () => window.clearInterval(id);
  }, []);

  // Leaving the page (a reload, another address) while something is unsaved.
  useEffect(() => {
    const unload = (event: BeforeUnloadEvent) => { if (unsaved() && hasContent()) event.preventDefault(); };
    window.addEventListener('beforeunload', unload);
    return () => window.removeEventListener('beforeunload', unload);
  });

  useBack(full && !minimized ? () => onMinimize(true) : undefined);
  /** Also what the drawing that fails was about: the last letter is in it. */
  const fields = useRef<Omit<Typed, 'html' | 'unanswered'>>(null!);
  fields.current = { to, cc, bcc, subject, format, text, sender, security, technology, assumed, uploads, stored, links, draft, drafts };
  /** Why the window cannot go now: what is on its way would be lost, or nobody told how it ended. */
  const holds = () => (busyRef.current === 'send' ? ON_ITS_WAY : latest.current.linking ? UPLOADING : reading.current ? READING : '');
  /** Save what is unsaved, as the window goes after it. */
  async function putAway(): Promise<'saved' | 'nothing' | 'stuck'> {
    let put: 'saved' | 'nothing' = 'nothing';
    for (;;) {
      if (busyRef.current === 'draft') await saving.current;
      const why = holds();
      if (why) {
        setError(why);
        return 'stuck';
      }
      if (!unsaved() || !latest.current.hasContent()) return put;
      if (!(await latest.current.save(true))) return 'stuck';
      // A file may have been added since.
      put = 'saved';
    }
  }
  useImperativeHandle(handle, () => ({
    putAway,
    typed: () => {
      // The editor may be what failed: then its text as it began, or was last saved.
      let html = initialHtml.current;
      try { html = editorRef.current?.getHTML() ?? html; } catch { /* that */ }
      return { ...fields.current, html, unanswered: Boolean(way.current?.asked) || said.current === UNANSWERED };
    },
    writes: (folder, uid) => drafts.has(`${uid}/${folder}`),
    focus,
  }));
  const focus = () => (format === 'html' ? editorRef.current?.focus() : bodyRef.current?.focus());
  const barRef = useRef<HTMLButtonElement>(null);
  const wasMinimized = useRef(minimized);
  useEffect(() => {
    if (wasMinimized.current && !minimized) focus();
    else if (!wasMinimized.current && minimized) barRef.current?.focus();
    wasMinimized.current = minimized;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [minimized]);

  const closing = useRef(false);
  async function close() {
    if (closing.current) return;
    closing.current = true;
    const put = await putAway();
    closing.current = false;
    // Why is in the window.
    if (put === 'stuck') onMinimize(false);
    else onClose(put === 'saved' || latest.current.draft.folder ? 'Draft saved' : undefined);
  }

  async function discard() {
    if (closing.current) return;
    if (busyRef.current === 'send' || linking) {
      setError(linking ? UPLOADING : ON_ITS_WAY);
      return;
    }
    closing.current = true;
    // A save under way would leave a draft behind.
    if (busyRef.current === 'draft') await saving.current;
    // Shared files of a discarded message are not left behind.
    for (const link of links) await api(`/api/files/${link.id}`, { method: 'DELETE' }).catch(() => undefined);
    // A draft this window saved on its own goes too; one the user opened stays.
    const { uid, uidvalidity, folder } = latest.current.draft;
    if (uid !== undefined && folder && !isDraft) {
      await api(`/api/folders/${encodeURIComponent(folder)}/messages/bulk`, { method: 'POST', body: JSON.stringify({ action: 'delete', uids: [uid], uidvalidity }) }).catch(() => undefined);
      onSent(undefined, uid);
    }
    onClose(isDraft ? undefined : 'Discarded');
  }

  function switchFormat(next: Format) {
    if (next === format) return;
    // An image on its way into the text would have nowhere to go.
    if (reading.current) {
      setError(READING);
      return;
    }
    // A pending rewrite belongs to the editor that is going away.
    closeRewrite();
    if (next === 'text') {
      const plain = htmlToTextWithLinks(editorRef.current?.getHTML() || '').replace(/\n{3,}/g, '\n\n');
      const known = textSignatures(identity ? [identity] : []);
      // The formatted text has the formatted one, when there is one.
      const last = identity ? (identity.html_signature ? htmlToTextWithLinks(identity.html_signature) : identity.text_signature) : null;
      setText(aroundSignature(plain, known, last) && identity?.text_signature ? withSignature(plain, known, last, identity.text_signature) : plain);
    } else {
      const around = aroundSignature(text, textSignatures(identity ? [identity] : []), identity?.text_signature ?? null);
      const html = (lines: string[]) => (lines.length ? textToHtml(lines.join('\n')) : '');
      initialHtml.current = around ? `${html(around.before)}${signatureHtml(identity)}${html(around.after)}` : textToHtml(text);
    }
    touch();
    setFormat(next);
  }

  function changeIdentity(id: string) {
    const next = all.find((i) => i.id === id);
    if (!next) return;
    if (format === 'html' && editorRef.current) {
      const doc = new DOMParser().parseFromString(editorRef.current.getHTML(), 'text/html');
      changeSignature(doc, all.map(signatureHtml), identity ? signatureHtml(identity) : null, signatureHtml(next));
      editorRef.current.setHTML(doc.body.innerHTML);
    } else {
      setText(withSignature(text, textSignatures(all), identity ? identity.text_signature : null, next.text_signature));
    }
    setSender(senderOf(next));
    touch();
  }

  const title = seed.source?.kind === 'reply' ? 'Reply' : seed.source?.kind === 'forward' ? 'Forward' : draftUid !== undefined && isDraft ? 'Draft' : 'New message';
  const mod = /Mac|iP(hone|ad)/.test(navigator.platform) ? '⌘' : 'Ctrl+';

  return <>
    {minimized && (
      <div className="compose-bar">
        <button ref={barRef} onClick={() => onMinimize(false)} title="Continue writing"><PenSquare size={16} /><span>{subject.trim() || title}</span></button>
        <button className="icon" aria-label="Close (saves a draft)" title="Close (saves a draft)" onClick={close}><X size={16} /></button>
      </div>
    )}
    <div
      ref={windowRef}
      tabIndex={-1}
      hidden={minimized}
      className={`compose ${dragging ? 'dragging' : ''}`}
      role="dialog"
      aria-label={title}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && !e.defaultPrevented) {
          if (laterOpen) setLaterOpen(false);
          else if (rewriteOpen) setRewriteOpen(false);
          else if (rewrite) closeRewrite();
          else close();
        }
        // The editor handles its own Ctrl+Enter (and prevents the default).
        if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && !e.defaultPrevented) { e.preventDefault(); send(); }
        if (e.key.toLowerCase() === 's' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); saveDraft(false); }
      }}
      onDragOver={(e) => { if (e.dataTransfer.types.includes('Files')) { e.preventDefault(); setDragging(true); } }}
      onDragLeave={(e) => { if (e.currentTarget === e.target) setDragging(false); }}
      onDrop={(e) => { setDragging(false); if (e.dataTransfer.files.length) { e.preventDefault(); addFiles(Array.from(e.dataTransfer.files)); } }}
    >
      <header>
        <h2>{subject.trim() || title}</h2>
        <button className="icon" aria-label="Minimize" title="Minimize" onClick={() => onMinimize(true)}><Minus size={16} /></button>
        <button className="icon" aria-label="Close (saves a draft)" title="Close (saves a draft)" onClick={close}><X size={16} /></button>
      </header>
      <div className="compose-part" inert={sending}>
        <div className="compose-fields">
          <div className="compose-from">
            <span>From</span>
            {all.length > 1 || (all.length && stranger) ? (
              <select ref={fromRef} aria-label="From" value={identity?.id ?? ''} aria-describedby={stranger ? fromNoteId : undefined} onChange={(e) => changeIdentity(e.target.value)}>
                {stranger && <option value="" disabled>{shortSender(stranger)}</option>}
                {all.map((i) => <option key={i.id} value={i.id}>{formatAddress(i.name, i.email)}</option>)}
              </select>
            ) : <span className="from-value">{identity ? formatAddress(identity.name, identity.email) : shortSender(stranger) || from}</span>}
          </div>
          {stranger && identities && <p className="to-note" id={fromNoteId}>{senderNote(stranger)}</p>}
          <div className="address-row">
            <AddressInput api={api} label="To" value={to} onChange={(v) => { setTo(v); touch(); }} autoFocus={!seed.to} describedBy={seed.note && !to.includes('@') ? noteId : undefined} />
            {!showCopies && <button type="button" className="link" onClick={() => setShowCopies(true)}>Cc/Bcc</button>}
          </div>
          {seed.note && !to.includes('@') && <p className="to-note" id={noteId}>{seed.note}</p>}
          {showCopies && <AddressInput api={api} label="Cc" value={cc} onChange={(v) => { setCc(v); touch(); }} />}
          {showCopies && <AddressInput api={api} label="Bcc" value={bcc} onChange={(v) => { setBcc(v); touch(); }} />}
          <label><span>Subject</span><input value={subject} lang={prefs.language || undefined} spellCheck onChange={(e) => { setSubject(e.target.value); touch(); }} /></label>
        </div>
        {format === 'html' ? (
          <RichEditor
            ref={editorRef}
            initialHtml={initialHtml.current}
            lang={prefs.language}
            label="Message"
            className="compose-editor"
            onChange={touch}
            onSubmit={() => send()}
            onFiles={addFiles}
            onReading={beginReading}
            plugins={plugins.current}
          />
        ) : (
          <textarea ref={bodyRef} className="compose-body" value={text} lang={prefs.language || undefined} spellCheck onChange={(e) => { setText(e.target.value); touch(); }} aria-label="Message" />
        )}
        {offer && (
          <div className="link-offer" role="alert">
            <Link2 size={15} />
            <span>{offer.length === 1 ? `${offer[0].name} is` : 'These files are'} too large to attach ({maxSize} in all). Send {offer.length === 1 ? 'it' : 'them'} as a download link instead? Links work for {linkSettings?.days ?? 30} days.</span>
            <button type="button" className="primary small-button" onClick={() => sendAsLinks(offer)}>Send as link</button>
            <button type="button" className="secondary small-button" onClick={() => setOffer(null)}>Cancel</button>
          </div>
        )}
        {linking && <div className="link-offer" role="status"><Link2 size={15} /><span>Uploading {linking.name}… {Math.round((linking.sent / Math.max(1, linking.size)) * 100)}%</span><progress max={linking.size} value={linking.sent} /></div>}
        {(uploads.length > 0 || stored.length > 0 || links.length > 0) && (
          <div className="compose-attachments">
            {links.map((l) => (
              <span className="file-chip link" key={l.id} title={`Sent as a link: ${l.url}`}><Link2 size={12} />{l.name}<small>{formatSize(l.size)} · link</small><button aria-label={`Remove ${l.name}`} onClick={() => removeLink(l)}><X size={12} /></button></span>
            ))}
            {stored.map((s, i) => (
              <span className="file-chip" key={`s${i}`}><Paperclip size={12} />{s.filename}<small>{formatSize(s.size)}</small><button aria-label={`Remove ${s.filename}`} onClick={() => { touch(); setStored((list) => list.filter((_, j) => j !== i)); }}><X size={12} /></button></span>
            ))}
            {uploads.map((u, i) => (
              <span className="file-chip" key={`u${i}`}><Paperclip size={12} />{u.filename}<small>{formatSize(u.size)}</small><button aria-label={`Remove ${u.filename}`} onClick={() => { touch(); setUploads((list) => list.filter((_, j) => j !== i)); }}><X size={12} /></button></span>
            ))}
          </div>
        )}
        {rewrite && (
          <div className="rewrite-panel" role="region" aria-label="Rewrite suggestion" aria-live="polite">
            <div className="rewrite-head">
              <Sparkles size={14} /><strong>{rewrite.label}</strong>
              {!rewrite.result && !rewrite.error && <span className="muted small">Rewriting…</span>}
              <span className="spacer" />
              <button type="button" className="icon" aria-label="Discard rewrite" title="Discard" onClick={closeRewrite}><X size={14} /></button>
            </div>
            {rewrite.result && <p className="rewrite-result">{rewrite.result}</p>}
            {rewrite.error && <p className="error">{rewrite.error}</p>}
            {(rewrite.result || rewrite.error) && (
              <div className="rewrite-actions">
                {rewrite.result && <button type="button" className="primary small-button" onClick={applyRewrite}>Replace selection</button>}
                <button type="button" className="secondary small-button" onClick={() => runRewrite(rewrite.style, rewrite.label, rewrite.selection)}>Try again</button>
                {rewrite.result && <span className="muted small">{mod}Z undoes it</span>}
              </div>
            )}
          </div>
        )}
      </div>
      {dragging && <div className="drop-hint" aria-hidden="true"><Paperclip size={18} />Drop files to attach (images dropped in the text are placed inline)</div>}
      <span className="sr-only" role="status">{sending ? 'Sending the message…' : ''}</span>
      {slow && (
        <div className="link-offer" role="status">
          <span>This takes long. Large files need their time. If you stop waiting, the message may still go out.</span>
          <button type="button" className="secondary small-button" onClick={() => way.current?.stop.abort()}>Stop waiting</button>
        </div>
      )}
      {error && <p className="error compose-error" role="alert">{error}</p>}
      {(changed || encrypts(security)) && <p className="draft-note" id={draftNoteId} role={changed !== seed.changed ? 'status' : undefined}>{changed} {encrypts(security) && 'The draft is kept unencrypted until you send.'}</p>}
      <footer>
        <span className="send-group menu-anchor">
          <button ref={sendButton} className="primary" disabled={busy !== null || linking !== null} onClick={() => send()} title={`Send (${mod}Enter)`}><Send size={14} />{busy === 'send' ? 'Sending…' : 'Send'}</button>
          <button className="primary send-more" disabled={busy !== null} aria-label="Send later" title="Send later" aria-expanded={laterOpen} onClick={() => setLaterOpen(!laterOpen)}><ChevronDown size={14} /></button>
          {laterOpen && (
            <div className="menu send-later" role="menu" aria-label="Send later">
              {laterChoices().map(([label, date]) => <button key={label} role="menuitem" onClick={() => send(date)}><CalendarClock size={14} />{label}</button>)}
              <form className="later-custom" onSubmit={(e) => { e.preventDefault(); const at = new Date(laterValue); if (at.getTime() > Date.now()) send(at); else setError('Pick a time in the future.'); }}>
                <input type="datetime-local" aria-label="Send at" value={laterValue} min={localInput(new Date())} onChange={(e) => setLaterValue(e.target.value)} />
                <button className="secondary small-button">Schedule</button>
              </form>
            </div>
          )}
        </span>
        <span className="compose-part" inert={sending}>
          <input ref={fileRef} type="file" multiple hidden onChange={(e) => { addFiles(Array.from(e.target.files || [])); e.target.value = ''; }} />
          <button className="icon" aria-label="Attach files" title="Attach files (or drop them here)" onClick={() => fileRef.current?.click()}><Paperclip size={16} /></button>
          {aiHere && (
            <span className="menu-anchor">
              <button type="button" className={`icon ${rewriteOpen ? 'active' : ''}`} aria-label="Rewrite selection" title="Rewrite the selected text" aria-expanded={rewriteOpen} onMouseDown={(e) => e.preventDefault()} onClick={() => setRewriteOpen(!rewriteOpen)}><Sparkles size={16} /></button>
              {rewriteOpen && (
                <div className="menu rewrite-menu" role="menu" aria-label="Rewrite selection">
                  {REWRITE_STYLES.map(([style, label]) => (
                    <button key={style} type="button" role="menuitem" onMouseDown={(e) => e.preventDefault()} onClick={() => runRewrite(style, label, captureSelection())}>{label}</button>
                  ))}
                </div>
              )}
            </span>
          )}
          <button className={`icon ${format === 'html' ? 'active' : ''}`} aria-pressed={format === 'html'} aria-label={format === 'html' ? 'Switch to plain text' : 'Switch to formatted text'} title={format === 'html' ? 'Formatted text (click for plain text)' : 'Plain text (click for formatted text)'} onClick={() => switchFormat(format === 'html' ? 'text' : 'html')}><Type size={16} /></button>
          {(kinds.length > 0 || security !== 'none') && (
            <span className={`compose-security ${security !== 'none' ? 'on' : ''}`}>
              <Lock size={14} aria-hidden="true" />
              <select aria-label="Sign or encrypt" value={security} aria-describedby={changed || encrypts(security) ? draftNoteId : undefined} onChange={(e) => {
                setAssumed(false);
                setSecurity(e.target.value as Chosen);
                setTechnology(technology ?? kinds[0] ?? null);
                touch();
              }}>
                {security === 'ask' && <option value="ask" disabled>Choose…</option>}
                <option value="none">Not signed</option>
                <option value="sign">Sign</option>
                <option value="encrypt">Encrypt</option>
                <option value="sign-encrypt">Sign and encrypt</option>
              </select>
              {(kinds.length > 1 || gone) && security !== 'none' && security !== 'ask' && (
                <select aria-label="With" value={technology ?? ''} onChange={(e) => { setAssumed(false); setTechnology(e.target.value as Technology); touch(); }}>
                  {!technology && <option value="" disabled>Choose…</option>}
                  {([['pgp', 'OpenPGP'], ['smime', 'S/MIME']] as const).filter(([kind]) => kinds.includes(kind) || kind === technology).map(([kind, name]) => (
                    <option key={kind} value={kind} disabled={!kinds.includes(kind)}>{name}{kinds.includes(kind) ? '' : ' (no key)'}</option>
                  ))}
                </select>
              )}
            </span>
          )}
        </span>
        <span className="compose-end">
          <span className="save-state muted small">{busy === 'draft' ? 'Saving…' : savedAt ? `Saved ${savedAt.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}` : ''}</span>
          <button className="secondary" disabled={busy !== null || linking !== null} onClick={() => saveDraft(false)} title={`Save draft (${mod}S)`}>Save draft</button>
          <button className="icon" aria-label="Discard" title="Discard" disabled={sending} onClick={discard}><Trash2 size={16} /></button>
        </span>
      </footer>
    </div>
  </>;
}
