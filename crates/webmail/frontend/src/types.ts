// Shapes returned by the webmail API, and small helpers shared by the views.

/** `owner` and `rights` (RFC 4314 letters) are set on folders other accounts share with the user. */
export type Folder = { name: string; special_use: string | null; messages: number; unread: number; owner?: string; rights?: string };
export type Grant = { address: string; rights: string; access: 'read' | 'edit' | null };
/** One of the user's calendars or address books, with whom it is shared. */
export type DavCollection = { kind: 'calendar' | 'addressbook'; name: string; displayname: string; grants: { address: string; access: 'read' | 'edit' }[] };
export type CalendarListing = {
  own: DavCollection[];
  shared: { kind: 'calendar' | 'addressbook'; owner: string; name: string; displayname: string; access: 'read' | 'edit' }[];
};
export type Suggestion = { folder: string; score: number; method: 'sender' | 'knn' | 'llm' };
export type Label = { name: string; keyword: string; description: string; origin?: 'user' | 'starter' | 'ai' };
export type Message = {
  uid: number; flags: string[]; size: number; internal_date: number;
  from: string; to: string; subject: string; snippet: string;
  has_attachments: boolean; suggestion?: Suggestion; labels?: Label[];
  /** In a list of conversations: the one this is the newest message of. The flags are then those of all its messages here. */
  conversation?: Conversation;
};
export type Conversation = {
  id: string;
  /** Messages that opening it shows, in all folders. */
  count: number;
  /** The From of who began and of those who wrote last, out of so many senders. */
  people: string[]; senders: number;
  /** Its messages in this folder, newest first, and which of them are unread or starred. */
  uids: number[]; unseen: number[]; flagged: number[];
};
/** `total` counts what is listed: messages or conversations. `sorting`: older messages are still being put into conversations. */
export type MessagePage = { uidvalidity: number; total: number; messages: Message[]; sorting?: boolean };
/** What a bulk archive, delete, junk or move did; `moved_to` (its UIDs in the order of `done`) is null when it cannot be undone. */
export type BulkMoved = { done: number[]; moved_to: { folder: string; uidvalidity: number; uids: number[] } | null };
export type Attachment = { index: number; filename: string; content_type: string; size: number; inline: boolean };
export type MessageDetail = {
  uidvalidity: number; uid: number; flags: string[]; size: number; internal_date: number;
  from: string; to: string; cc: string; bcc: string; reply_to: string; message_id: string;
  in_reply_to: string; references: string;
  subject: string; date: string; text_body: string; html_body: string | null;
  has_remote_content: boolean; attachments: Attachment[]; labels: Label[];
  invitation?: Invitation;
  booking?: Booking;
  /** How the message is signed or encrypted; the browser checks and decrypts it. */
  protection?: string;
  /** Of a signed message, all of the above is what the signature is for, and this the SHA-256 of that. */
  signed_digest?: string;
  /** The signed lines with their signature, when both are in the text. */
  signed_block?: string;
  /** What is in the message besides, for which no signature is. */
  beside?: { text: string; attachments: Attachment[] };
  /** How a draft is to be protected when it is sent; `ask` when something was chosen, but not known what. */
  draft_protection?: { security: 'none' | 'sign' | 'encrypt' | 'sign-encrypt' | 'ask'; technology: 'pgp' | 'smime' | null; /** By another program or window, since it was chosen. */ changed_elsewhere: boolean };
  /** A draft that is, or may be, to be encrypted: the server gives nothing of it to an AI model. */
  kept_from_ai?: boolean;
};
export type InvitationPerson = { address: string; name: string };
export type InvitationAttendee = InvitationPerson & { status: string };
export type InvitationAction = 'accepted' | 'tentative' | 'declined' | 'cancel' | 'apply' | 'counter' | 'accept_counter' | 'decline_counter';
/** Other times for an event, proposed to its organizer (Unix seconds; the end is exclusive). */
export type Proposal = { start: number; end: number; comment: string };
/** A calendar invitation, cancellation or reply carried by a message (iMIP). */
export type Invitation = {
  method: 'request' | 'cancel' | 'reply' | 'counter' | 'declinecounter';
  summary: string; location: string; description: string;
  start: number | null; end: number | null; all_day: boolean; recurring: boolean;
  organizer: InvitationPerson | null; attendees: InvitationAttendee[]; more_attendees: number;
  you: string | null; your_status: string | null; replier: InvitationAttendee | null;
  /** For a proposal: the event's times now, and the note that came with it. */
  current_start: number | null; current_end: number | null; comment: string;
  state: 'new' | 'in_calendar' | 'outdated' | 'cancelled' | 'not_invited' | 'applied' | 'not_applied' | 'proposal' | 'proposal_declined';
  actions: InvitationAction[];
};
export type OrganizeFolder = { name: string; learned: number; accepted: number; dismissed: number; excluded: boolean; autofile: boolean };
export type OrganizeLabel = Label & { count: number; origin: 'user' | 'starter' | 'ai' };
export type Organize = {
  server_enabled: boolean; enabled: boolean; pending: number; folders: OrganizeFolder[];
  cloud_providers: string[]; cloud_consent: boolean; cloud_required: boolean;
  labels_enabled: boolean; labels_available: boolean; labels_cloud: boolean; labels: OrganizeLabel[];
  folder_ideas: { label: string; count: number }[];
  ai_labels: boolean; ai_summary: boolean;
  /** Search by meaning: offered by the server, turned on, and messages indexed so far. */
  search_available: boolean; search_enabled: boolean; search_indexed: number;
};
export type LabelGuess = { name: string; keyword: string | null; probability: number; applied: boolean };
export type LabelPreview = { labels: LabelGuess[]; threshold: number; proposed: { name: string; description: string } | null; model: string | null };

// Composing
export type Identity = { id: string; name: string; email: string; text_signature: string; html_signature: string };
export type ComposePrefs = {
  format: 'html' | 'text'; language: string; undo_seconds: number;
  /** The user's opt-in to AI writing suggestions. */
  ai_suggestions: boolean;
  /** Whether the server offers them, and the AI service's host (read-only). */
  ai?: { available: boolean; provider: string | null };
  /** What a message's attachments may add up to (read-only). */
  max_attachment_bytes?: number;
};
export type Contact = { name: string; email: string; source: 'contacts' | 'recent' };
export type Scheduled = { id: string; send_at: number; recipients: string[]; subject: string; problem: string | null; cancellable: boolean; stoppable: boolean };
export type SendResult = {
  message_id: string; scheduled: Scheduled | null;
  /** Whether it is in Sent, whether the draft it was is still there, and whether the server goes on trying to put that right. */
  saved_copy: boolean; draft_left: boolean; tidied_later: boolean;
};

/** `Name <address>`, or the address alone. */
export const formatAddress = (name: string, email: string) =>
  name.trim() ? `${/[",;<>@\\]/.test(name) ? `"${name.trim().replace(/["\\]/g, '\\$&')}"` : name.trim()} <${email}>` : email;

/**
 * The parts of a recipient field between its separators, as they are written.
 * One in a quoted name (`"Doe, Jo" <jo@x>`) separates nothing. Only quotes
 * around a whole name count: with a stray one, as in `5" pipe`, two recipients
 * must not become one, of which only the last would get the message.
 */
export function addressParts(value: string): string[] {
  const parts: string[] = [];
  const afterName = /\s*(?:[<,;]|$)/y;
  let start = 0;
  let blank = true;
  for (let at = 0; at < value.length; at++) {
    if (',;\n'.includes(value[at])) {
      parts.push(value.slice(start, at));
      start = at + 1;
      blank = true;
    } else if (blank && value[at] === '"') {
      let end = at + 1;
      while (end < value.length && value[end] !== '"') end += value[end] === '\\' ? 2 : 1;
      afterName.lastIndex = end + 1;
      if (end < value.length && afterName.test(value)) at = end;
      blank = false;
    } else if (value[at].trim()) {
      blank = false;
    }
  }
  return [...parts, value.slice(start)];
}

/** The addresses in a recipient field. */
export const addressList = (value: string) => addressParts(value).map((part) => part.trim()).filter(Boolean);

/** A part that begins with a quote which nothing in it closes. */
const isOpen = (part: string) => /^\s*"(?:[^"\\]|\\[^])*\\?$/.test(part);

/**
 * The entries before the one that is being typed at the end. In a name whose
 * quote is still open (`"Doe, Jo`) a separator ends nothing; but what has an
 * address in it is a recipient, and never belongs to what comes after it.
 */
export function entriesBefore(value: string): string[] {
  const parts = addressParts(value);
  let first = parts.length - 1;
  for (let at = first; at >= 0 && (at === parts.length - 1 || !parts[at].includes('@')); at--) {
    if (isOpen(parts[at])) { first = at; break; }
  }
  return parts.slice(0, first).map((part) => part.trim()).filter(Boolean);
}

export type Api = <T>(url: string, options?: RequestInit) => Promise<T>;

export class ApiError extends Error {
  /** `more`: what the answer says besides. */
  constructor(message: string, public status: number, public more?: Record<string, unknown>) {
    super(message);
  }
}

export const methodLabel: Record<Suggestion['method'], string> = {
  sender: 'where you file mail from this sender',
  knn: 'similar messages you filed',
  llm: 'an AI model',
};

const providerNames: Record<string, string> = {
  openrouter: 'OpenRouter (openrouter.ai)',
  typesafe: 'TypeSafe (typesafe.ai)',
  openai: 'OpenAI (openai.com)',
  anthropic: 'Anthropic (anthropic.com)',
};

export function providerName(id: string): string {
  return providerNames[id] || id;
}

export function listNames(ids: string[]): string {
  const names = ids.map(providerName);
  return names.length > 1 ? `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}` : names[0] || '';
}

export const hasFlag = (flags: string[], flag: string) => flags.some((f) => f.toLowerCase() === flag.toLowerCase());

/** "Jonas Berg <jonas@x>" -> { name: "Jonas Berg", address: "jonas@x" }. */
export function splitAddress(value: string): { name: string; address: string } {
  const text = value.trim();
  const open = text.lastIndexOf('<');
  const address = text.slice(open + 1, -1);
  if (open >= 0 && text.endsWith('>') && address && !address.includes('>')) {
    const name = text.slice(0, open).trim();
    const quoted = /^"([^"\\]*(?:\\.[^"\\]*)*)"$/.exec(name);
    const plain = quoted ? quoted[1].replace(/\\(.)/g, '$1') : name.replace(/^"/, '').replace(/"$/, '');
    if (quoted || !/["<]/.test(plain)) return { name: plain.trim() || address, address };
  }
  return { name: text, address: text };
}

/** The beginning of a text that somebody else wrote, for a place that has room for a line. Marks on marks would cover what is above. */
export function brief(text: string, length: number): string {
  const start = text.length > length ? `${text.slice(0, length).replace(/[\ud800-\udbff]$/, '')}…` : text;
  return start.replace(/(\p{M}{4})\p{M}+/gu, '$1');
}

/** Without the blanks at the ends of lines, in one pass: a pattern for them starts over at every blank. */
export const trimLines = (text: string) => text.split('\n').map((line) => {
  let end = line.length;
  while (end > 0 && (line[end - 1] === ' ' || line[end - 1] === '\t')) end -= 1;
  return line.slice(0, end);
}).join('\n');

/** The first block from `begin` to `end` in a text. */
export function blockOf(text: string, begin: string, end: string): string | null {
  const from = text.indexOf(begin);
  const to = from < 0 ? -1 : text.indexOf(end, from + begin.length);
  return to < 0 ? null : text.slice(from, to + end.length);
}

/** Whom reply-all adds to those it `answers`: every other recipient but `self`. */
export function otherRecipients(message: Pick<MessageDetail, 'to' | 'cc'>, self: string, answers: string[]): string[] {
  const addressOf = (value: string) => splitAddress(value).address.toLowerCase();
  const known = new Set([self.toLowerCase(), ...answers.map(addressOf)]);
  return [...addressList(message.to), ...addressList(message.cc)].filter((one) => !known.has(addressOf(one)));
}

export function formatSize(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024 / 1024).toFixed(1)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KB`;
  return `${bytes} B`;
}

/** Making a formatter takes many times as long as using it: each is kept, until the clock is in another zone. */
const formats = new Map<Intl.DateTimeFormatOptions, Intl.DateTimeFormat>();
let zone: number | undefined;
function formatted(date: Date, options: Intl.DateTimeFormatOptions): string {
  // A formatter throws at a date out of range, which a message may have.
  if (Number.isNaN(date.getTime())) return String(date);
  const here = new Date().getTimezoneOffset();
  if (here !== zone) formats.clear();
  zone = here;
  let format = formats.get(options);
  if (!format) formats.set(options, format = new Intl.DateTimeFormat(undefined, options));
  return format.format(date);
}
const TIME: Intl.DateTimeFormatOptions = { hour: '2-digit', minute: '2-digit' };
const WEEKDAY: Intl.DateTimeFormatOptions = { weekday: 'short' };
const DAY: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short' };
const DAY_AND_YEAR: Intl.DateTimeFormatOptions = { ...DAY, year: 'numeric' };
const FULL: Intl.DateTimeFormatOptions = { dateStyle: 'medium', timeStyle: 'short' };

/** Time today, weekday this week, otherwise a date. */
export function formatListDate(epochSeconds: number): string {
  const date = new Date(epochSeconds * 1000);
  const now = new Date();
  if (date.toDateString() === now.toDateString()) return formatted(date, TIME);
  const days = (now.getTime() - date.getTime()) / 86400000;
  if (days < 6) return formatted(date, WEEKDAY);
  return formatted(date, date.getFullYear() === now.getFullYear() ? DAY : DAY_AND_YEAR);
}

export const formatFullDate = (epochSeconds: number) => formatted(new Date(epochSeconds * 1000), FULL);

const specialOrder: Record<string, number> = { '\\Drafts': 1, '\\Sent': 2, '\\Archive': 3, '\\Junk': 4, '\\Trash': 5 };

/** INBOX first, then special-use folders in a fixed order, then the user's folders alphabetically. */
export function sortFolders(folders: Folder[]): Folder[] {
  const rank = (f: Folder) => (f.owner ? 8 : f.name === 'INBOX' ? 0 : f.special_use ? specialOrder[f.special_use] ?? 6 : 7);
  return [...folders].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

/** The folders every account has (STANDARD_FOLDERS in rmail_common's maildir.rs), as they are known before the server has listed them all. */
export const standardFolders: Folder[] = sortFolders([
  { name: 'INBOX', special_use: null, messages: 0, unread: 0 },
  ...Object.keys(specialOrder).map((use) => ({ name: use.slice(1), special_use: use, messages: 0, unread: 0 })),
]);

/** Deleting here is for good (the server goes by the name, also in folders shared by others). */
export const isTrash = (f: Folder | undefined) => Boolean(f) && sharedFolderName(f!).toLowerCase() === 'trash';

export const isUserFolder = (f: Folder) => f.name !== 'INBOX' && !f.special_use && !f.owner;

/** Whether the user holds an RFC 4314 right in a folder; always in their own. */
export const can = (f: Folder | undefined, right: string) => !f?.rights || f.rights.includes(right);

/** A shared folder's name without the `Other Users/<owner>/` prefix. */
export const sharedFolderName = (f: Folder) => (f.owner ? f.name.slice(`Other Users/${f.owner}/`.length) : f.name);

/** A booking request for a resource the user approves bookings of. */
export type Booking = {
  resource: string; uid: string; summary: string; organizer: string;
  start: number; end: number; all_day: boolean;
  /** tentative (waiting), accepted, declined or gone. */
  status: string;
};
