// What is on screen, as an address: `#/mail/Archive/m/1760000000-42`. All of it
// is in the part after `#`, which browsers never send, so folder names and
// searches do not end up in the logs of a server or proxy on the way.
// Parsing never throws: an address nobody can have made is the Inbox.

export type CalendarMode = 'week' | 'month' | 'agenda';
export type MailRoute = {
  view: 'mail'; folder: string; query: string; meaning: boolean;
  /** Without a UIDVALIDITY only until the message has loaded (a related message). */
  message?: { uid: number; uidvalidity?: number };
};
export const SECTIONS = ['general', 'writing', 'signatures', 'scheduled', 'organize', 'filters', 'away', 'sharing', 'security', 'encryption', 'shortcuts'] as const;
export type Section = (typeof SECTIONS)[number];
export type Route =
  | MailRoute
  | { view: 'calendar'; mode?: CalendarMode; date?: string }
  | { view: 'contacts'; contact?: { book: string; name: string } }
  | { view: 'tasks' }
  | { view: 'notes'; note?: string }
  | { view: 'files'; path: string[] }
  | { view: 'settings'; section?: Section };
export type View = Route['view'];

export const INBOX: MailRoute = { view: 'mail', folder: 'INBOX', query: '', meaning: false };

/** Longest part of an address that is taken seriously. */
const MAX_PART = 1000;

/** A UID or UIDVALIDITY: 32 bits and never 0. */
function number32(text: string): number | undefined {
  const value = /^\d{1,10}$/.test(text) ? Number(text) : 0;
  return value > 0 && value <= 0xffffffff ? value : undefined;
}

/** `2026-02-30` is no date. */
export function isDate(text: string): boolean {
  const match = /^(\d{4})-(\d\d)-(\d\d)$/.exec(text);
  if (!match) return false;
  const [y, m, d] = match.slice(1).map(Number);
  const date = new Date(Date.UTC(y, m - 1, d));
  return y >= 1900 && y < 2200 && date.getUTCMonth() === m - 1 && date.getUTCDate() === d;
}

/** A name in a WebDAV path: `..` would leave the user's files. */
const isFileName = (name: string) => name !== '' && name !== '.' && name !== '..' && !/[\\/]/.test(name);

export function parseRoute(hash: string): Route {
  const text = hash.replace(/^#/, '');
  const at = text.indexOf('?');
  let parts: string[];
  try {
    parts = (at < 0 ? text : text.slice(0, at)).split('/').slice(1).map(decodeURIComponent);
  } catch {
    return INBOX;
  }
  if (parts[parts.length - 1] === '') parts.pop();
  if (parts.some((part) => part.length > MAX_PART)) return INBOX;
  const params = new URLSearchParams(at < 0 ? '' : text.slice(at + 1));
  const [view, first, second, third] = parts;
  switch (view) {
    case 'mail': {
      const query = (params.get('q') ?? '').trim().slice(0, MAX_PART);
      const route: MailRoute = { view, folder: first || 'INBOX', query, meaning: Boolean(query) && params.get('by') === 'meaning' };
      if (second !== 'm' || !third) return route;
      const dash = third.indexOf('-');
      const uid = number32(third.slice(dash + 1));
      const uidvalidity = dash < 0 ? undefined : number32(third.slice(0, dash));
      if (uid === undefined || (dash >= 0 && uidvalidity === undefined)) return route;
      return { ...route, message: uidvalidity === undefined ? { uid } : { uid, uidvalidity } };
    }
    case 'calendar': {
      const mode = (['week', 'month', 'agenda'] as const).find((one) => one === first);
      return { view, ...(mode ? { mode } : {}), ...(mode && second && isDate(second) ? { date: second } : {}) };
    }
    case 'contacts': return first && second ? { view, contact: { book: first, name: second } } : { view };
    case 'tasks': return { view };
    case 'notes': return first ? { view, note: first } : { view };
    case 'files': return { view, path: parts.slice(1).every(isFileName) ? parts.slice(1) : [] };
    case 'settings': {
      const section = SECTIONS.find((one) => one === first);
      return section ? { view, section } : { view };
    }
    default: return INBOX;
  }
}

const join = (...parts: string[]) => `#/${parts.map(encodeURIComponent).join('/')}`;

export function formatRoute(route: Route): string {
  switch (route.view) {
    case 'mail': {
      const { message } = route;
      const id = message && (message.uidvalidity ? `${message.uidvalidity}-${message.uid}` : String(message.uid));
      const params = new URLSearchParams();
      if (route.query) params.set('q', route.query);
      if (route.query && route.meaning) params.set('by', 'meaning');
      return join('mail', route.folder, ...(id ? ['m', id] : [])) + (route.query ? `?${params}` : '');
    }
    case 'calendar': return join('calendar', ...(route.mode ? [route.mode, ...(route.date ? [route.date] : [])] : []));
    case 'contacts': return join('contacts', ...(route.contact ? [route.contact.book, route.contact.name] : []));
    case 'notes': return join('notes', ...(route.note ? [route.note] : []));
    case 'files': return join('files', ...route.path);
    case 'settings': return join('settings', ...(route.section ? [route.section] : []));
    default: return join(route.view);
  }
}

export const sameRoute = (a: Route, b: Route) => formatRoute(a) === formatRoute(b);
