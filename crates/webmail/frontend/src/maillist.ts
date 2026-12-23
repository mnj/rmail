// The message list as data: which folder and search it shows, its rows, and
// how pages, refreshes and the user's own changes are applied to it. Kept out
// of the component so the rules (and the races they guard against) are tested.
import type { Message, MessageDetail, MessagePage } from './types';

/**
 * Which message is meant. A UID says nothing without its folder, or once that
 * folder has been replaced by another of the same name (a new UIDVALIDITY), so
 * every row and the open message carry all three, and actions use those
 * rather than whatever folder happens to be on screen.
 */
export type MessageRef = { folder: string; uidvalidity: number; uid: number };
export type Row = Message & MessageRef;
export type OpenMessage = MessageDetail & MessageRef;

export const refKey = (ref: MessageRef) => `${ref.uidvalidity}/${ref.uid}/${ref.folder}`;
export const sameRef = (a: MessageRef | null | undefined, b: MessageRef | null | undefined) => Boolean(a && b && refKey(a) === refKey(b));

/** A folder, or a search in it (by words, or by meaning). */
export type View = { folder: string; query: string; meaning: boolean };
export type MailList = View & {
  uidvalidity: number; rows: Row[]; total: number;
  /** False until the first page is in: an empty list is not an empty folder yet. */
  loaded: boolean;
};

/** Nothing yet. Switching starts here, so no row of the folder before can be acted on. */
export const emptyList = (view: View): MailList => ({ folder: view.folder, query: view.query, meaning: view.meaning, uidvalidity: 0, rows: [], total: 0, loaded: false });

/** Refs that left their folder in this session. UIDs are never reused, so a page listing one was made before it left. */
export type Gone = ReadonlySet<string>;

function rowsOf(list: View, page: MessagePage, gone: Gone): { rows: Row[]; total: number } {
  const all = page.messages.map((message) => ({ ...message, folder: list.folder, uidvalidity: page.uidvalidity }));
  const rows = all.filter((row) => !gone.has(refKey(row)));
  return { rows, total: page.total - (all.length - rows.length) };
}

/** Lists are newest first, and by UID within a second, as the server sorts them. */
const sortsAfter = (row: Message, other: Message) => row.internal_date < other.internal_date || (row.internal_date === other.internal_date && row.uid < other.uid);

/** Most messages the server lists at once. */
export const MAX_PAGE = 200;

/**
 * Everything the list shows, afresh: at least `size` messages, and on to the
 * last row there was when new mail has pushed it down. All of it, because a
 * row that is gone or changed elsewhere can be anywhere, and "Load more" goes
 * on from the number of rows. Pages after the first overlap the one before by
 * a message; when that is another one, the folder changed in between, and it
 * starts over.
 */
export async function fetchShown(list: MailList, size: number, fetchPage: (limit: number, offset: number) => Promise<MessagePage>): Promise<MessagePage> {
  const last = list.loaded && !list.meaning ? list.rows[list.rows.length - 1] : undefined;
  const wanted = Math.max(size, list.rows.length);
  for (let attempt = 1; ; attempt += 1) {
    const page = await fetchPage(Math.min(wanted, MAX_PAGE), 0);
    let { messages, total } = page;
    // The last row can only be further down while there is new mail above it.
    const covered = () => messages.length >= total
      || (messages.length >= wanted && (!last || page.uidvalidity !== list.uidvalidity || !sortsAfter(last, messages[messages.length - 1])));
    let steady = true;
    while (messages.length && !covered()) {
      const end = messages[messages.length - 1];
      const next = await fetchPage(Math.min(Math.max(size, wanted - messages.length + 1), MAX_PAGE), messages.length - 1);
      steady = next.uidvalidity === page.uidvalidity && next.messages[0]?.uid === end.uid;
      // A folder that keeps changing: the next refresh gets what this one lacks.
      if (!steady && (attempt < 3 || next.uidvalidity !== page.uidvalidity)) break;
      const have = new Set(messages.map((message) => message.uid));
      const added = next.messages.filter((message) => !have.has(message.uid));
      total = next.total;
      if (!added.length) break;
      messages = [...messages, ...added];
    }
    if (!steady && attempt < 3) continue;
    // Not more than was asked for: a refresh every minute would grow the list.
    let keep = wanted;
    if (last && page.uidvalidity === list.uidvalidity) while (keep < messages.length && !sortsAfter(messages[keep], last)) keep += 1;
    return { uidvalidity: page.uidvalidity, total, messages: messages.slice(0, keep) };
  }
}

/** The list with what `fetchShown` answered in place of its rows. */
export function refreshList(list: MailList, page: MessagePage, gone: Gone): MailList {
  return { ...list, uidvalidity: page.uidvalidity, loaded: true, ...rowsOf(list, page, gone) };
}

/**
 * The next page, from "Load more". `complete` is false when the folder changed
 * since the pages before it: offsets have shifted, so a row may be missing in
 * between and the list needs a refresh.
 */
export function appendPage(list: MailList, page: MessagePage, gone: Gone): { list: MailList; complete: boolean } {
  if (page.uidvalidity !== list.uidvalidity) return { list, complete: false };
  const { rows, total } = rowsOf(list, page, gone);
  const have = new Set(list.rows.map(refKey));
  const added = rows.filter((row) => !have.has(refKey(row)));
  return {
    list: { ...list, total, rows: [...list.rows, ...added] },
    complete: total === list.total && added.length === rows.length,
  };
}

/** Without the rows that were moved or deleted; the total drops by those that were listed. */
export function removeRows(list: MailList, refs: MessageRef[]): MailList {
  const removed = new Set(refs.map(refKey));
  const rows = list.rows.filter((row) => !removed.has(refKey(row)));
  return { ...list, rows, total: Math.max(rows.length, list.total - (list.rows.length - rows.length)) };
}

export function withFlag(flags: string[], flag: string, present: boolean): string[] {
  const others = flags.filter((f) => f.toLowerCase() !== flag.toLowerCase());
  return present ? [...others, flag] : others;
}

export function updateRows(list: MailList, refs: MessageRef[], change: (row: Row) => Row): MailList {
  const changed = new Set(refs.map(refKey));
  return { ...list, rows: list.rows.map((row) => (changed.has(refKey(row)) ? change(row) : row)) };
}

/** The row to open once `removed` (with the open message among them) are gone: the one that takes its place. */
export function rowAfter(rows: Row[], removed: MessageRef[], open: MessageRef): Row | undefined {
  const keys = new Set(removed.map(refKey));
  const index = rows.findIndex((row) => sameRef(row, open));
  if (index < 0) return undefined;
  return rows.slice(index).find((row) => !keys.has(refKey(row)));
}

/**
 * What the keys act on: the ticked messages, as the bar above them says, and
 * only without any the open one. Whether they can answer too: only that one,
 * while no other is ticked.
 */
export function keyTargets<T extends MessageRef>(checkedRows: T[], openRef: MessageRef | null, open: boolean): { refs: MessageRef[]; answers: boolean } {
  if (!checkedRows.length) return { refs: openRef ? [openRef] : [], answers: open };
  return { refs: checkedRows, answers: open && checkedRows.length === 1 && sameRef(checkedRows[0], openRef) };
}

/**
 * Only the newest of a kind of request counts. Starting one aborts the one
 * before, and a response is used only while its ticket is still current: an
 * abort can come too late to stop a response already on its way.
 */
export class Latest {
  private controller: AbortController | null = null;

  get pending(): boolean {
    return this.controller !== null;
  }

  begin(): Ticket {
    this.cancel();
    const controller = new AbortController();
    this.controller = controller;
    return {
      signal: controller.signal,
      current: () => this.controller === controller,
      end: () => {
        if (this.controller !== controller) return false;
        this.controller = null;
        return true;
      },
    };
  }

  cancel(): void {
    this.controller?.abort();
    this.controller = null;
  }
}

export type Ticket = {
  signal: AbortSignal;
  /** Whether nothing newer has started, nor the request been cancelled. */
  current: () => boolean;
  /** The request is over; whether it was still the current one. */
  end: () => boolean;
};

/** Who a message went to, for the rows of Sent and Drafts: names, and how many more. */
export function recipients(to: string): string {
  // Commas inside a quoted name do not separate addresses.
  const people = (to.match(/(?:"(?:\\.|[^"\\])*"|[^,"])+/g) ?? []).map((part) => part.trim()).filter(Boolean).map((part) => {
    const match = /^(.*?)\s*<([^>]*)>$/.exec(part);
    return (match?.[1].replace(/^"(.*)"$/, '$1').replace(/\\(.)/g, '$1').trim() || match?.[2] || part);
  });
  if (!people.length) return '(no recipient)';
  const shown = people.slice(0, 3).join(', ');
  return people.length > 3 ? `${shown} +${people.length - 3}` : shown;
}

/**
 * The ticked rows after a click on the tick of `key`. With Shift (`from` is
 * the row clicked before) every row in between goes the way of this one; a
 * `from` that is no longer listed counts for nothing.
 */
export function tickRows(rows: Row[], checked: string[], key: string, on: boolean, from: string | null = null): string[] {
  const keys = rows.map(refKey);
  const to = keys.indexOf(key);
  if (to < 0) return checked;
  const start = from === null || !keys.includes(from) ? to : keys.indexOf(from);
  const range = keys.slice(Math.min(start, to), Math.max(start, to) + 1);
  const others = checked.filter((one) => !range.includes(one));
  return on ? [...others, ...range] : others;
}

export type Group = { label: string; rows: Row[] };

const startOfDay = (date: Date, days = 0) => new Date(date.getFullYear(), date.getMonth(), date.getDate() - days).getTime();

/** What a message is listed under: its day for the last week, then its month. */
function groupLabel(seconds: number, now: Date): string {
  const time = seconds * 1000;
  const date = new Date(time);
  // A clock that is ahead somewhere: the date says it best.
  if (time >= startOfDay(now, -1)) return date.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' });
  if (time >= startOfDay(now)) return 'Today';
  if (time >= startOfDay(now, 1)) return 'Yesterday';
  if (time >= startOfDay(now, 6)) return date.toLocaleDateString(undefined, { weekday: 'long' });
  if (date.getFullYear() === now.getFullYear()) {
    return date.getMonth() === now.getMonth() ? 'Earlier this month' : date.toLocaleDateString(undefined, { month: 'long' });
  }
  return date.toLocaleDateString(undefined, { month: 'long', year: 'numeric' });
}

/** The rows under the headings of the list, in the order they come. */
export function groupRows(rows: Row[], now = new Date()): Group[] {
  const groups: Group[] = [];
  for (const row of rows) {
    const label = groupLabel(row.internal_date, now);
    const last = groups[groups.length - 1];
    if (last?.label === label) last.rows.push(row);
    else groups.push({ label, rows: [row] });
  }
  return groups;
}

/** The date in a row under such a heading: the time while the heading says the day, then the day. */
export function rowDate(seconds: number, now = new Date()): string {
  const date = new Date(seconds * 1000);
  return seconds * 1000 >= startOfDay(now, 6)
    ? date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    : date.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
}
