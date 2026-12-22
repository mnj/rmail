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
const sortsAfter = (row: Row, other: Row) => row.internal_date < other.internal_date || (row.internal_date === other.internal_date && row.uid < other.uid);

/**
 * A fresh copy of the top of the list, from a refresh. It replaces the rows it
 * covers (so new mail appears, and rows gone or changed elsewhere follow) and
 * keeps those loaded below it.
 */
export function refreshList(list: MailList, page: MessagePage, gone: Gone): MailList {
  const { rows, total } = rowsOf(list, page, gone);
  const next = { ...list, uidvalidity: page.uidvalidity, total, loaded: true };
  if (!list.loaded || list.uidvalidity !== page.uidvalidity || rows.length === 0 || rows.length >= total) return { ...next, rows };
  const fresh = new Set(rows.map(refKey));
  const last = rows[rows.length - 1];
  // A search by meaning is ranked, not sorted by date: what the page lacks came after it.
  const below = list.rows.filter((row) => !fresh.has(refKey(row)) && (list.meaning || sortsAfter(row, last)));
  return { ...next, rows: [...rows, ...below].slice(0, total) };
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
