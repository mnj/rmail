import { describe, expect, test } from 'bun:test';
import { Latest, MailList, MessageRef, appendPage, emptyList, recipients, refKey, refreshList, removeRows, rowAfter, updateRows, withFlag } from './maillist';
import type { Message, MessagePage } from './types';

const inbox = { folder: 'INBOX', query: '', meaning: false };
const none = new Set<string>();

/** Message `uid`, received `uid` seconds in: higher UIDs are newer. */
const message = (uid: number, flags: string[] = []): Message => ({
  uid, flags, size: 1, internal_date: uid, from: 'a@example.test', to: 'b@example.test', subject: `m${uid}`, snippet: '', has_attachments: false,
});
const range = (from: number, to: number) => Array.from({ length: from - to + 1 }, (_, i) => from - i);
const page = (uids: number[], total: number, uidvalidity = 7): MessagePage => ({ uidvalidity, total, messages: uids.map((uid) => message(uid)) });
const loaded = (uids: number[], total: number, view = inbox): MailList => refreshList(emptyList(view), page(uids, total), none);
const uids = (list: MailList) => list.rows.map((row) => row.uid);
const ref = (uid: number, folder = 'INBOX', uidvalidity = 7): MessageRef => ({ folder, uid, uidvalidity });

describe('refreshing', () => {
  test('rows carry the folder and UIDVALIDITY they were listed under', () => {
    expect(loaded([2, 1], 2).rows[0]).toMatchObject({ folder: 'INBOX', uidvalidity: 7, uid: 2 });
  });

  test('a refresh of the first page keeps the pages loaded below it', () => {
    const list = appendPage(loaded(range(120, 71), 120), page(range(70, 21), 120), none).list;
    const next = refreshList(list, page(range(121, 72), 121), none);
    expect(uids(next)).toEqual(range(121, 21));
    expect(next.total).toBe(121);
  });

  test('rows gone or changed elsewhere follow the server', () => {
    const list = appendPage(loaded(range(10, 6), 10), page(range(5, 1), 10), none).list;
    const fresh = page([10, 8, 7, 6, 5], 9);
    fresh.messages[0].flags = ['\\Seen'];
    const next = refreshList(list, fresh, none);
    expect(uids(next)).toEqual([10, 8, 7, 6, 5, 4, 3, 2, 1]);
    expect(next.rows[0].flags).toEqual(['\\Seen']);
  });

  test('a complete page is the whole list', () => {
    expect(uids(refreshList(loaded([5, 4, 3], 3), page([5, 3], 2), none))).toEqual([5, 3]);
    expect(uids(refreshList(loaded([5, 4, 3], 3), page([], 0), none))).toEqual([]);
  });

  test('messages of the same second are ordered by UID', () => {
    const at = (uid: number) => ({ ...message(uid), internal_date: 100 });
    const list = refreshList(emptyList(inbox), { uidvalidity: 7, total: 4, messages: [at(4), at(3), at(2), at(1)] }, none);
    // 3 was deleted elsewhere; 1 is below the page and stays.
    expect(uids(refreshList(list, { uidvalidity: 7, total: 3, messages: [at(4), at(2)] }, none))).toEqual([4, 2, 1]);
  });

  test('a replaced folder keeps nothing of the old one', () => {
    const next = refreshList(loaded(range(60, 11), 60), page([2, 1], 60, 8), none);
    expect(uids(next)).toEqual([2, 1]);
    expect(next.uidvalidity).toBe(8);
  });

  test('a response from before a move does not bring the message back', () => {
    const list = removeRows(loaded([3, 2, 1], 3), [ref(2)]);
    const next = refreshList(list, page([3, 2, 1], 3), new Set([refKey(ref(2))]));
    expect(uids(next)).toEqual([3, 1]);
    expect(next.total).toBe(2);
  });

  test('results by meaning keep their ranking', () => {
    const view = { ...inbox, query: 'boats', meaning: true };
    const list = appendPage(loaded([3, 9], 3, view), page([5], 3), none).list;
    expect(uids(refreshList(list, page([9, 3], 3), none))).toEqual([9, 3, 5]);
  });
});

describe('loading more', () => {
  test('appends, and says when the folder changed in between', () => {
    const list = loaded([9, 8, 7], 6);
    expect(appendPage(list, page([6, 5, 4], 6), none)).toMatchObject({ complete: true });
    // New mail pushed 7 on to this page.
    const pushed = appendPage(list, page([7, 6, 5], 7), none);
    expect(uids(pushed.list)).toEqual([9, 8, 7, 6, 5]);
    expect(pushed.complete).toBe(false);
    // 8 was deleted elsewhere: 6 is on neither page.
    expect(appendPage(list, page([5, 4], 5), none).complete).toBe(false);
    expect(appendPage(list, page([2, 1], 6, 8), none)).toEqual({ list, complete: false });
  });
});

describe('own changes', () => {
  test('only the message named is touched, not its namesake in another folder', () => {
    const list = loaded([3, 2, 1], 3);
    for (const other of [ref(2, 'Sent'), ref(2, 'INBOX', 8)]) {
      expect(removeRows(list, [other])).toEqual(list);
      expect(updateRows(list, [other], (row) => ({ ...row, subject: 'x' }))).toEqual(list);
    }
    expect(uids(removeRows(list, [ref(2)]))).toEqual([3, 1]);
  });

  test('removing twice counts once', () => {
    const once = removeRows(loaded([3, 2, 1], 80), [ref(2)]);
    expect(once.total).toBe(79);
    expect(removeRows(once, [ref(2)]).total).toBe(79);
  });

  test('flags are set once, whatever their case', () => {
    expect(withFlag(['\\seen', 'x'], '\\Seen', true)).toEqual(['x', '\\Seen']);
    expect(withFlag(['\\seen', 'x'], '\\Seen', false)).toEqual(['x']);
  });

  test('the row below takes the place of the open message', () => {
    const { rows } = loaded([4, 3, 2, 1], 4);
    const next = (removed: number[], open: number) => rowAfter(rows, removed.map((uid) => ref(uid)), ref(open))?.uid;
    expect(next([3], 3)).toBe(2);
    expect(next([4, 3, 2], 3)).toBe(1);
    expect(next([1], 1)).toBeUndefined();
    expect(next([9], 9)).toBeUndefined();
  });
});

describe('Latest', () => {
  test('a newer request aborts and outdates the one before', () => {
    const latest = new Latest();
    const first = latest.begin();
    const second = latest.begin();
    expect(first.signal.aborted).toBe(true);
    expect(first.current()).toBe(false);
    expect(first.end()).toBe(false);
    // The old one ending does not end the new one.
    expect(second.current()).toBe(true);
    expect(latest.pending).toBe(true);
    expect(second.end()).toBe(true);
    expect(latest.pending).toBe(false);
  });

  test('cancelling outdates without a successor', () => {
    const latest = new Latest();
    const ticket = latest.begin();
    latest.cancel();
    expect([ticket.signal.aborted, ticket.current(), latest.pending]).toEqual([true, false, false]);
  });
});

test('recipients', () => {
  expect(recipients('"Berg, Jonas" <jonas@example.test>, ann@example.test')).toBe('Berg, Jonas, ann@example.test');
  expect(recipients('<ann@example.test>')).toBe('ann@example.test');
  expect(recipients('A <a@x>, B <b@x>, C <c@x>, D <d@x>, E <e@x>')).toBe('A, B, C +2');
  expect(recipients('"A \\"Al\\" B" <a@x>')).toBe('A "Al" B');
  expect(recipients(' ')).toBe('(no recipient)');
});
