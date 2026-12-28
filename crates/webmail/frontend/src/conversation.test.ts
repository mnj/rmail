import { describe, expect, test } from 'bun:test';
import { Letter, Line, MOST_OPEN, answered, firstOpen, newcomers, pieces } from './conversation';
import { refKey } from './maillist';
import { formatFullDate, formatListDate } from './types';

const line = (uid: number, more: Partial<Line> = {}): Line => ({
  folder: 'INBOX', uidvalidity: 7, uid, flags: ['\\Seen'], size: 1, internal_date: uid, from: 'Anna <anna@example.test>', to: 'me@example.test', subject: 's', snippet: '', has_attachments: false, ...more,
});
const key = (uid: number, folder = 'INBOX') => refKey({ folder, uidvalidity: 7, uid });
const unread = { flags: [] };

describe('what is unfolded at first', () => {
  test('the chosen message and what is unread, but no drafts', () => {
    const lines = [line(1), line(2, unread), line(3), line(4, { ...unread, folder: 'Drafts' }), line(5, { flags: ['\\Draft'] }), line(6)];
    expect(firstOpen(lines, key(6))).toEqual([key(2), key(6)]);
  });

  test('of many unread ones the newest, so that not all are fetched and marked as read', () => {
    const lines = Array.from({ length: 1000 }, (_, i) => line(i + 1, unread));
    const open = firstOpen(lines, key(1000));
    expect(open).toHaveLength(MOST_OPEN);
    expect(open[0]).toBe(key(1000 - MOST_OPEN + 1));
    // The chosen one is among them wherever it is.
    expect(firstOpen(lines, key(1))).toContain(key(1));
  });
});

test('an answer is to the newest message that is unfolded and loaded', () => {
  const lines = [line(1), line(2), line(3), line(4, { folder: 'Drafts' })];
  const letters: Record<string, Letter> = Object.fromEntries(lines.map((one) => [refKey(one), { detail: { ...one } as unknown as Letter['detail'], error: '', remote: false }]));
  const to = (...shown: string[]) => answered(lines, shown, (one) => letters[one])?.detail.uid;
  expect(to(key(1), key(2), key(4, 'Drafts'))).toBe(2);
  expect(to(key(4, 'Drafts'))).toBeUndefined();
  expect(to()).toBeUndefined();
  letters[key(2)] = { detail: null, error: '', remote: false };
  expect(to(key(1), key(2))).toBe(1);
});

describe('who came in later', () => {
  const own = ['me@example.test'];

  test('is said once, and not of who began or of the user', () => {
    const lines = [line(1), line(2, { from: 'Me <ME@example.test>' }), line(3, { from: 'Ben <ben@example.test>' }), line(4, { from: 'Ben <BEN@example.test>' }), line(5)];
    expect([...newcomers(lines, own)]).toEqual([[key(3), 'New in this conversation']]);
  });

  test('a known name with another address is pointed out', () => {
    const lines = [line(1), line(2, { from: 'ANNA <anna@elsewhere.test>' })];
    expect(newcomers(lines, own).get(key(2))).toBe('Same name as before, other address (was anna@example.test)');
  });

  test('a From without an address is somebody new too', () => {
    expect(newcomers([line(1), line(2, { from: 'Anna' })], own).size).toBe(1);
  });
});

test('long runs of folded messages are put away', () => {
  const lines = Array.from({ length: 1000 }, (_, i) => line(i + 1));
  const drawn = pieces(lines, [key(1000)], false);
  expect(drawn.map((piece) => ('line' in piece ? piece.line.uid : piece.hidden.length))).toEqual([1, 997, 999, 1000]);
  expect(pieces(lines, [key(1000)], true)).toHaveLength(1000);
  expect(pieces(lines.slice(0, 6), [key(6)], false)).toHaveLength(6);
});

test('dates read as the browser writes them, also for a thousand lines', () => {
  const now = new Date();
  const seconds = (date: Date) => Math.floor(date.getTime() / 1000);
  expect(formatListDate(seconds(now))).toBe(now.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }));
  const before = new Date(now.getTime() - 3 * 86400000);
  expect(formatListDate(seconds(before))).toBe(before.toLocaleDateString(undefined, { weekday: 'short' }));
  const old = new Date(2020, 1, 3, 4, 5);
  expect(formatListDate(seconds(old))).toBe(old.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }));
  expect(formatFullDate(seconds(old))).toBe(old.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }));
  // A date that no calendar has is no reason to show nothing.
  expect(formatListDate(9e15)).toBe('Invalid Date');
  expect(formatFullDate(9e15)).toBe('Invalid Date');
});
