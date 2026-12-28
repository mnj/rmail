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
  const [ben, cleo] = ['Ben <ben@example.test>', 'Cleo <cleo@example.test>'];
  const said = (lines: Line[], names: string[] = []) => [...newcomers(lines, own, names)].map(([at, { text, suspicious }]) => [Number(at.split('/')[1]), text, suspicious]);
  const fresh = 'New in this conversation';

  test('is said once, and not of who began or of the user', () => {
    const lines = [line(1), line(2, { from: 'Me <ME@example.test>' }), line(3, { from: ben }), line(4, { from: 'Ben <BEN@example.test>' }), line(5)];
    expect(said(lines)).toEqual([[3, fresh, false]]);
  });

  test('whom the user or somebody known wrote to is known', () => {
    // The user asks, and gets an answer.
    expect(said([line(1, { from: 'me@example.test', to: ben }), line(2, { from: ben })])).toEqual([]);
    expect(said([line(1, { from: 'me@example.test', to: '', bcc: 'BEN@example.test' }), line(2, { from: ben })])).toEqual([]);
    // Two others who were asked, too.
    expect(said([line(1, { to: `me@example.test, "Ben, B." <ben@example.test>`, cc: cleo }), line(2, { from: ben }), line(3, { from: cleo })])).toEqual([]);
    // Not before that, and not by what is written in a draft.
    expect(said([line(1), line(2, { from: ben }), line(3, { cc: ben })])).toEqual([[2, fresh, false]]);
    expect(said([line(1), line(2, { from: 'me@example.test', to: ben, flags: ['\\Draft'] }), line(3, { from: ben })])).toEqual([[3, fresh, false]]);
  });

  test('somebody new does not make others known', () => {
    expect(said([line(1), line(2, { from: ben, cc: cleo }), line(3, { from: cleo })])).toEqual([[2, fresh, false], [3, fresh, false]]);
  });

  test('a known name with another address is pointed out, each time', () => {
    const was = 'Same name as before, other address (was anna@example.test)';
    const lines = ['Anna Berg <anna@example.test>', 'ANNA  berg <anna@elsewhere.test>', 'Anna\u200b Berg <anna@elsewhere.test>', '"Anna.Berg" <x@elsewhere.test>', '\uff21nna Berg <y@elsewhere.test>', '"anna@example.test" <z@elsewhere.test>'];
    expect(said(lines.map((from, index) => line(index + 1, { from })))).toEqual([2, 3, 4, 5, 6].map((uid) => [uid, was, true]));
    // Also a name that was only written to, and not when somebody known gave the other address.
    expect(said([line(1, { cc: ben }), line(2, { from: 'Ben <ben@elsewhere.test>' })])).toEqual([[2, 'Same name as before, other address (was ben@example.test)', true]]);
    expect(said([line(1, { cc: 'Anna <anna@elsewhere.test>' }), line(2, { from: 'Anna <anna@elsewhere.test>' })])).toEqual([]);
  });

  test('so is the name of the user', () => {
    const mine = [[2, 'Your name, but not your address', true]];
    expect(said([line(1), line(2, { from: 'Jo Doe <jo@elsewhere.test>' })], ['Jo Doe', ''])).toEqual(mine);
    expect(said([line(1, { to: 'Jo Doe <me@example.test>' }), line(2, { from: 'jo doe <jo@elsewhere.test>' })])).toEqual(mine);
    expect(said([line(1), line(2, { from: '"me@example.test" <jo@elsewhere.test>' })])).toEqual(mine);
  });

  test('a From without an address is somebody new too', () => {
    expect(said([line(1), line(2, { from: 'Somebody' })])).toEqual([[2, fresh, false]]);
    // One without a name is like no other.
    expect(said([line(1, { from: '<a@example.test>' }), line(2, { from: '' }), line(3, { from: '"" <b@example.test>' })]).every(([, , suspicious]) => !suspicious)).toBe(true);
  });

  test('a thousand messages to a hundred people take no time', () => {
    const to = Array.from({ length: 100 }, (_, i) => `Person ${i} <p${i}@example.test>`).join(', ');
    const lines = Array.from({ length: 1000 }, (_, i) => line(i + 1, { from: `Person ${i % 100} <p${i % 100}@example.test>`, to }));
    const started = performance.now();
    expect(said(lines)).toEqual([]);
    expect(performance.now() - started).toBeLessThan(2000);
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
