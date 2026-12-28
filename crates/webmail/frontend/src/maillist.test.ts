import { describe, expect, test } from 'bun:test';
import { Latest, MAX_PAGE, MailList, MessageRef, Row, appendPage, elsewhere, emptyList, fetchShown, groupRows, holds, keyTargets, markRows, messagesFor, participants, recipients, refKey, refsOf, refreshList, removeRows, rowAfter, rowDate, rowKey, targetOf, tickRows, ticksFor, updateRows, withFlag } from './maillist';
import type { Message, MessagePage } from './types';
import { growsWithSize } from '../testing/pace';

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

/** A folder as the server lists it, newest first, with the pages asked of it. */
function serve(from: number[], uidvalidity = 7) {
  const messages = from.map((uid) => message(uid));
  return {
    messages, uidvalidity, asked: [] as [limit: number, offset: number][],
    remove(uid: number) { messages.splice(messages.findIndex((m) => m.uid === uid), 1); },
    add(uid: number) { messages.unshift(message(uid)); },
  };
}
async function refresh(list: MailList, server: ReturnType<typeof serve>, afterCall?: (call: number) => void, size = 50) {
  const answer = await fetchShown(list, size, async (limit, offset) => {
    expect(limit).toBeLessThanOrEqual(MAX_PAGE);
    server.asked.push([limit, offset]);
    const answered = { uidvalidity: server.uidvalidity, total: server.messages.length, messages: server.messages.slice(offset, offset + limit) };
    afterCall?.(server.asked.length);
    return answered;
  });
  return refreshList(list, answer, none);
}

describe('refreshing', () => {
  test('rows carry the folder and UIDVALIDITY they were listed under', () => {
    expect(loaded([2, 1], 2).rows[0]).toMatchObject({ folder: 'INBOX', uidvalidity: 7, uid: 2 });
  });

  test('rows gone or changed elsewhere follow the server, however far down', async () => {
    const list = loaded(range(450, 1), 450);
    const server = serve(range(450, 1).filter((uid) => uid !== 40));
    server.messages.find((m) => m.uid === 30)!.flags = ['\\Seen'];
    const next = await refresh(list, server);
    expect(uids(next)).toEqual(range(450, 1).filter((uid) => uid !== 40));
    expect(next.rows.find((row) => row.uid === 30)!.flags).toEqual(['\\Seen']);
    // Pages overlap by one message.
    expect(server.asked).toEqual([[200, 0], [200, 199], [52, 398]]);
  });

  test('"Load more" after that skips nothing', async () => {
    const all = range(500, 1).filter((uid) => uid !== 290);
    const next = await refresh(loaded(range(500, 251), 500), serve(all));
    expect(next.rows).toHaveLength(250);
    const more = appendPage(next, page(all.slice(next.rows.length, next.rows.length + 50), all.length), none);
    expect(more.complete).toBe(true);
    expect(uids(more.list)).toEqual(all.slice(0, 300));
  });

  test('new mail does not push the last rows out, nor pull in more', async () => {
    const next = await refresh(loaded(range(300, 251), 300), serve(range(303, 1)));
    expect(uids(next)).toEqual(range(303, 251));
    expect(next.total).toBe(303);
    // Also when the last row is itself gone.
    expect(uids(await refresh(loaded(range(300, 251), 300), serve(range(303, 1).filter((uid) => uid !== 251))))).toEqual(range(303, 252));
  });

  test('starts over when the folder changes between two pages', async () => {
    const server = serve(range(400, 1));
    const next = await refresh(loaded(range(400, 101), 400), server, (call) => { if (call === 1) server.remove(350); });
    expect(uids(next)).toEqual(range(400, 100).filter((uid) => uid !== 350));
    expect(server.asked.filter(([, offset]) => offset === 0)).toHaveLength(2);
  });

  test('gives up starting over in a folder that keeps changing', async () => {
    const server = serve(range(400, 1));
    let top = 400;
    const next = await refresh(loaded(range(400, 101), 400), server, () => server.add(top += 1));
    expect(new Set(uids(next)).size).toBe(next.rows.length);
    expect(next.rows.length).toBeGreaterThanOrEqual(300);
    expect(server.asked.length).toBeLessThan(12);
  });

  test('a list that got shorter, or empty', async () => {
    expect(uids(await refresh(loaded([5, 4, 3], 3), serve([5, 3])))).toEqual([5, 3]);
    expect(await refresh(loaded([5, 4, 3], 3), serve([]))).toMatchObject({ rows: [], total: 0, loaded: true });
  });

  test('messages of the same second are ordered by UID', async () => {
    const at = (uid: number) => ({ ...message(uid), internal_date: 100 });
    const list = refreshList(emptyList(inbox), { uidvalidity: 7, total: 4, messages: [at(4), at(3)] }, none);
    const server = serve([]);
    server.messages.push(at(6), at(5), at(4), at(3), at(2), at(1));
    expect(uids(await refresh(list, server, undefined, 2))).toEqual([6, 5, 4, 3]);
  });

  test('a replaced folder keeps nothing of the old one', async () => {
    const server = serve(range(60, 1), 8);
    const next = await refresh(loaded(range(60, 11), 60), server);
    expect(next.uidvalidity).toBe(8);
    expect(next.rows.every((row) => row.uidvalidity === 8)).toBe(true);
  });

  test('a response from before a move does not bring the message back', () => {
    const list = removeRows(loaded([3, 2, 1], 3), [ref(2)]);
    const next = refreshList(list, page([3, 2, 1], 3), new Set([refKey(ref(2))]));
    expect(uids(next)).toEqual([3, 1]);
    expect(next.total).toBe(2);
  });

  test('results by meaning keep their ranking', async () => {
    const list = loaded([3, 9, 5], 3, { ...inbox, query: 'boats', meaning: true });
    expect(uids(await refresh(list, serve([9, 3, 5, 7]), undefined, 2))).toEqual([9, 3, 5]);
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

test('recipients', async () => {
  expect(recipients('"Berg, Jonas" <jonas@example.test>, ann@example.test')).toBe('Berg, Jonas, ann@example.test');
  expect(recipients('<ann@example.test>')).toBe('ann@example.test');
  expect(recipients('A <a@x>, B <b@x>, C <c@x>, D <d@x>, E <e@x>')).toBe('A, B, C +2');
  expect(recipients('"A \\"Al\\" B" <a@x>')).toBe('A "Al" B');
  expect(recipients(' ')).toBe('(no recipient)');
  // Whatever is in the header, the page does not wait for it.
  for (const piece of ['\\"', '"', '",', ' ', '<', ' <a@b>', ',']) await growsWithSize(200_000, (size) => recipients(`"${piece.repeat(size)}`), JSON.stringify(piece));
}, 300_000);

describe('ticking', () => {
  const rows = loaded([5, 4, 3, 2, 1], 5).rows;
  const keys = (...wanted: number[]) => wanted.map((uid) => refKey(ref(uid)));

  test('one row at a time without Shift', () => {
    expect(tickRows(rows, [], keys(3)[0], true)).toEqual(keys(3));
    expect(tickRows(rows, keys(3, 1), keys(3)[0], false)).toEqual(keys(1));
    // Twice is still once.
    expect(tickRows(rows, keys(3), keys(3)[0], true)).toEqual(keys(3));
  });

  test('with Shift everything in between, in either direction', () => {
    expect(tickRows(rows, keys(4), keys(2)[0], true, keys(4)[0])).toEqual(keys(4, 3, 2));
    expect(tickRows(rows, keys(2), keys(4)[0], true, keys(2)[0])).toEqual(keys(4, 3, 2));
    expect(tickRows(rows, keys(5, 4, 3, 2), keys(4)[0], false, keys(2)[0])).toEqual(keys(5));
  });

  test('a row that has gone since cannot start a range, nor be ticked', () => {
    expect(tickRows(rows, [], keys(2)[0], true, keys(9)[0])).toEqual(keys(2));
    expect(tickRows(rows, keys(1), keys(9)[0], true, keys(2)[0])).toEqual(keys(1));
    // The same UID in another folder is another message.
    expect(tickRows(rows, [], keys(2)[0], true, refKey(ref(5, 'Archive')))).toEqual(keys(2));
  });
});

describe('headings', () => {
  // A Wednesday, just after midnight.
  const now = new Date(2026, 11, 23, 0, 30);
  const at = (...when: [number, number, number, number, number]) => new Date(...when).getTime() / 1000;
  const rowsAt = (times: number[]) => times.map((internal_date, i) => ({ ...message(100 - i), ...ref(100 - i), internal_date }));

  test('days of the last week, then months, in the order of the list', () => {
    const groups = groupRows(rowsAt([
      at(2026, 11, 23, 0, 10), at(2026, 11, 22, 23, 50), at(2026, 11, 22, 1, 0), at(2026, 11, 21, 12, 0), at(2026, 11, 17, 0, 0),
      at(2026, 11, 16, 23, 59), at(2026, 10, 30, 9, 0), at(2025, 11, 23, 9, 0),
    ]), now);
    expect(groups.map((group) => group.rows.length)).toEqual([1, 2, 1, 1, 1, 1, 1]);
    expect(groups.slice(0, 2).map((group) => group.label)).toEqual(['Today', 'Yesterday']);
    expect(groups[4].label).toBe('Earlier this month');
    expect(groups[6].label).toContain('2025');
    expect(new Set(groups.map((group) => group.label)).size).toBe(7);
  });

  test('no message is lost or listed twice, whatever the dates', () => {
    const rows = rowsAt([at(2027, 5, 1, 0, 0), at(2026, 11, 23, 0, 0), 0, at(2026, 11, 23, 0, 0), -1]);
    expect(groupRows(rows, now).flatMap((group) => group.rows)).toEqual(rows);
    expect(groupRows(rows, now)[0].label).toContain('2027');
    expect(groupRows([], now)).toEqual([]);
  });

  test('a row says the time while its heading says the day', () => {
    expect(rowDate(at(2026, 11, 17, 9, 5), now)).toMatch(/9[:.]05/);
    expect(rowDate(at(2026, 11, 16, 9, 5), now)).not.toMatch(/[:]/);
  });
});


const row = (uid: number, more: Partial<Row> = {}): Row => ({ ...message(uid), ...ref(uid), ...more });

test('the keys act on what is ticked, and without ticks on the open message', () => {
  const targets = (rows: Row[], open?: Row) => {
    const { targets: found, answers } = keyTargets(rows.map((one) => targetOf(one)), open ? targetOf(open) : null);
    for (const action of ['delete', 'flag', 'unflag', 'mark_unread']) expect(messagesFor(action, found)).toEqual(found.flatMap(({ refs }) => refs));
    return { refs: messagesFor('archive', found).map(refKey), answers };
  };
  const keys = (...uids: number[]) => uids.map((uid) => refKey(ref(uid)));
  // Message 7 is open, 11 to 13 are ticked: Delete must not take 7.
  expect(targets([row(11), row(12), row(13)], row(7))).toEqual({ refs: keys(11, 12, 13), answers: false });
  expect(targets([], row(7))).toEqual({ refs: keys(7), answers: true });
  expect(targets([row(11)])).toEqual({ refs: keys(11), answers: false });
  expect(targets([])).toEqual({ refs: [], answers: false });
});

test('the keys to answer are for the open message, while no other is ticked', () => {
  const answers = (ticked: Row) => keyTargets([targetOf(ticked)], targetOf(row(7))).answers;
  expect(answers(row(7))).toBe(true);
  expect(answers(row(11))).toBe(false);
  // The same number in another folder, or in one that was made anew, is another message.
  expect(answers(row(7, { folder: 'Archive' }))).toBe(false);
  expect(answers(row(7, { uidvalidity: 2 }))).toBe(false);
});

test('a message that is gone is not acted on', () => {
  expect(keyTargets([], null).targets).toEqual([]);
});

describe('conversations', () => {
  /** A conversation with these messages here, newest first, and `others` in other folders. */
  const talk = (id: string, uids: number[], { unseen = [] as number[], flagged = [] as number[], others = 0 } = {}): Message => ({
    ...message(uids[0], [...(unseen.length ? [] : ['\\Seen']), ...(flagged.length ? ['\\Flagged'] : [])]),
    conversation: { id, count: uids.length + others, people: ['Anna <anna@example.test>'], senders: 1, uids, unseen, flagged },
  });
  const listed = (messages: Message[], total = messages.length) => refreshList(emptyList(inbox), { uidvalidity: 7, total, messages }, none);
  const list = listed([talk('1', [9, 5, 2], { unseen: [9, 5], flagged: [2], others: 2 }), talk('2', [8]), talk('3', [7, 6])]);
  const refs = (...uids: number[]) => uids.map((uid) => ref(uid));

  test('a row stands for its messages in the folder, and for no others', () => {
    expect(refsOf(list.rows[0])).toEqual(refs(9, 5, 2));
    expect(elsewhere(list.rows)).toBe(2);
    expect(holds(list.rows[0], ref(5))).toBe(true);
    expect(holds(list.rows[0], ref(8))).toBe(false);
    expect(holds(list.rows[0], ref(5, 'Sent'))).toBe(false);
  });

  test('it is the same row after a newer message', () => {
    const next = refreshList(list, { uidvalidity: 7, total: 3, messages: [talk('2', [10, 8]), talk('1', [9, 5, 2]), talk('3', [7, 6])] }, none);
    expect(rowKey(next.rows[0])).toBe(rowKey(list.rows[1]));
    // A folder that was made anew has other rows.
    expect(rowKey({ ...list.rows[0], uidvalidity: 8 })).not.toBe(rowKey(list.rows[0]));
  });

  test('it goes with the last of its messages, and not before', () => {
    const fewer = removeRows(list, refs(9));
    expect(fewer.rows[0]).toMatchObject({ uid: 5, conversation: { uids: [5, 2], unseen: [5], flagged: [2], count: 4 } });
    expect(fewer.total).toBe(3);
    const read = removeRows(list, refs(9, 5));
    expect(read.rows[0].flags).toEqual(expect.arrayContaining(['\\Seen', '\\Flagged']));
    const gone = removeRows(list, refs(9, 5, 2));
    expect(gone.rows.map((one) => one.uid)).toEqual([8, 7]);
    expect(gone.total).toBe(2);
  });

  test('an answer from before a move does not bring its messages back', () => {
    const late = { uidvalidity: 7, total: 3, messages: [talk('1', [9, 5, 2]), talk('2', [8]), talk('3', [7, 6])] };
    const after = refreshList(list, late, new Set(refs(9, 8).map(refKey)));
    expect(after.rows.map((one) => one.uid)).toEqual([5, 7]);
    expect(after.total).toBe(2);
  });

  test('it is unread while one message is, and starred while one is', () => {
    const seen = (on: boolean) => (flags: string[]) => withFlag(flags, '\\Seen', on);
    const one = markRows(list, refs(9), seen(true));
    expect(one.rows[0].flags).not.toContain('\\Seen');
    const all = markRows(one, refs(5), seen(true));
    expect(all.rows[0].flags).toContain('\\Seen');
    expect(markRows(all, refs(2), seen(false)).rows[0].conversation!.unseen).toEqual([2]);
    expect(markRows(list, refs(9, 5, 2), (flags) => withFlag(flags, '\\Flagged', false)).rows[0]).toMatchObject({ flags: [], conversation: { flagged: [], unseen: [9, 5] } });
    // The others are the same objects: their rows are not drawn again.
    expect(one.rows[1]).toBe(list.rows[1]);
  });

  test('the next one is opened, or the same one while some of it stays', () => {
    expect(rowAfter(list.rows, refs(9, 5, 2), ref(9))?.uid).toBe(8);
    expect(rowAfter(list.rows, refs(5), ref(9))?.uid).toBe(9);
    expect(rowAfter(list.rows, refs(7, 6), ref(7))).toBeUndefined();
    // Not the one that was deleted: the newest that is left, of three and of two.
    expect(rowAfter(list.rows, refs(9), ref(9))).toMatchObject({ uid: 5, conversation: { uids: [5, 2] } });
    expect(rowAfter(list.rows, refs(7), ref(7))).toMatchObject({ uid: 6, conversation: { uids: [6] } });
    expect(rowAfter(list.rows, refs(8), ref(8))?.uid).toBe(7);
  });

  test('the keys act on all of what is ticked', () => {
    const [first, , third] = list.rows.map((one) => targetOf(one));
    expect(keyTargets([first], first)).toEqual({ targets: [first], answers: true });
    expect(keyTargets([third], first)).toEqual({ targets: [third], answers: false });
    expect(messagesFor('delete', [first, third])).toEqual(refs(9, 5, 2, 7, 6));
    expect(messagesFor('mark_read', [third])).toEqual(refs(7, 6));
  });

  test('one message gets the star or is unread again, and the star is taken off all', () => {
    const starred = listed([talk('1', [9, 5, 2], { flagged: [5, 2] }), talk('2', [8]), talk('3', [7, 6])]).rows.map((one) => targetOf(one));
    expect(messagesFor('flag', starred)).toEqual(refs(9, 8, 7));
    expect(messagesFor('mark_unread', starred)).toEqual(refs(9, 8, 7));
    expect(messagesFor('unflag', starred)).toEqual(refs(5, 2));
  });

  test('what comes after a row was ticked is not moved with it', () => {
    const keys = [rowKey(list.rows[0])];
    const ticks = ticksFor(list.rows, new Map(), keys);
    const next = listed([talk('1', [10, 9, 5]), talk('2', [8]), talk('3', [7, 6])]);
    // Another tick changes nothing about the first one.
    const more = ticksFor(next.rows, ticks, [...keys, rowKey(next.rows[2]), 'not listed']);
    expect([...more.keys()]).toEqual([keys[0], rowKey(next.rows[2])]);
    const target = targetOf(next.rows[0], more.get(keys[0]));
    expect(target).toMatchObject({ refs: refs(9, 5), late: refs(10), newest: ref(10) });
    expect(messagesFor('archive', [target])).toEqual(refs(9, 5));
    // Ticked anew, it is for all that is there now.
    expect(targetOf(next.rows[0], ticksFor(next.rows, new Map(), keys).get(keys[0])).late).toEqual([]);
  });

  test('"Load more" does not list one twice that has moved down', () => {
    const more = appendPage({ ...list, total: 4 }, { uidvalidity: 7, total: 4, messages: [talk('3', [7, 6]), talk('4', [1])] }, none);
    expect(more.list.rows.map((one) => one.conversation!.id)).toEqual(['1', '2', '3', '4']);
  });

  test('people are named by who began and who else wrote last, and the one whose words are shown is always there', () => {
    const said = (from: string, people: string[], senders = people.length) => {
      const { others, writer } = participants({ id: '1', count: 9, people, senders, uids: [1], unseen: [], flagged: [] }, from, ['Me@example.test']);
      return [others, writer];
    };
    const [anna, ben, cleo, me] = ['Anna <anna@example.test>', 'Ben <ben@example.test>', 'Cleo <cleo@example.test>', 'My Name <me@example.test>'];
    expect(said(anna, [anna])).toEqual(['', 'Anna']);
    expect(said(me, [anna, me])).toEqual(['Anna, ', 'me']);
    // The user's own answer is newer, but in another folder.
    expect(said(ben, [anna, ben, me])).toEqual(['Anna, me, ', 'Ben']);
    expect(said(cleo, [anna, ben, cleo], 7)).toEqual(['Anna … Ben, ', 'Cleo']);
    // Not among those who wrote last.
    expect(said('Dora <dora@example.test>', [anna, ben, cleo], 4)).toEqual(['Anna, Ben, Cleo, ', 'Dora']);
    expect(said('', [])).toEqual(['', '(unknown)']);
    // Whoever calls themselves by the user's address is not the user.
    expect(said('"me@example.test" <mallory@example.test>', [anna])[1]).not.toBe('me');
  });
});
