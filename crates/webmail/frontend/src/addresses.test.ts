import { expect, test } from 'bun:test';
import { addressList, addressParts, blockOf, brief, entriesBefore, formatAddress, otherRecipients, splitAddress, trimLines } from './types';
import { growsWithSize } from '../testing/pace';

test('a separator in a quoted name does not end the address', () => {
  expect(addressList('"Doe, Jo" <jo@x.test>, al@x.test; "B; \\"C, D\\"" <b@x.test>,')).toEqual([
    '"Doe, Jo" <jo@x.test>', 'al@x.test', '"B; \\"C, D\\"" <b@x.test>',
  ]);
  expect(addressList(' , ;\n')).toEqual([]);
});

test('a quote that is still open quotes nothing', () => {
  expect(addressParts('al@x.test, "Doe, J')).toEqual(['al@x.test', ' "Doe', ' J']);
  expect(addressParts('"Doe, Jo" <jo@x.test>, "B, c\\')).toEqual(['"Doe, Jo" <jo@x.test>', ' "B', ' c\\']);
});

test('a name whose quote is open is one entry with what is typed after a separator in it', () => {
  for (const [value, before] of [
    ['"Doe, Jo', []], ['"Doe', []], ['"Doe,', []], ['"Doe; Jo, the', []], ['"D\\"oe, Jo', []], ['Jo', []], ['', []],
    ['al@x.test, "Doe, Jo', ['al@x.test']], ['al@x.test, Jo', ['al@x.test']], ['"Doe, Al" <al@x.test>, "Doe, Jo', ['"Doe, Al" <al@x.test>']],
    // What was finished stays, whatever its quotes are like.
    ['"Al <al@x.test>, jo', ['"Al <al@x.test>']], ['"Al, <al@x.test>, jo', ['"Al', '<al@x.test>']], ['"Al, al@x.test, "Doe, Jo', ['"Al', 'al@x.test']],
    ['"Al" <al@x.test>, jo', ['"Al" <al@x.test>']], ['5" pipe <al@x.test>, jo', ['5" pipe <al@x.test>']],
  ] as [string, string[]][]) {
    expect([value, entriesBefore(value)]).toEqual([value, before]);
  }
});

test('stray quotes never make one recipient out of two', () => {
  const [a, b] = ['<a@x.test>', '<b@x.test>'];
  for (const [first, second] of [
    [`5" pipe ${a}`, `6" pipe ${b}`], [`Al" ${a}`, `Bo" ${b}`], [`"Al ${a}`, `"Bo" ${b}`],
    ['a@x.test"', `"Bo" ${b}`], [`"Al ${a}`, `"Doe, Bo" ${b}`], [`"Al" "A ${a}`, `B" ${b}`],
    [`"Al" A ${a}`, `"B" B ${b}`],
  ]) {
    expect(addressList(`${first}, ${second}`)).toEqual([first, second]);
  }
});

test('the name and the address are told apart', () => {
  for (const [value, name, address] of [
    ['Jonas Berg <jonas@x.test>', 'Jonas Berg', 'jonas@x.test'],
    ['"Doe, Jo" <jo@x.test>', 'Doe, Jo', 'jo@x.test'],
    ['"Jo \\"JD\\" Doe" <jo@x.test>', 'Jo "JD" Doe', 'jo@x.test'],
    ['"Al <al@y.test>" <jo@x.test>', 'Al <al@y.test>', 'jo@x.test'],
    ['"Jo <jo@x.test>', 'Jo', 'jo@x.test'],
    [' <jo@x.test> ', 'jo@x.test', 'jo@x.test'],
    ['"" <jo@x.test>', 'jo@x.test', 'jo@x.test'],
    ['jo@x.test', 'jo@x.test', 'jo@x.test'],
    // Two addresses are shown as they are, not as one of them.
    ['Al <al@y.test> <jo@x.test>', 'Al <al@y.test> <jo@x.test>', 'Al <al@y.test> <jo@x.test>'],
    ['Jo <>', 'Jo <>', 'Jo <>'],
  ]) {
    expect(splitAddress(value)).toEqual({ name, address });
  }
});

test('what is written for a contact is read back as one address', () => {
  for (const name of ['Doe, Jo', 'Jo', 'J@x; "JD" <Doe>', 'Jo\\', '']) {
    const written = formatAddress(name, 'jo@x.test');
    expect(addressList(`${written}, al@x.test`)).toEqual([written, 'al@x.test']);
    expect(splitAddress(written)).toEqual({ name: name || 'jo@x.test', address: 'jo@x.test' });
  }
});

test('long and hostile fields are split in proportion to their length', async () => {
  for (const piece of ['"', '\\"', ' ', '",', '<', ',"a', '"a" ', ' ,"\\"', ',""  ']) {
    await growsWithSize(200_000, (size) => {
      const field = piece.repeat(size);
      addressList(field);
      entriesBefore(field);
      splitAddress(field);
      splitAddress(`${field}<jo@x.test>`);
    }, JSON.stringify(piece));
  }
}, 300_000);

test('reply-all leaves out yourself and the sender, whatever their names', () => {
  const message = {
    to: '"Doe, Jo" <me@us.test>, "Holm, Bo" <bo@x.test>', cc: 'C <c@x.test>, "Berg, Al" <AL@x.test>',
  };
  expect(otherRecipients(message, 'Me@us.test', ['"Berg, Al" <al@x.test>'])).toEqual(['"Holm, Bo" <bo@x.test>', 'C <c@x.test>']);
});

test('text of others is cut without cutting a letter, and marks do not pile up', () => {
  expect(brief('Jo Doe', 6)).toBe('Jo Doe');
  expect(brief('Jo Doe-Smith', 6)).toBe('Jo Doe…');
  expect(brief('ab👩', 3)).toBe('ab…');
  expect(brief(`e${'\u0301'.repeat(50)}`, 160)).toBe(`e${'\u0301'.repeat(4)}`);
});

test('blanks and blocks in a long text are found in one pass', async () => {
  expect(trimLines('a \t\n  b\n \nc ')).toBe('a\n  b\n\nc');
  expect(blockOf('x BEGIN 1 END 2 END', 'BEGIN', 'END')).toBe('BEGIN 1 END');
  expect(blockOf('END BEGIN', 'BEGIN', 'END')).toBe(null);
  await growsWithSize(1_000_000, (size) => trimLines(`${' '.repeat(size)}x`), 'trimLines');
  await growsWithSize(200_000, (size) => blockOf('BEGIN\n'.repeat(size), 'BEGIN', 'END'), 'blockOf');
}, 60_000);
