import { expect, test } from 'bun:test';
import { addressList, addressParts, formatAddress, otherRecipients, splitAddress } from './types';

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

test('long and hostile fields are split in proportion to their length', () => {
  const started = performance.now();
  for (const piece of ['"', '\\"', ' ', '",', '<', ',"a', '"a" ', ' ,"\\"', ',""  ']) {
    const field = piece.repeat(200_000);
    addressList(field);
    splitAddress(field);
    splitAddress(`${field}<jo@x.test>`);
  }
  expect(performance.now() - started).toBeLessThan(2000);
});

test('reply-all leaves out yourself and the sender, whatever their names', () => {
  const message = {
    from: '"Berg, Al" <al@x.test>', reply_to: '',
    to: '"Doe, Jo" <me@us.test>, "Holm, Bo" <bo@x.test>', cc: 'C <c@x.test>, "Berg, Al" <AL@x.test>',
  };
  expect(otherRecipients(message, 'Me@us.test')).toEqual(['"Holm, Bo" <bo@x.test>', 'C <c@x.test>']);
});
