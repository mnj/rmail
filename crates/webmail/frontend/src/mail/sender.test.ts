import { expect, test } from 'bun:test';
import { senderNotes } from './sender';

const notes = (from: string, reply_to = '') => senderNotes({ from, reply_to }).map((note) => [note.suspicious, note.text]);

test('ordinary senders get no note', () => {
  expect(notes('Priya Raman <priya@northwind.test>')).toEqual([]);
  expect(notes('priya@northwind.test', 'priya@northwind.test')).toEqual([]);
  expect(notes('"priya@northwind.test" <Priya@Northwind.test>')).toEqual([]);
  expect(notes('Shop <news@mail.shop.test>', 'help@shop.test')).toEqual([]);
  expect(notes('"Support @ Contoso" <support@contoso.test>')).toEqual([]);
});

test('a name that is another address', () => {
  const [[suspicious, text]] = notes('"accounts@example.com" <billing@pay-portal.test>');
  expect(suspicious).toBe(true);
  expect(text).toContain('accounts@example.com');
  expect(text).toContain('billing@pay-portal.test');
  expect(notes('"Bank (service@bank.test)" <x@other.test>')[0][0]).toBe(true);
});

test('letters that look like others', () => {
  expect(notes('Bank <service@xn--bnk-5cd.test>')[0][0]).toBe(true);
  expect(notes('Bank <service@bаnk.test>')[0][0]).toBe(true);
  // Letters in the name are nobody's business.
  expect(notes('Søren Ærø <soren@example.test>')).toEqual([]);
});

test('replies that go elsewhere are said, and suspicious only with a false name', () => {
  expect(notes('List <list@a.test>', 'team@b.test')).toEqual([[false, 'Replies go to team@b.test.']]);
  expect(notes('"me@a.test" <x@b.test>', 'y@c.test').map(([suspicious]) => suspicious)).toEqual([true, true]);
  expect(notes('A <a@a.test>', '"Doe, Jo" <jo@a.test>, b@b.test')).toEqual([[false, 'Replies go to b@b.test.']]);
});

test('a header nobody can read does not break it', () => {
  for (const from of ['', '<>', '@', 'a@b@c <d', '"x']) expect(() => notes(from, '<<>>,;,')).not.toThrow();
});
