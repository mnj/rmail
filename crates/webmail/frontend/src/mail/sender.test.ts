import { describe, expect, test } from 'bun:test';
import { decodePunycode, mixesScripts, readable, related } from './domains';
import { senderNotes, straight } from './sender';

const notes = (from: string, reply_to = '') => senderNotes({ from, reply_to });
/** `red` when any note is, `blue` when there are only others. */
const colour = (from: string, reply_to = '') => {
  const all = notes(from, reply_to);
  return all.some((note) => note.suspicious) ? 'red' : all.length ? 'blue' : 'none';
};

const cases: Record<'none' | 'blue' | 'red', [what: string, from: string, reply_to?: string][]> = {
  none: [
    ['a person', 'Priya Raman <priya@northwind.test>'],
    ['an address alone', 'priya@northwind.test', 'priya@northwind.test'],
    ['the name is the address', '"Priya@Northwind.test" <priya@northwind.test>'],
    ['the name is the address without its tag', '"jo@shop.test" <jo+news@shop.test>'],
    ['letters in the name are nobody’s business', 'Søren Ærø <soren@example.test>'],
    ['a name in Hebrew with marks of its direction', '\u200fמשה כהן\u200f <moshe@example.test>'],
    ['an at sign that is no address', '"Support @ Contoso" <support@contoso.test>'],
    ['a subdomain of the same organisation', '"help@shop.test" <news@mail.shop.test>'],
    ['another subdomain of it', '"no-reply@accounts.shop.co.uk" <x@mail.shop.co.uk>'],
    ['a domain as the name, and it is its own', 'Booking.com <noreply@mailer.booking.com>'],
    ['a user name with a dot', 'jo.berg <j.berg@university.test>'],
    ['a user name that ends like a domain', 'jo.info <jo.info@example.test>'],
    ['a name with a product in it', 'Node.js <news@openjs.test>'],
    ['a comment that is a name', 'jo@x.test (Jo Doe)'],
    ['a time and a place', '"Lunch @ 12.30" <jo@x.test>'],
  ],
  blue: [
    ['a genuine international domain', 'Müller GmbH <info@müller.de>'],
    ['the same as it is sent', 'Müller GmbH <info@xn--mller-kva.de>'],
    ['all in Cyrillic', 'Почта <info@почта.рф>'],
    ['Japanese in three scripts', '<info@日本語テストのabc.jp>'],
    ['its own address in the name in the other form', '"info@müller.de" <info@xn--mller-kva.de>'],
    ['a list that names the writer', '"bob@contoso.com via Dev list" <dev@lists.example>'],
    ['the same with the address behind', '"Bob Smith via dev (bob@contoso.com)" <dev@lists.example>', 'bob@contoso.com'],
    ['another mailbox of the same domain', '"boss@example.com" <jo@example.com>'],
    ['a country’s domain as the name, or a short surname', 'anna.li <ali@university.test>'],
    ['a shop under another ending', 'Amazon.com <shop@amazon.co.uk>'],
    ['replies to another domain', 'List <list@a.test>', 'team@b.test'],
    ['replies to another mailbox of the same domain', 'Alice Boss <alice.boss@freemail.test>', 'alice.b0ss@freemail.test'],
    ['replies to one of two others', 'A <a@a.test>', '"Doe, Jo" <a@a.test>, b@b.test'],
  ],
  red: [
    ['another address as the name', '"accounts@example.com" <billing@pay-portal.test>'],
    ['in the name', '"Bank (service@bank.test)" <x@other.test>'],
    ['full-width at sign', '"ceo＠example.com" <x@evil.test>'],
    ['full-width letters', '"ｃｅｏ@ｅｘａｍｐｌｅ．ｃｏｍ" <x@evil.test>'],
    ['small at sign, ideographic dot', '"ceo﹫example。com" <x@evil.test>'],
    ['spaces around the at sign', '"ceo @ example.com" <x@evil.test>'],
    ['a no-break space before it', '"ceo\u00a0@example.com" <x@evil.test>'],
    ['[at]', '"ceo[at]example.com" <x@evil.test>'],
    ['(at) and (dot)', '"ceo (at) example (dot) com" <x@evil.test>'],
    ['invisible characters in it', '"ceo\u200b@\u2060exam\u00adple.com" <x@evil.test>'],
    ['a Hangul filler in it', '"ceo\u3164@example.com" <x@evil.test>'],
    ['a domain as the name', 'paypal.com <x@evil.test>'],
    ['the same with www', 'www.PayPal.com <x@evil.test>'],
    ['one of a country, with www or two parts', 'service.gov.uk <x@evil.test>'],
    ['text turned around', '"\u202emoc.elpmaxe@oec" <x@evil.test>'],
    ['a comment after the address', 'x@evil.test (ceo@example.com)'],
    ['a comment after a name and an address', 'CEO <x@evil.test> (ceo@example.com)'],
    ['the second of two addresses', '"x@evil.test, ceo@example.com" <x@evil.test>'],
    ['a Cyrillic letter in a Latin name', 'Bank <service@bаnk.test>'],
    ['the same as it is sent', 'Bank <service@xn--bnk-5cd.test>'],
    ['a full-width letter in the address', 'Bank <service@bａnk.test>'],
    ['an invisible one in the address', 'Bank <service@ba\u200bnk.test>'],
    ['an invisible one before the at sign', 'Bank <ser\u202evice@bank.test>'],
    ['another shop of the same country’s ending', '"help@bank.co.uk" <help@evil.co.uk>'],
  ],
};

describe('notes about the sender', () => {
  for (const [wanted, list] of Object.entries(cases)) for (const [what, from, reply_to] of list) {
    test(`${wanted}: ${what}`, () => expect(`${colour(from, reply_to)} ${from}`).toBe(`${wanted} ${from}`));
  }

  test('they say what was claimed and what is so', () => {
    const [note] = notes('"ceo [at] example.com" <billing@pay-portal.test>');
    expect(note.text).toContain('ceo@example.com');
    expect(note.text).toContain('billing@pay-portal.test');
    expect(notes('A <info@xn--mller-kva.de>')[0].text).toBe('The sender’s domain is müller.de, which has other letters than a to z (xn--mller-kva.de).');
    expect(notes('A <a@a.test>', 'B <b@a.test>, b@a.test')).toEqual([{ suspicious: false, text: 'Replies go to b@a.test.' }]);
  });

  test('replies elsewhere are suspicious only with a false name', () => {
    expect(notes('"me@a.test" <x@b.test>', 'y@c.test').map((note) => note.suspicious)).toEqual([true, true]);
    expect(notes('"bob@contoso.com via Dev" <dev@lists.test>', 'bob@contoso.com').map((note) => note.suspicious)).toEqual([false, false]);
  });

  test('a header nobody can read does not break it, and a long one does not hold it up', () => {
    for (const from of ['', '<>', '@', 'a@b@c <d', '"x', '()', ')', '\ud800@x.y']) expect(() => notes(from, '<<>>,;,')).not.toThrow();
    const started = performance.now();
    for (const piece of ['a', 'a@', 'a.', '(', '<', ' ', '"', '[at]', '()', 'a@b.']) notes(`${piece.repeat(50000)} <x@y.test> (${piece.repeat(50000)})`);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});

test('punycode, as in RFC 3492 and in use', () => {
  for (const [encoded, text] of [['mller-kva', 'müller'], ['80ak6aa92e', 'аррӏе'], ['egbpdaj6bu4bxfgehfvwxn', 'ليهمابتكلموشعربي؟'], ['ihqwcrb4cv8a8dqg056pqjye', '他们为什么不说中文'], ['-> $1.00 <--', null], ['bnk-5cd', 'аbnk'], ['99999999', null], ['a-', 'a'], ['x'.repeat(64), null]] as const) {
    expect(decodePunycode(encoded)).toBe(text);
  }
  expect(readable('XN--MLLER-KVA.de')).toBe('müller.de');
  expect(readable('xn--99999999.de')).toBe('xn--99999999.de');
});

test('scripts and organisations', () => {
  expect(mixesScripts('аррӏе.com')).toBe(false);
  expect(mixesScripts('applе.com')).toBe(true);
  expect(mixesScripts('日本ハンabc.jp')).toBe(false);
  expect(related('a.shop.test', 'b.shop.test')).toBe(true);
  expect(related('shop.co.uk', 'bank.co.uk')).toBe(false);
  expect(related('shop.test', 'myshop.test')).toBe(false);
});

test('an address line is not turned around', () => {
  expect(straight('\u202emoc.elpmaxe@oec <x@evil.test>')).toBe('\ufffdmoc.elpmaxe@oec <x@evil.test>');
  expect(straight('דנה כהן <dana@example.com>')).toBe('דנה כהן <dana@example.com>');
});
