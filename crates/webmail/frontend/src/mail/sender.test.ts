import { describe, expect, test } from 'bun:test';
import { decodePunycode, mixesScripts, readable, related } from './domains';
import { namesOthers, senderNotes, straight } from './sender';

/** Alice, who also has an address at another domain, and two contacts. */
const known = { own: ['alice@example.com', 'alice@firm.example'], contacts: ['Sam@partner.test', 'list@lists.example'] };
const notes = (from: string, reply_to = '') => senderNotes({ from, reply_to }, known);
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
    ['a contact by another domain of their organisation', '"sam@partner.test" <news@mail.partner.test>'],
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
    // Ordinary mail that names somebody the reader has nothing to do with.
    ['a help desk for a customer', '"customer@gmail.com" <support@company.zendesk.com>'],
    ['a tracker for a colleague of theirs', '"anna@contoso.com (Jira)" <jira@contoso.atlassian.net>'],
    ['a list that rewrites the sender', '"Bob Smith (bob@contoso.com)" <dev@lists.example.org>'],
    ['on behalf of', '"bob@contoso.com on behalf of Contoso" <mail@sender.test>'],
    ['a comment in a document', '"bob@contoso.com (Document comments)" <comments-noreply@docs.test>'],
    ['a site and its domain for mail', 'Udemy.com <hello@e.udemymail.com>'],
    ['another one', 'facebook.com <notification@facebookmail.com>'],
    ['a domain as the name', 'paypal.com <x@evil.test>'],
    ['the same with www', 'www.PayPal.com <x@evil.test>'],
    ['one of a country, with two parts', 'service.gov.uk <x@evil.test>'],
    ['a bank that is not the reader’s', '"Bank (service@bank.test)" <x@other.test>'],
    ['another shop of the same country’s ending', '"help@bank.co.uk" <help@evil.co.uk>'],
    ['the address the reader has elsewhere', '"alice@example.org" <alice@freemail.test>'],
    ['somebody from the reader’s own domain for a contact', '"sam@partner.test" <crm@example.com>'],
    ['a contact for another', '"sam@partner.test via List" <list@lists.example>'],
    ['a name at a company', '"Sarah @ Monday.com" <sarah@mondaymail.test>'],
    ['a shop under another ending', 'Amazon.com <shop@amazon.co.uk>'],
    ['replies to another domain', 'List <list@a.test>', 'team@b.test'],
    ['replies to another mailbox of the same domain', 'Alice Boss <alice.boss@freemail.test>', 'alice.b0ss@freemail.test'],
    ['replies to one of two others', 'A <a@a.test>', '"Doe, Jo" <a@a.test>, b@b.test'],
  ],
  red: [
    ['one of the reader’s domains, "via"', '"ceo@example.com via PayPal" <eve@evil.test>'],
    ['the same on a list', '"ceo@example.com via Dev list" <dev@lists.example.org>'],
    ['the same on a list among the contacts', '"ceo@example.com via Dev list" <list@lists.example>'],
    ['on behalf of', '"ceo@example.com on behalf of PayPal" <eve@evil.test>'],
    ['the reader at another domain', '"alice@example.com" <alice@example.org>'],
    ['the other domain of the reader', '"ceo@firm.example" <x@evil.test>'],
    ['a part of the reader’s domain', '"it@help.example.com" <x@evil.test>'],
    ['after an address of nobody', '"bob@contoso.com, ceo@example.com" <x@evil.test>'],
    ['a contact', '"sam@partner.test" <x@evil.test>'],
    ['a contact, "via"', '"SAM+work@Partner.test via Docs" <x@evil.test>'],
    ['a contact, from the mailbox next to theirs', '"sam@partner.test" <sam.b@partner.test>'],
    ['the reader’s domain as the name', 'Firm.example <x@evil.test>'],
    ['the same as the sender’s mailbox', 'example.com <example.com@evil.test>'],
    ['the reader’s domain with a Cyrillic letter', '"ceo@exаmple.com" <x@evil.test>'],
    ['another address as the name', '"accounts@example.com" <billing@pay-portal.test>'],
    ['in the name', '"Accounts (accounts@example.com)" <x@other.test>'],
    ['full-width at sign', '"ceo＠example.com" <x@evil.test>'],
    ['full-width letters', '"ｃｅｏ@ｅｘａｍｐｌｅ．ｃｏｍ" <x@evil.test>'],
    ['small at sign, ideographic dot', '"ceo﹫example。com" <x@evil.test>'],
    ['spaces around the at sign', '"ceo @ example.com" <x@evil.test>'],
    ['a no-break space before it', '"ceo\u00a0@example.com" <x@evil.test>'],
    ['[at]', '"ceo[at]example.com" <x@evil.test>'],
    ['(at) and (dot)', '"ceo (at) example (dot) com" <x@evil.test>'],
    ['invisible characters in it', '"ceo\u200b@\u2060exam\u00adple.com" <x@evil.test>'],
    ['a Hangul filler in it', '"ceo\u3164@example.com" <x@evil.test>'],
    ['text turned around', '"\u202emoc.elpmaxe@oec" <x@evil.test>'],
    ['a comment after the address', 'x@evil.test (ceo@example.com)'],
    ['a comment after a name and an address', 'CEO <x@evil.test> (ceo@example.com)'],
    ['the second of two addresses', '"x@evil.test, ceo@example.com" <x@evil.test>'],
    ['a Cyrillic letter in a Latin name', 'Bank <service@bаnk.test>'],
    ['the same as it is sent', 'Bank <service@xn--bnk-5cd.test>'],
    ['a full-width letter in the address', 'Bank <service@bａnk.test>'],
    ['an invisible one in the address', 'Bank <service@ba\u200bnk.test>'],
    ['an invisible one before the at sign', 'Bank <ser\u202evice@bank.test>'],
  ],
};

describe('notes about the sender', () => {
  for (const [wanted, list] of Object.entries(cases)) for (const [what, from, reply_to] of list) {
    test(`${wanted}: ${what}`, () => expect(`${colour(from, reply_to)} ${from}`).toBe(`${wanted} ${from}`));
  }

  test('they say what was claimed and what is so', () => {
    expect(notes('"ceo@example.com via PayPal" <eve@evil.test>')[0].text).toBe('The sender calls itself ceo@example.com, but the address is eve@evil.test.');
    expect(notes('"customer@gmail.com" <support@company.zendesk.com>')[0].text).toBe('The name gives customer@gmail.com, but this was sent from support@company.zendesk.com.');
    expect(notes('A <info@xn--mller-kva.de>')[0].text).toBe('The sender’s domain is müller.de, which has other letters than a to z (xn--mller-kva.de).');
    expect(notes('A <a@a.test>', 'B <b@a.test>, b@a.test')).toEqual([{ suspicious: false, text: 'Replies go to b@a.test.' }]);
  });

  test('they quote what the name has in it, and no address made of parts of it', () => {
    expect(notes('"Sarah @ Monday.com" <sarah@mondaymail.test>')[0].text).toBe('The name gives “Sarah @ Monday.com”, but this was sent from sarah@mondaymail.test.');
    expect(notes('"ceo [at] example.com" <x@evil.test>')[0].text).toContain('“ceo [at] example.com”');
    expect(notes('"The ceo (at) example (dot) com" <x@evil.test>')[0].text).toContain('“The ceo (at) example (dot) com”');
  });

  test('without the address book, only the own domains are red', () => {
    const early = (from: string) => senderNotes({ from, reply_to: '' }, { ...known, contacts: [] }).map((note) => note.suspicious);
    expect(early('"sam@partner.test" <x@evil.test>')).toEqual([false]);
    expect(early('"ceo@example.com" <x@evil.test>')).toEqual([true]);
    // It is asked for only when it can say more.
    expect(['"sam@partner.test" <x@evil.test>', 'x@evil.test (sam@partner.test)', 'Sam <sam@partner.test>', 'sam@partner.test', 'Sam at Partner <x@evil.test>'].map(namesOthers)).toEqual([true, true, false, false, false]);
  });

  test('replies elsewhere are suspicious only with a false name', () => {
    expect(notes('"me@example.com" <x@b.test>', 'y@c.test').map((note) => note.suspicious)).toEqual([true, true]);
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
