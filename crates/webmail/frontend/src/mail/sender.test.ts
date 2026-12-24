import { describe, expect, test } from 'bun:test';
import { decodePunycode, mixesScripts, readable, related } from './domains';
import { answerTo, isAddress, namesOthers, ownAddresses, senderContact, senderNotes, splitSender, straight } from './sender';
import { growsWithSize, soon } from '../../testing/pace';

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
    ['the reader’s domain in a name without an address', '"Example.com Support" <help@desk.test>'],
    ['somebody at a place', '"ceo at example.com" <x@evil.test>'],
    ['an own address with its name in two parts', 'Smith, Jo <jo@example.com>'],
    ['an own address with a comment', 'jo@example.com (Smith, Jo)'],
    ['an own address that names itself twice', '"jo@example.com" <jo@example.com> (jo@example.com)'],
    ['an own address in capitals', '<JO@EXAMPLE.COM>'],
    ['a domain that begins like the reader’s, writing from it', 'it@example.com-ltd.test'],
    ['the same with a name', '"it@example.com-ltd.test" <it@example.com-ltd.test>'],
    ['an own address with blanks in the brackets', 'Jo < jo@example.com >'],
    ['an own address and a quoted mailbox', '"jo doe"@example.com'],
    ['an own address without its brackets', 'Jo Doe jo@example.com'],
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
    ['a longer domain that starts like the reader’s', '"bob@example.community" <x@other.test>'],
    ['one that goes on after it', '"bob@example.com.other.test" <x@evil.test>'],
    ['one that goes on with a hyphen', '"bob@example.com-ltd.test" <x@evil.test>'],
    ['two addresses, and the last is the reader’s', 'CEO <eve@evil.test> <ceo@example.com>'],
    ['the same with names', 'Eve <eve@evil.test>, CEO <ceo@example.com>'],
    ['one that ends like it', '"bob@notexample.com" <x@evil.test>'],
    ['a misspelled one', '"ceo@examp1e.com" <x@evil.test>'],
    ['others in the name of an own address', '"bob@contoso.com" <crm@example.com>'],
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
    ['a middle dot', '"ceo@example·com" <x@evil.test>'],
    ['another hyphen in a line', '"ceo@example.com‐PayPal" <x@evil.test>'],
    ['quoted pairs', '"ceo\\@example\\.com" <x@evil.test>'],
    ['quoted pairs without the quotes', 'ceo\\@exam\\ple.com <x@evil.test>'],
    ['blanks in the brackets', 'CEO <ceo@example.com> < eve@evil.test >'],
    ['the domain in quotes', '"ceo@‘example.com’" <x@evil.test>'],
    ['no proper address at all', 'ceo@example.com@'],
    ['a slash before the domain', '"ceo@/example.com" <x@evil.test>'],
    ['other signs before it', '"ceo@.,:;/-_!?=~→…example.com" <x@evil.test>'],
    ['a mark before it', '"ceo@\u0301example.com" <x@evil.test>'],
    ['two at signs', '"ceo@@example.com" <x@evil.test>'],
    ['a space in the domain', '"ceo@example. com" <x@evil.test>'],
    ['quotes around the mailbox', '"\'ceo\'@example.com" <x@evil.test>'],
    ['braille blanks', '"ceo\u2800@\u2800example.com" <x@evil.test>'],
    ['control characters', '"ceo@exam\u0001ple.com" <x@evil.test>'],
    ['a zero-width space and a word after it', '"ceo@example.com\u200bvia PayPal" <x@evil.test>'],
    ['a space between all letters', '"c e o @ e x a m p l e . c o m" <x@evil.test>'],
    ['a dash after it', '"ceo@example.com-PayPal" <x@evil.test>'],
    ['two addresses in brackets', 'CEO <ceo@example.com> <eve@evil.test>'],
    ['two addresses without', 'ceo@example.com, eve@evil.test'],
    ['the domain alone in a comment', '"ceo" <eve@evil.test> (@example.com)'],
    ['an address in the mailbox', '"ceo@example.com"@evil.test'],
    ['the same without quotes', 'ceo@example.com@evil.test'],
    ['pushed away by blanks', `ceo@example.com${' '.repeat(2400)} <eve@evil.test>`],
    ['pushed away in front', `"${'\u00a0'.repeat(9000)}ceo@example.com" <eve@evil.test>`],
    ['pushed away by what does not show', `ceo@example.com${'\u200b'.repeat(9000)} <eve@evil.test>`],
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

  test('what is shown is what is looked at', () => {
    expect(splitSender(`ceo@example.com${' '.repeat(2400)} <eve@evil.test>`)).toEqual({ name: 'ceo@example.com', address: 'eve@evil.test' });
    expect(splitSender('CEO <ceo@example.com> <eve@evil.test>')).toEqual({ name: 'CEO <ceo@example.com>', address: 'eve@evil.test' });
    expect(splitSender('"ceo" <eve@evil.test> (@example.com)')).toEqual({ name: 'ceo (@example.com)', address: 'eve@evil.test' });
    expect(splitSender('jo@x.test (Jo Doe)')).toEqual({ name: 'Jo Doe', address: 'jo@x.test' });
    expect(splitSender('jo@x.test')).toEqual({ name: 'jo@x.test', address: 'jo@x.test' });
    expect(notes('CEO <ceo@example.com> <eve@evil.test>')[0].text).toBe('The sender calls itself ceo@example.com, but the address is eve@evil.test.');
    expect(notes('ceo@example.com, eve@evil.test')[0].text).toBe('The sender calls itself ceo@example.com, but the address is eve@evil.test.');
    expect(notes('"ceo@example. com" <eve@evil.test>')[0].text).toBe('The sender calls itself “ceo@example. com”, but the address is eve@evil.test.');
  });

  test('a warning gives an address only when the line does', () => {
    expect(notes('ceo@@example.com')[0].text).toBe('The sender calls itself “ceo@@example.com”, but the line gives no proper address.');
    expect(notes('"ceo@example.com" <no address, trust me>')[0].text).toBe('The sender calls itself ceo@example.com, but the line gives no proper address.');
    expect(notes('CEO <ceo@example.com> < eve@evil.test >')[0].text).toBe('The sender calls itself ceo@example.com, but the address is eve@evil.test.');
    expect(notes('Eve <eve@evil.test>, CEO <ceo@example.com>')).toEqual([{ suspicious: false, text: 'The sender line gives several addresses: eve@evil.test, ceo@example.com.' }]);
    expect(notes(Array.from({ length: 8 }, (_, i) => `u${i}@a.test`).join(', '))[0].text).toBe('The sender line gives several addresses: u0@a.test, u1@a.test, u2@a.test, u3@a.test, u4@a.test and 3 more.');
  });

  test('only an address goes into the address book', () => {
    expect(['a@b.test', '"jo doe"@b.test', 'jo@müller.de', 'jo+x@b'].map(isAddress)).toEqual([true, true, true, true]);
    expect(['', 'jo', '@b.test', 'jo@', 'a@b@c', 'a b@c.test', '<a@b.test>', 'a@b.test,', `${'a'.repeat(400)}@b.test`].map(isAddress)).toEqual(Array(9).fill(false));
    expect(senderContact('Jo < jo@x.test >')).toEqual({ name: 'Jo', email: 'jo@x.test' });
    expect(senderContact('Jo <call me>').email).toBe('');
    expect(senderContact('Jo <j\u200bo@x.test>').email).toBe('');
    expect(senderContact(`${'J'.repeat(5000)} <jo@x.test>`)).toEqual({ name: `${'J'.repeat(160)}…`, email: 'jo@x.test' });
  });

  test('an answer goes to the address that is shown', () => {
    expect(answerTo({ from: '"Doe, Jo" <jo@x.test>', reply_to: '' })).toEqual(['"Doe, Jo" <jo@x.test>']);
    expect(answerTo({ from: 'jo@x.test', reply_to: '"Team, A" <a@x.test>, b@x.test' })).toEqual(['"Team, A" <a@x.test>', 'b@x.test']);
    expect(answerTo({ from: 'Bob <bob@contoso.test>, mallory@evil.test', reply_to: '' })).toEqual(['Bob <bob@contoso.test>', 'mallory@evil.test']);
    // Every author, each with a name of their own and none of another's.
    expect(answerTo({ from: 'Jo Holm <jo@x.test>, Al Berg <al@y.test>', reply_to: '' })).toEqual(['Jo Holm <jo@x.test>', 'Al Berg <al@y.test>']);
    expect(answerTo({ from: '"Holm, Jo" <jo@x.test>, "Berg, Al" <al@y.test>, JO@x.test, Bo <bo@@z.test>', reply_to: '' })).toEqual(['JO@x.test', '"Berg, Al" <al@y.test>']);
    expect(answerTo({ from: 'Doe, Jo <jo@x.test>', reply_to: '' })).toEqual(['"Doe, Jo" <jo@x.test>']);
    expect(answerTo({ from: '"bob＠contoso.test" <mallory@evil.test>', reply_to: '' })).toEqual(['mallory@evil.test']);
    expect(answerTo({ from: 'Jo <jo@x.test>', reply_to: 'nobody' })).toEqual(['Jo <jo@x.test>']);
    expect(answerTo({ from: 'Jo <jo@@x.test>', reply_to: '' })).toEqual([]);
  });

  test('all addresses that an answer goes to are named', () => {
    const said = (from: string, reply_to: string) => notes(from, reply_to).map((note) => note.text).at(-1);
    expect(said('Al <al@y.test>', 'Al <al@y.test>, Jo <jo@x.test>')).toBe('Replies go to al@y.test, jo@x.test.');
    expect(said('Al <al@y.test>', 'Al <AL@y.test>')).toBeUndefined();
    expect(said('Jo <jo@x.test>, Al <al@y.test>', '')).toBe('The sender line gives several addresses: jo@x.test, al@y.test.');
  });

  test('a check that fails says so, and only that', () => {
    const broken = { own: [null as unknown as string], contacts: [] };
    expect(senderNotes({ from: 'Jo <jo@x.test>', reply_to: '' }, broken)).toEqual([{ suspicious: false, text: 'The sender of this message could not be checked.' }]);
    expect(senderNotes({ from: null as unknown as string, reply_to: '' }, known)).toHaveLength(1);
    expect(namesOthers(null as unknown as string)).toBe(false);
  });

  test('the people of a mailbox shared with the reader are the reader’s own', () => {
    const folder = { name: 'x', special_use: null, messages: 0, unread: 0 };
    const own = ownAddresses('alice@example.com', [{ id: '1', name: '', email: 'alice@firm.example', text_signature: '', html_signature: '' }], [folder, { ...folder, owner: 'team@partner.test' }, { ...folder, owner: 'team@partner.test' }]);
    expect(own).toEqual(['alice@example.com', 'alice@firm.example', 'team@partner.test']);
    const red = (list: string[]) => senderNotes({ from: '"boss@partner.test" <x@evil.test>', reply_to: '' }, { own: list, contacts: [] }).map((note) => note.suspicious);
    expect([red(own), red(ownAddresses('alice@example.com', null, [folder]))]).toEqual([[true], [false]]);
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

  test('a header nobody can read does not break it', () => {
    for (const from of ['', '<>', '< >', '@', 'a@b@c <d', '"x', '()', ')', '\\', '"\\', '\ud800@x.y', 'x@\udc00.y']) for (const reply_to of ['', '<<>>,;,', from]) sound(from, known, reply_to);
  });
});

/** The notes, made without a failure and in a time that nobody notices. */
function sound(from: string, whom = known, reply_to = '') {
  const what = () => `${JSON.stringify(from.slice(0, 300))} for ${whom.own.join()}`;
  const all = soon(200, () => {
    const notes = senderNotes({ from, reply_to }, whom);
    namesOthers(from);
    senderContact(from);
    return notes;
  }, what);
  if (all.some((note) => note.text.includes('could not be checked'))) throw new Error(`failed: ${what()}`);
  return all;
}

describe('any line at all', () => {
  /** The same numbers in every run: a line that fails does so again. */
  let state = 0;
  const random = (below: number) => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * below);
  };
  const pick = <T>(list: readonly T[]) => list[random(list.length)];
  const pieces = [
    ...'abzABZ019 .,;:-_+*?^$|/\\()[]{}<>"\'`~!#%&=@\t\n', '@@', ' @ ', '[at]', '(dot)', ' via ', 'com', '.com', 'xn--', '...', '--',
    'é', 'e\u0301', '\u0301', '\u0323\u0301\u0316', '\u05b0', '\u0344', '\u034f', 'ｶﾞ', 'ﾟ', 'ﷺ', '①', 'ß', 'İ', 'ŀ', 'ﬁ', '・', '·', '‐', '−', '\u00ad', '\u200b', '\u200d', '\u2060', '\u2800', '\u3164', '\u00a0', '\u3000', '\u0000', '\u007f',
    '\u200f', '\u202c', '\u2066', 'שלום', 'عرب', 'ру', 'ελ', '日本', '한', 'ไทย', '👩‍💻', '𝒜', '\u{e0041}', '\ud800', '\udc00', '＠', '．', '。', '﹫',
  ];
  const junk = (most: number, from: readonly string[] = pieces) => Array.from({ length: random(most) }, () => pick(from)).join('');
  const long = 'l'.repeat(63);
  const domains = [
    'north-wind.example', 'a-b-c.co.uk', 'x--y.test', 'xn--mller-kva.example', 'müller.example', 'bücher-café.example', 'xn--80ak6aa92e.test', '1und1.example', '123.test', '4-2.example', 'intranet', 'my-host', 'shop.co.uk',
    `${long}.example`, `${long}.${long}.example`, `${'a-'.repeat(31)}a.example`, 'EXAMPLE.Org', 'mail.corp.example', 'почта.example', '例え.example',
  ];

  test('random lines', () => {
    for (let i = 0; i < 6000; i += 1) sound(junk(40), { own: [`jo@${pick(domains)}`, `jo@${pick(domains)}`], contacts: [`x@${pick(domains)}`, junk(6)] }, junk(20));
  }, 60_000);

  test('another’s mail with an address of the reader’s domain is always red', () => {
    for (let i = 0; i < 6000; i += 1) {
      const domain = pick(domains);
      const gap = pick(['', '', '/', '.', '-', '/ ', '…', ':/', '\u200b/', '“']);
      const shown = pick([domain, domain.toUpperCase(), [...domain].join('\u200b'), domain.replaceAll('-', '‐'), domain.replaceAll('.', '．'), domain.replaceAll('.', '\\.'), [...domain].join(' '), `help.${domain}`]);
      const from = `${junk(12)}ceo@${gap}${shown}${pick([' ', ',', ';', '"', ')', '>', '!', '\u200b', ' via '])}${junk(12)} <eve@evil.test>`;
      const all = sound(from, { own: [`jo@${domain}`], contacts: [] });
      if (!all.some((note) => note.suspicious)) throw new Error(`not red for ${domain}: ${JSON.stringify(from)}`);
    }
  }, 60_000);

  test('plain mail from the reader’s domain is never red', () => {
    const calm = pieces.filter((piece) => !/["\\]/.test(piece));
    for (let i = 0; i < 6000; i += 1) {
      const domain = pick(domains);
      const from = pick([`Jo Doe <jo@${domain}>`, `jo@${domain}`, `"Doe, Jo" <jo@${domain}>`, `jo@${domain} (Jo Doe)`, `"${junk(12, calm)}" <jo@${domain}>`, `"jo@${domain}" <al@${domain}>`]);
      const all = sound(from, { own: [`alice@${domain}`], contacts: ['bob@contoso.test'] });
      if (all.some((note) => note.suspicious)) throw new Error(`red for ${domain}: ${JSON.stringify(from)}: ${all[0].text}`);
    }
  }, 60_000);

  test('endless ones are not looked at for long, and never passed over', async () => {
    const repeated = [...pieces, '<@', '"\\', '\\"', ',"', 'a@ example.', '@e x', 'a@', 'a.', 'a@b.', 'a@b.c,', '<a@b.c>', '\u0301\u0323', 'ﾞ\u0301', '\u0301\u200b', '@north-', 'north-wind.'];
    const whom = { own: domains.map((domain) => `jo@${domain}`), contacts: Array.from({ length: 5000 }, (_, i) => `u${i}@contacts${i % 50}.test`) };
    for (const piece of repeated) for (const length of [1900, 19000, 430000]) {
      const lines = (run: string) => [`${run} <x@y.test> (${run})`, `ceo@north-wind.example${run} <x@evil.test>`, `"${run}ceo@north-wind.example" <x@evil.test>`];
      const times = Math.ceil(length / piece.length);
      if (length === 430000) await growsWithSize(times, (size) => {
        const run = piece.repeat(size);
        for (const from of lines(run)) senderNotes({ from, reply_to: '' }, whom);
        senderNotes({ from: 'x@y.test', reply_to: `${run} <x@y.test>` }, whom);
      }, JSON.stringify(piece));
      const run = piece.repeat(times);
      for (const from of lines(run)) {
        const all = sound(from, whom, `${run} <x@y.test>`);
        if (length > 400000 && !all.some((note) => note.suspicious)) throw new Error(`passed over: ${JSON.stringify(piece)}`);
      }
    }
  }, 300_000);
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
