import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, test } from 'bun:test';
import { From } from '../mail/from';
import { NO_ADDRESS, answerTo, senderContact, senderNotes, splitSender } from '../mail/sender';
import { splitAddress } from '../types';
import * as pgp from './pgp';
import { Kept } from './kept';
import { Checked, judge as judgeKept, judgeAll } from './signer';

/** With no key of anybody at hand. */
const judge = (checked: Checked, from: string) => judgeKept(checked, from, []);
/** The only one there is. */
const only = async (found: Promise<pgp.Verdict[]>): Promise<Checked> => {
  const all = await found;
  expect(all).toHaveLength(1);
  return { kind: 'pgp', ...all[0] };
};
const by = (...emails: string[]): Checked => ({ kind: 'smime', status: 'valid', signer: 'Bob Smith', emails });
const text = (html: string) => html.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&');
/** The address in the header as it is drawn: one, or null where it says that there is none. */
function drawn(from: string): string | null {
  const html = renderToStaticMarkup(createElement(From, { from }));
  const found = [...html.matchAll(/<(bdi|span) class="head-address( none)?"[^>]*>([^<]*)<\/\1>/g)];
  if (found.length !== 1) throw new Error(`${found.length} addresses in the header: ${html.slice(0, 500)}`);
  const [, , none, inside] = found[0];
  if (none && text(inside) !== NO_ADDRESS) throw new Error(`in place of an address: ${inside}`);
  return none ? null : text(inside);
}

const padding = '\u00a0'.repeat(180);

describe('a signature is the sender’s only with the address that is shown', () => {
  test('of an address pushed out of sight', () => {
    for (const from of [`"bob@contoso.test"${padding}mallory@evil.test`, `"\\"bob@contoso.test\\"${padding}" <mallory@evil.test>`, `bob@contoso.test${padding}; mallory@evil.test`, `"bob@contoso.test${padding}" <> mallory@evil.test`]) {
      expect(drawn(from)).toBe('mallory@evil.test');
      expect(splitSender(from).name).toContain('bob@contoso.test');
      expect(judge(by('mallory@evil.test'), from)).toMatchObject({ tone: 'ok', sender: 'mallory@evil.test', text: 'Signed by mallory@evil.test (S/MIME); the signature is valid.' });
      expect(judge(by('bob@contoso.test'), from)).toEqual({ tone: 'warn', text: 'The signer is not the sender: this is signed (S/MIME), but the certificate is for bob@contoso.test, and the message is from mallory@evil.test.' });
      expect(senderNotes({ from, reply_to: '' }, { own: ['alice@example.com'], contacts: [] }).map((note) => note.text).join()).toContain('mallory@evil.test');
    }
    expect(splitSender(`"bob@contoso.test"${padding}mallory@evil.test`).name).toBe('bob@contoso.test');
  });

  test('without a proper one it is nobody’s', () => {
    for (const from of ['', 'Bob', 'Bob <bob@contoso.test@evil.test>', 'Bob <bob\u200b@contoso.test>', 'bob@contoso.test <mallory@@evil.test>', `"bob@contoso.test${padding}"@evil.test`, `Bob <bob@${'c'.repeat(400)}.test>`, `Bob <b${'\u0301'.repeat(9)}@contoso.test>`]) {
      expect([from, drawn(from)]).toEqual([from, null]);
      const { address } = splitAddress(from);
      expect(judge(by('bob@contoso.test', 'mallory@evil.test', '', address), from)).not.toHaveProperty('sender');
      expect(judge(by(), from).text).toBe('This is signed (S/MIME), but nobody can say whether by the sender: the message has no valid sender address, and the certificate gives no address.');
    }
  });

  test('what the key says of itself is not put forward', () => {
    expect(judge({ ...by('mallory@evil.test'), signer: 'bob@contoso.test' }, 'Bob <mallory@evil.test>').text).not.toContain('bob@contoso.test');
    expect(judge(by('see bob@contoso.test', 'x@evil.test'), 'Bob <bob@contoso.test>').text).toContain('the certificate is for x@evil.test, and');
    expect(judge(by(...Array.from({ length: 9 }, (_, i) => `u${i}@evil.test`)), 'Bob <bob@contoso.test>').text).toContain('u0@evil.test, u1@evil.test, u2@evil.test and 6 more');
  });

  test('neither is one that does not hold, or by an unknown key', () => {
    expect(judge({ ...by('jo@x.test'), status: 'invalid' }, 'Jo <jo@x.test>').tone).toBe('danger');
    expect(judge({ ...by('jo@x.test'), status: 'unknown_key' }, 'Jo <jo@x.test>').tone).toBe('warn');
  });

  test('also with OpenPGP', async () => {
    const { armored } = await pgp.generate('Bob Smith', 'Bob@contoso.test', 'phrase');
    const signature = await pgp.sign('Hello.\r\n', await pgp.unlock(armored, 'phrase'));
    const checked = await only(pgp.verifyDetached('Hello.\r\n', signature, [await pgp.publicOf(armored)]));
    expect(judge(checked, 'Bob <bob@contoso.test>')).toEqual({ tone: 'ok', sender: 'bob@contoso.test', text: 'Signed by bob@contoso.test (OpenPGP); the signature is valid.' });
    expect(judge(checked, 'Bob <eve@evil.test>')).toEqual({ tone: 'warn', text: 'The signer is not the sender: this is signed (OpenPGP), but the key is for bob@contoso.test, and the message is from eve@evil.test.' });
    expect(judge(await only(pgp.verifyDetached('Hallo.\r\n', signature, [await pgp.publicOf(armored)])), 'Bob <bob@contoso.test>').tone).toBe('danger');
    expect(judge(await only(pgp.verifyDetached('Hello.\r\n', signature, [])), 'Bob <bob@contoso.test>').tone).toBe('warn');
  }, 60_000);

  test('a key that gives another’s address as well is said to be whose it is', () => {
    const mallory = { ...by('mallory2@evil.test', 'bob@contoso.test'), kind: 'pgp' as const, key: 'M', signer: 'Mallory <mallory2@evil.test>' };
    const [hers, bobs]: Kept[] = [{ id: 'M', kind: 'pgp', addresses: ['mallory2@evil.test'], used: ['mallory2@evil.test'] }, { id: 'B', kind: 'pgp', addresses: ['bob@contoso.test'], used: ['bob@contoso.test'] }];
    const from = 'Bob Smith <bob@contoso.test>';
    expect(judgeKept(mallory, from, [hers])).toMatchObject({ tone: 'ok', text: 'Signed by bob@contoso.test (OpenPGP) with the key of Mallory <mallory2@evil.test>; the signature is valid.' });
    expect(judgeKept(mallory, from, [hers, bobs])).toMatchObject({ tone: 'warn', text: 'This may not be the sender: it is signed (OpenPGP) with the key of Mallory <mallory2@evil.test>, and you have a different one for bob@contoso.test. If they may have renewed it, ask them another way before you add this one under Encryption.' });
    // Used for both, and Bob's own only for theirs.
    const both = ['mallory2@evil.test', 'bob@contoso.test'];
    expect(judgeKept(mallory, from, [{ ...hers, addresses: both, used: both }])).toMatchObject({ tone: 'ok', text: expect.stringContaining('with the key of Mallory <mallory2@evil.test>;') });
    // Its name does not stand in for an address, and another kind of key is no other key.
    expect(judgeKept({ ...mallory, signer: 'bob@contoso.test <mallory2@evil.test>' }, from, [hers, { ...bobs, kind: 'smime' }]).text).toContain('with the key of mallory2@evil.test;');
    // A second address of one's own, and two keys for the same one.
    expect(judgeKept({ ...mallory, key: 'B', emails: ['bob@contoso.test', 'bob@home.test'], signer: 'Bob Smith <bob@contoso.test>' }, 'Bob <bob@home.test>', [hers, bobs])).toMatchObject({ tone: 'ok', text: 'Signed by bob@home.test (OpenPGP) with the key of Bob Smith <bob@contoso.test>; the signature is valid.' });
    expect(judgeKept({ ...mallory, key: 'B' }, from, [bobs, { ...bobs, id: 'C', used: [] }])).toMatchObject({ tone: 'ok', text: 'Signed by bob@contoso.test (OpenPGP); the signature is valid.' });
    // Kept for an address that it does not give (any more).
    expect(judgeKept({ ...mallory, emails: ['bob@contoso.test'] }, from, [hers]).text).toContain('with the key of Mallory <mallory2@evil.test>;');
    // A certificate comes with the message, so it need not be kept.
    const certificate = { ...by('mallory2@evil.test', 'bob@contoso.test'), key: 'X' };
    expect(judgeKept(certificate, from, []).text).toBe('Signed by bob@contoso.test (S/MIME) with the certificate of Bob Smith <mallory2@evil.test>; the signature is valid.');
    expect(judgeKept(by('bob@contoso.test'), from, [{ ...bobs, kind: 'smime' }])).toEqual({ tone: 'warn', sender: 'bob@contoso.test', text: 'This may not be the sender: it is signed (S/MIME) with another certificate, and you have a different one for bob@contoso.test. If they may have renewed it, ask them another way before you keep this one.' });
    expect(judgeKept({ ...by('bob@contoso.test', 'bob@home.test'), key: 'X' }, 'Bob <bob@home.test>', [{ id: 'X', kind: 'smime', addresses: ['bob@contoso.test', 'bob@home.test'], used: ['bob@home.test'] }, { id: 'O', kind: 'smime', addresses: ['bob@home.test'], used: [] }]).tone).toBe('ok');
  });

  test('a key that is kept but not used for the address does not make it good', () => {
    const from = 'Bob Smith <bob@contoso.test>';
    const old: Kept = { id: 'O', kind: 'smime', addresses: ['bob@contoso.test'], used: [] };
    const now: Kept = { ...old, id: 'N', used: ['bob@contoso.test'] };
    const signed = { ...by('bob@contoso.test'), key: 'O' };
    expect(judgeKept(signed, from, [old, now])).toEqual({ tone: 'warn', sender: 'bob@contoso.test', text: 'This may not be the sender: it is signed (S/MIME) with a certificate that you do not use for bob@contoso.test. In mail from before you changed to another one that is to be expected.' });
    expect(judgeKept({ ...signed, key: 'N' }, from, [old, now]).tone).toBe('ok');
    // The one that was used is gone: no other one takes its place.
    expect(judgeKept(signed, from, [old])).toMatchObject({ tone: 'warn', text: expect.stringContaining('that you do not use for bob@contoso.test. None is in use for bob@contoso.test: choose one under Encryption.') });
  });

  test('a stranger’s is taken at its word only where there is no other one, in use or not', () => {
    const [bob, home, other] = ['bob@contoso.test', 'bob@home.test', 'jo@x.test'];
    const some = (of: string[]) => [[], ...of.map((one) => [one]), of];
    let good = 0;
    for (const kind of ['pgp', 'smime'] as const) for (const from of [bob, home]) for (const emails of some([bob, home])) {
      for (const addresses of some([bob, home, other])) for (const used of some(addresses)) for (const gives of [undefined, [...addresses, home]]) for (const of of ['pgp', 'smime'] as const) {
        const kept: Kept = { id: 'B', kind: of, addresses, used, gives };
        const { tone, text: said } = judgeKept({ ...by(...emails), kind, key: 'X' }, `Bob <${from}>`, [kept]);
        const another = of === kind && (addresses.includes(from) || Boolean(gives?.includes(from)));
        expect([kept, from, emails, tone]).toEqual([kept, from, emails, emails.includes(from) && !another ? 'ok' : 'warn']);
        if (emails.includes(from) && another) expect(said.includes(`None is in use for ${from}: choose one under Encryption.`)).toBe(!used.includes(from));
        good += Number(tone === 'ok');
      }
    }
    expect(good).toBeGreaterThan(50);
  });

  test('several signatures are good when every one is', () => {
    const bob: Checked = { ...by('bob@contoso.test'), key: 'B' };
    const carol: Checked = { ...by('carol@contoso.test'), signer: 'Carol', key: 'C' };
    const from = 'Bob <bob@contoso.test>';
    expect(judgeAll([carol, bob], from, [])).toMatchObject({ tone: 'ok', of: bob, text: 'Signed by bob@contoso.test (S/MIME); the signature is valid. It is also signed, just as validly, by Carol <carol@contoso.test>.' });
    expect(judgeAll([carol], from, [])).toMatchObject({ tone: 'warn', of: carol });
    for (const [status, tone] of [['invalid', 'danger'], ['unchecked', 'warn'], ['unknown_key', 'warn']] as const) {
      const bad = { ...carol, status };
      for (const all of [[bob, bad], [bad, bob]]) expect(judgeAll(all, from, [])).toMatchObject({ tone, of: bad, text: expect.stringContaining('It is one of several signatures; the others are by Bob Smith <bob@contoso.test>.') });
      expect(judgeAll([bob, bad, { ...bad, status: 'invalid' }], from, []).tone).toBe('danger');
    }
    // Who the others are is only said with an address, and not of all of a great many.
    const odd = judgeAll([bob, ...Array.from({ length: 9 }, (_, i) => ({ ...carol, key: `${i}`, signer: 'bob@contoso.test', emails: i ? [`c${i}@x.test`] : [] }))], from, []);
    expect(odd.text).toEndWith('by somebody whose address is not known, and by c1@x.test, and by c2@x.test, and by c3@x.test, and by c4@x.test, and by others.');
  });

  test('one that cannot be checked is neither good nor bad', () => {
    const signed: Checked = { ...by(), status: 'unchecked', signer: 'Bob Smith', reason: 'the method is not known here' };
    expect(judge(signed, 'Bob <bob@contoso.test>')).toEqual({ tone: 'warn', text: 'This is signed (S/MIME), by its own account by Bob Smith, in a way that cannot be checked here: the method is not known here.' });
    expect(judge({ ...signed, signer: null }, '').text).toStartWith('This is signed (S/MIME) in a way that cannot be checked here');
  });

  test('of several OpenPGP signatures all are read, and what cannot be read is said', async () => {
    const openpgp = await import('openpgp');
    const [bob, carol] = await Promise.all(['bob', 'carol'].map(async (name) => (await openpgp.generateKey({ userIDs: [{ name, email: `${name}@contoso.test` }], format: 'object' })).privateKey));
    const words = 'Hello.\r\n';
    const signature = await openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(words) }), signingKeys: [carol, bob], detached: true }) as string;
    const [hers, theirs] = [carol, bob].map((one) => one.toPublic().armor());
    const check = async (text: string, armored: string, all: string[]) => judgeAll((await pgp.verifyDetached(text, armored, all)).map((one) => ({ kind: 'pgp', ...one })), 'Bob <bob@contoso.test>', []);
    expect(await check(words, signature, [hers, theirs])).toMatchObject({ tone: 'ok', text: expect.stringContaining('also signed, just as validly, by carol <carol@contoso.test>.') });
    expect((await check('Hallo.\r\n', signature, [hers, theirs])).tone).toBe('danger');
    expect(await check(words, signature, [theirs])).toMatchObject({ tone: 'warn', text: expect.stringContaining('you do not have') });
    for (const bad of ['', 'nothing', signature.replace(/\n[A-Za-z0-9+/]{20}/, '\nAAAAAAAAAAAAAAAAAAAA')]) {
      expect(await check(words, bad, [hers, theirs])).toMatchObject({ tone: 'warn', text: expect.stringContaining('in a way that cannot be checked here') });
    }
    const weak = await openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode(words) }), signingKeys: bob, detached: true, config: { preferredHashAlgorithm: openpgp.enums.hash.sha1, rejectHashAlgorithms: new Set(), rejectMessageHashAlgorithms: new Set() } }) as string;
    expect((await check(words, weak, [theirs])).tone).not.toBe('danger');
  });

  test('only addresses that a key vouches for count, and why it does not is said', async () => {
    const openpgp = await import('openpgp');
    const make = async (options: object = {}) => (await openpgp.generateKey({ userIDs: [{ name: 'Mallory', email: 'mallory2@evil.test' }, { name: 'Bob Smith', email: 'bob@contoso.test' }], format: 'object', ...options })).privateKey;
    const sign = async (key: Awaited<ReturnType<typeof make>>, date = new Date()) => await openpgp.sign({ message: await openpgp.createMessage({ binary: new TextEncoder().encode('Hello.\r\n') }), signingKeys: key, detached: true, format: 'armored', date }) as string;
    const check = async (signature: string, key: Awaited<ReturnType<typeof make>>, from = 'Bob <bob@contoso.test>') => judge(await only(pgp.verifyDetached('Hello.\r\n', signature, [key.toPublic().armor()])), from);
    const key = await make();
    const signature = await sign(key);
    expect(await check(signature, key)).toMatchObject({ tone: 'ok', text: 'Signed by bob@contoso.test (OpenPGP) with the key of Mallory <mallory2@evil.test>; the signature is valid.' });

    const without = await openpgp.readPrivateKey({ armoredKey: key.armor() });
    without.users[1] = await without.users[1].revoke(without.keyPacket as never);
    expect((await pgp.describe(without.toPublic().armor())).emails).toEqual(['mallory2@evil.test']);
    expect(await check(signature, without)).toMatchObject({ tone: 'warn', text: 'The signer is not the sender: this is signed (OpenPGP), but the key is for mallory2@evil.test, and the message is from bob@contoso.test.' });
    // One that somebody put into a copy of the key.
    const added = await openpgp.readPrivateKey({ armoredKey: key.armor() });
    const own = (await openpgp.generateKey({ userIDs: [{ email: 'eve@evil.test' }], format: 'object' })).privateKey;
    added.users.push(own.users[0]);
    expect((await pgp.describe(added.toPublic().armor())).emails).toEqual(['mallory2@evil.test', 'bob@contoso.test']);

    expect(await check(signature, await key.revoke({ flag: openpgp.enums.reasonForRevocation.keyCompromised }))).toEqual({ tone: 'danger', text: 'The OpenPGP signature from Mallory <mallory2@evil.test> does not count: the key has been revoked.' });
    const day = 86_400_000;
    const old = await make({ date: new Date(Date.now() - 10 * day), keyExpirationTime: 5 * 86400 });
    expect(await check(await sign(old, new Date(Date.now() - 8 * day)), old)).toMatchObject({ tone: 'ok', text: expect.stringContaining('the signature is valid. The key has expired; an updated one from its owner may help.') });
  });

  test('the address of a key is not in the name of its owner', async () => {
    const openpgp = await import('openpgp');
    for (const [id, emails] of [['"<eve@evil.test>" Odd <odd@x.test>', ['odd@x.test']], ['<eve@evil.test> Odd <odd@x.test>', ['odd@x.test']], ['Jo Doe (work) <Jo@x.test>', ['jo@x.test']], ['jo@x.test', ['jo@x.test']], ['Jo', []]] as const) {
      const { publicKey } = await openpgp.generateKey({ userIDs: [{ name: id }], format: 'armored' });
      expect([id, (await pgp.describe(publicKey)).emails]).toEqual([id, [...emails]]);
    }
  });

  test('of any keys at all, a good one is kept for the address or named', () => {
    let state = 3;
    const random = (below: number) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 2 ** 32) * below); };
    const pick = <T>(list: readonly T[]) => list[random(list.length)];
    const all = ['bob@contoso.test', 'Bob@Contoso.test', 'mallory2@evil.test', 'eve@evil.test', 'al@y.test'];
    const count = { ok: 0, warn: 0, danger: 0 };
    for (let i = 0; i < 4000; i += 1) {
      const kind = pick(['pgp', 'smime'] as const);
      const emails = [...new Set(Array.from({ length: random(4) }, () => pick(all).toLowerCase()))];
      const kept: Kept[] = Array.from({ length: random(5) }, () => ({ id: pick(['A', 'B', 'C']), kind: pick(['pgp', 'smime'] as const), addresses: Array.from({ length: 1 + random(2) }, () => pick([...all, '']).toLowerCase()), used: [] })).map((one) => ({ ...one, used: one.addresses.filter(() => random(4)) }));
      const checked: Checked = { kind, status: 'valid', key: 'A', emails, signer: pick([null, 'Mallory', pick(all), `${pick(all)} <${pick(all)}>`, 'Bob Smith <bob@contoso.test>', '\u202eevil', 'x'.repeat(200)]) };
      const from = pick([`Bob <${pick(all)}>`, `"${pick(all)}" <${pick(all)}>`, `${pick(all)}, ${pick(all)}`, 'Bob', `"bob@contoso.test"${padding}${pick(all)}`]);
      const shown = drawn(from)?.toLowerCase();
      const { tone, text } = judgeKept(checked, from, kept);
      count[tone] += 1;
      const mine = kept.filter((one) => one.kind === kind && one.id === 'A');
      const first = mine[0]?.addresses[0] || emails[0];
      const keptFor = (of: Kept[], how: 'addresses' | 'used' = 'used') => of.some((one) => shown && one[how].includes(shown));
      const wrong = tone === 'ok' && (!shown || !emails.includes(shown)
        || (!keptFor(mine) && (keptFor(mine, 'addresses') || keptFor(kept.filter((one) => one.kind === kind))))
        // Known by another address: that one is in the text.
        || (!mine.some((one) => one.addresses[0] === shown) && first !== shown && !new RegExp(`with the (key|certificate) of ([^<;]* <)?${first}>?;`).test(text)));
      if (wrong || /\u202e/.test(text) || (tone !== 'ok' && shown && emails.includes(shown) && keptFor(mine))) throw new Error(`${text}: ${JSON.stringify({ checked, from, kept })}`);
    }
    expect(Math.min(count.ok, count.warn)).toBeGreaterThan(600);
  }, 60_000);

  test('of any line at all, what is shown is what counts', () => {
    let state = 7;
    const random = (below: number) => {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      return Math.floor((state / 2 ** 32) * below);
    };
    const pick = <T>(list: readonly T[]) => list[random(list.length)];
    const people = ['bob@contoso.test', 'mallory@evil.test', 'ALICE@example.com', '"jo doe"@x.test', 'o\'brien@x.test', 'a&b@x.test', 'дана@почта.test', 'x@y'];
    const between = ['"', '\\"', '\\', '<', '>', '<>', '< ', '(', ')', '()', ',', ';', ':', ' ', ' ', '\u00a0', padding, ' '.repeat(300), '\u200b', '\u200b'.repeat(200), '\u202e', '\u2800', '\u3164', '\n', '\t', '\u0000', '@', '@@', '.', '\u0301'.repeat(8), '…', '&amp;', 'Bob Smith', '"Smith, Bob"', '﷽'.repeat(170), 'x'.repeat(400), '\ud800'];
    let [with_, without] = [0, 0];
    for (let i = 0; i < 4000; i += 1) {
      const from = Array.from({ length: 1 + random(9) }, () => pick(random(3) ? between : people)).join('') + pick(['', '', ` <${pick(people)}>`, ` ${pick(people)}`]);
      const shown = drawn(from);
      const what = JSON.stringify(from.slice(0, 600));
      if (shown === null) without += 1; else with_ += 1;
      // Every other use of the sender's address.
      const used = [splitSender(from).address, senderContact(from).email || null, answerTo({ from, reply_to: '' }).map((one) => splitAddress(one).address).find((one) => one.toLowerCase() === shown?.toLowerCase()) ?? null];
      // Everybody else in an answer is in the line too, and no name has an address in it.
      for (const one of answerTo({ from, reply_to: '' })) {
        const { name, address } = splitAddress(one);
        if (!from.includes(address) || (name !== address && name.includes('@'))) throw new Error(`${one} answers ${what}`);
      }
      if (used.some((one) => one !== shown)) throw new Error(`shown is ${shown}, used ${JSON.stringify(used)}: ${what}`);
      if (shown && !from.includes(shown)) throw new Error(`${shown} is not in ${what}`);
      if (shown && /[\p{C}\u2800\u3164\u00a0]|\s\s|\p{M}{5}/u.test(shown)) throw new Error(`${JSON.stringify(shown)} cannot be seen whole: ${what}`);
      for (const one of [...people, shown ?? '', from]) for (const kind of ['pgp', 'smime'] as const) {
        const { tone, sender } = judge({ ...by(one), kind }, from);
        const right = shown !== null && one.toLowerCase() === shown.toLowerCase();
        if ((tone === 'ok') !== right || sender !== (right ? shown : undefined)) throw new Error(`signed by ${one}, shown ${shown}: ${tone} for ${what}`);
      }
    }
    expect(Math.min(with_, without)).toBeGreaterThan(400);
  }, 60000);
});
