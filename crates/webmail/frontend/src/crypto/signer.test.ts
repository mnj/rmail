import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, test } from 'bun:test';
import { From } from '../mail/from';
import { NO_ADDRESS, answerTo, senderContact, senderNotes, splitSender } from '../mail/sender';
import { splitAddress } from '../types';
import * as pgp from './pgp';
import { Checked, judge } from './signer';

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
    const checked: Checked = { kind: 'pgp', ...await pgp.verifyDetached('Hello.\r\n', signature, [await pgp.publicOf(armored)]) };
    expect(judge(checked, 'Bob <bob@contoso.test>')).toEqual({ tone: 'ok', sender: 'bob@contoso.test', text: 'Signed by bob@contoso.test (OpenPGP); the signature is valid.' });
    expect(judge(checked, 'Bob <eve@evil.test>')).toEqual({ tone: 'warn', text: 'The signer is not the sender: this is signed (OpenPGP), but the key is for bob@contoso.test, and the message is from eve@evil.test.' });
    expect(judge({ kind: 'pgp', ...await pgp.verifyDetached('Hallo.\r\n', signature, [await pgp.publicOf(armored)]) }, 'Bob <bob@contoso.test>').tone).toBe('danger');
    expect(judge({ kind: 'pgp', ...await pgp.verifyDetached('Hello.\r\n', signature, []) }, 'Bob <bob@contoso.test>').tone).toBe('warn');
  });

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
      const used = [splitSender(from).address, senderContact(from).email || null, answerTo({ from, reply_to: '' }).map((one) => splitAddress(one).address)[0] ?? null];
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
