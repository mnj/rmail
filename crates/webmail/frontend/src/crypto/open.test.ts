import { beforeAll, describe, expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import * as openpgp from 'openpgp';
import cases from '../../../../common/src/signed_cases.json';
import { PublicKeyEntry } from './keys';
import { parseEntity, pgpEncryptedEntity, signedBytes, signedEntity, smimeEncryptedEntity } from './mime';
import { Closed, open } from './open';
import * as pgp from './pgp';
import * as smime from './smime';

const from = 'Bob Smith <bob@contoso.test>';
const nobody = { state: { keys: [], publicKeys: [] as PublicKeyEntry[] }, ask: async () => false };
const HEAD = `From: ${from}\r\nSubject: Signed\r\n`;
const PROTOCOLS = { pgp: 'application/pgp-signature', smime: 'application/pkcs7-signature' };
/** Open a message of which the server shows the content `shown`. */
const opened = async (raw: string, protection: string, shown: string | null, { crypto = nobody, decrypt = false, ...more }: Partial<Closed> & { crypto?: typeof nobody; decrypt?: boolean } = {}) =>
  open({ from, protection, text_body: '', signed_digest: shown === null ? undefined : await smime.sha256(shown), ...more }, async () => raw, crypto, decrypt);
const tones = (result: Awaited<ReturnType<typeof opened>>) => result.layers.map((one) => (one.type === 'signature' ? one.verdict.tone : one.type));

test('of repeated header fields the last one counts', () => {
  const { headers } = parseEntity('Subject: one\r\n more\r\nTo: x\r\nsubject: two\r\n lines\r\n\r\nSubject: three');
  expect([...headers]).toEqual([['subject', 'two lines'], ['to', 'x']]);
});

test('the server and the browser find the same signed part', async () => {
  const outcomes = { found: 0, not: 0 };
  for (const { name, message, signed } of cases) {
    if (name.includes('in a message that is not signed')) continue;
    const smimeOutside = /^smime|^one signature/.test(name);
    const read = async (shown: string | null) => {
      const result = await opened(message, smimeOutside ? 'smime-signed' : 'pgp-signed', shown);
      return result.layers.map((one) => (one.type === 'signature' ? one.verdict.text : ''));
    };
    const texts = await read(signed);
    // None of these signatures is one, so what counts is where the signed part was found.
    expect([name, texts.join().includes('which part of the message')]).toEqual([name, false]);
    if (signed === null) {
      expect([name, texts.join()]).toEqual([name, expect.stringContaining('the signature is not where it should be')]);
      outcomes.not += 1;
    } else {
      expect([name, await read(`${signed} `)]).toEqual([name, [expect.stringContaining('it is not clear which part of the message is signed')]]);
      outcomes.found += 1;
    }
  }
  expect(outcomes.found).toBeGreaterThan(20);
  expect(outcomes.not).toBe(8);
}, 30_000);

describe('what is under a good signature', () => {
  const run = (script: string, env: Record<string, string> = {}, input = '') => execFileSync('bash', ['-c', `set -eo pipefail; ${script}`], { env: { PATH: process.env.PATH!, ...env }, input: Buffer.from(input, 'latin1'), stdio: 'pipe' }).toString('latin1');
  let pem: string;
  let key: openpgp.PrivateKey;
  let ours: string;
  let withKeys: typeof nobody;
  const sign = {
    pgp: async (text: string) => await openpgp.sign({ message: await openpgp.createMessage({ binary: Uint8Array.from(text, (c) => c.charCodeAt(0)) }), signingKeys: key, detached: true, format: 'armored' }) as string,
    smime: async (text: string) => run('openssl cms -sign -binary -outform DER -signer <(printf %s "$PEM") -inkey <(printf %s "$PEM")', { PEM: pem }, text),
  };
  const opaque = (text: string) => `Content-Type: application/pkcs7-mime; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\n\r\n${btoa(run('openssl cms -sign -binary -nodetach -outform DER -signer <(printf %s "$PEM") -inkey <(printf %s "$PEM")', { PEM: pem }, text))}\r\n`;
  beforeAll(async () => {
    pem = run('openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Bob Smith" -addext subjectAltName=email:bob@contoso.test -keyout - -out -');
    ({ privateKey: key } = await openpgp.generateKey({ userIDs: [{ name: 'Bob Smith', email: 'bob@contoso.test' }], format: 'object' }));
    ours = (await openpgp.generateKey({ userIDs: [{ name: 'Al', email: 'al@contoso.test' }], format: 'armored', passphrase: 'phrase' })).privateKey;
    const own = { id: 'OWN', kind: 'pgp' as const, label: 'Al', data: ours, created: 0 };
    const { unlock } = await import('./keys');
    await unlock(own, 'phrase');
    withKeys = { state: { keys: [own as never], publicKeys: [{ id: key.getFingerprint().toUpperCase(), kind: 'pgp', addresses: ['bob@contoso.test'], used: ['bob@contoso.test'], label: '', data: key.toPublic().armor(), created: 0 }] }, ask: async () => false };
  });

  test('is what was signed, with parts added at any place', async () => {
    let state = 5;
    const random = (below: number) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 2 ** 32) * below); };
    const pick = <T>(all: readonly T[]) => all[random(all.length)];
    const added = ['Content-Type: text/html\r\n\r\n<p>Added.</p>', 'Content-Type: text/plain\r\n\r\nAdded.', '\r\nAdded.', 'Content-Type: text/plain; name=a.txt\r\nContent-Disposition: attachment\r\n\r\nAdded.', 'Content-Type: text/calendar\r\n\r\nBEGIN:VCALENDAR', ''];
    const contents = ['Content-Type: text/plain\r\n\r\nSigned.', 'Content-Type: text/plain\r\n\r\nSigned.\r\n', 'Content-Type: multipart/alternative; boundary=in\r\n\r\n--in\r\n\r\nSigned.\r\n--in\r\nContent-Type: text/html\r\n\r\n<p>Signed.</p>\r\n--in--\r\n'];
    const good = { pgp: 0, smime: 0 };
    const signatures = new Map<string, string>();
    for (let i = 0; i < 600; i += 1) {
      const kind = pick(['pgp', 'smime'] as const);
      const signed = pick(contents);
      const at = `${kind}${signed}`;
      if (!signatures.has(at)) signatures.set(at, await sign[kind](signed));
      const signature = signatures.get(at)!;
      const second = kind === 'pgp' ? `Content-Type: ${PROTOCOLS.pgp}\r\n\r\n${signature}` : `Content-Type: ${PROTOCOLS.smime}\r\nContent-Transfer-Encoding: base64\r\n\r\n${btoa(signature)}`;
      const parts = [signed, second];
      for (let n = random(3); n > 0; n -= 1) parts.splice(random(parts.length + 1), 0, pick(added));
      const message = `${HEAD}Content-Type: multipart/signed; protocol="${PROTOCOLS[kind]}"; boundary=${pick(['b', '"b"', 'other; boundary=b'])}\r\n\r\n${pick(['', 'Added.\r\n', '--other\r\n\r\nAdded.\r\n'])}${parts.map((one) => `--b\r\n${one}\r\n`).join('')}${pick(['--b--', '--b--\r\nAdded.', '--b--\r\n--b\r\n\r\nAdded.\r\n--b--'])}\r\n`;
      // Whichever part the server took for the signed one.
      for (const shown of new Set([signed, ...parts])) {
        const result = await opened(message, `${kind}-signed`, shown, { crypto: withKeys });
        if (!tones(result).includes('ok')) continue;
        good[kind] += 1;
        if (shown !== signed || parts[0] !== signed) throw new Error(`${JSON.stringify(shown)} is under a good signature for ${JSON.stringify(signed)}: ${message}`);
        expect(result.waits).toBeNull();
      }
    }
    expect(Math.min(good.pgp, good.smime)).toBeGreaterThan(80);
  }, 60_000);

  test('in one signature after another, up to a number of them', async () => {
    const words = 'Content-Type: text/plain\r\n\r\nSigned.\r\n';
    const wrap = async (text: string, kind: 'pgp' | 'smime') => signedEntity(text, await sign[kind](signedBytes(text)), kind);
    const inner = await wrap(words, 'pgp');
    const both = await wrap(inner, 'smime');
    expect(tones(await opened(both, 'smime-signed', signedBytes(words), { crypto: withKeys }))).toEqual(['ok', 'ok']);
    expect(tones(await opened(opaque(inner), 'smime-opaque', signedBytes(words), { crypto: withKeys }))).toEqual(['ok', 'ok']);
    // Showing what is only around it, or something else, is not enough.
    for (const shown of [inner, signedBytes(inner), words, null]) expect(tones(await opened(both, 'smime-signed', shown, { crypto: withKeys }))).toEqual(['warn']);
    let deep = words;
    let content = '';
    for (let n = 0; n < 6; n += 1) {
      if (n === 2) content = signedBytes(deep);
      deep = await wrap(deep, 'pgp');
    }
    const result = await opened(deep, 'pgp-signed', content, { crypto: withKeys });
    expect([tones(result), result.deeper]).toEqual([['ok', 'ok', 'ok', 'ok'], true]);
  }, 30_000);

  test('encrypted content stays closed until asked for, and is shown with every note', async () => {
    const words = 'Content-Type: text/plain\r\n\r\nSecret.\r\n';
    const added = '--added\r\n\r\nAdded.\r\n--added--';
    const recipient = [await pgp.publicOf(ours)];
    const encrypted = pgpEncryptedEntity(await pgp.encrypt(words, recipient, key as never));
    for (const [message, protection] of [[signedEntity(encrypted, await sign.smime(signedBytes(encrypted)), 'smime'), 'smime-signed'], [opaque(encrypted), 'smime-opaque']]) {
      const closed = await opened(message, protection, null, { crypto: withKeys });
      expect(closed).toMatchObject({ waits: 'pgp', shown: null });
      expect(tones(closed)).toEqual(['ok']);
      const whole = await opened(message, protection, null, { crypto: withKeys, decrypt: true });
      expect(tones(whole)).toEqual(['ok', 'encryption', 'ok']);
      expect([whole.waits, whole.shown?.text.trimEnd()]).toEqual([null, 'Secret.']);
    }
    // A part beside the signed one is told apart in there as well.
    const signed = signedEntity(words, await sign.pgp(signedBytes(words)), 'pgp');
    const boundary = /boundary="([^"]+)"/.exec(signed)![1];
    const extended = signed.replace(`--${boundary}--`, `--${boundary}\r\nContent-Type: multipart/mixed; boundary=added\r\n\r\n${added}\r\n--${boundary}--`);
    const inside = await opened(pgpEncryptedEntity(await pgp.encrypt(extended, recipient, null)), 'pgp-encrypted', null, { crypto: withKeys, decrypt: true });
    expect(tones(inside)).toEqual(['encryption', 'ok']);
    expect([inside.shown?.text.trimEnd(), inside.besideOf, inside.beside.map((one) => one.text.trim())]).toEqual(['Secret.', 'signed', ['Added.']]);
  }, 30_000);

  test('of lines with a signature those are shown that are signed', async () => {
    const block = await openpgp.sign({ message: await openpgp.createCleartextMessage({ text: 'Signed.  \n- dashes\n\nend' }), signingKeys: key }) as string;
    const signed = 'Signed.\n- dashes\n\nend';
    const check = async (text_body: string, signed_block?: string) => tones(await opened('', 'pgp-inline-signed', null, { crypto: withKeys, text_body, signed_block }));
    expect(await check(signed, block)).toEqual(['ok']);
    for (const other of [`Added.\n${signed}`, `${signed}\nAdded.`, signed.replace('end', 'and'), '']) expect(await check(other, block)).toEqual(['warn']);
    expect(await check(signed.replace('end', 'and'), block.replace('\nend', '\nand'))).toEqual(['danger']);
    expect(await check(signed)).toEqual(['warn']);
    expect(await check(signed, 'nothing')).toEqual(['warn']);
    // Around an encrypted block as well.
    const secret = await pgp.encrypt('Secret.', [await pgp.publicOf(ours)], null);
    const inline = await opened('', 'pgp-inline', null, { crypto: withKeys, decrypt: true, text_body: `Before.\n${secret}\nAfter.` });
    expect([inline.shown?.text, inline.besideOf, inline.beside.map((one) => one.text)]).toEqual(['Secret.', 'encrypted', ['Before.', 'After.']]);
  }, 30_000);

  test('what goes wrong is said in words of our own', async () => {
    const why = (raw: string, protection: string, crypto = withKeys) => opened(raw, protection, null, { crypto, decrypt: true }).then(() => 'nothing', (err: Error) => err.message);
    const damaged = pgpEncryptedEntity((await pgp.encrypt('Secret.', [await pgp.publicOf(ours)], null)).replace(/\n[^\n]{20}([^\n]*\n[^\n]*\n=?[^\n]*-----END)/, '\nAAAAAAAAAAAAAAAAAAAA$1'));
    expect(await why(damaged, 'pgp-encrypted')).toStartWith('This message ');
    expect(await why(pgpEncryptedEntity('nothing'), 'pgp-encrypted')).toBe('This message is encrypted in a way that cannot be read here.');
    expect(await why(smimeEncryptedEntity('nothing'), 'smime-encrypted')).toBe('You have no S/MIME certificate to decrypt this with.');
    await expect(smime.decrypt('nothing', [])).rejects.toThrow('This message is encrypted in a way that cannot be read here.');
    await expect(smime.describeCertificate('nothing')).rejects.toThrow('This is not a certificate.');
    await expect(smime.describeCertificate('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----')).rejects.toThrow('This certificate cannot be read.');
    await expect(smime.unlock(btoa('nothing'), 'x')).rejects.toThrow('The password is wrong, or the file cannot be read.');
  }, 30_000);
});
