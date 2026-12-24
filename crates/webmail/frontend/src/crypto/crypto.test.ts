import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeAll, describe, expect, test } from 'bun:test';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import forge from 'node-forge';
import { UnreadLines } from './unread';
import { binaryToBytes, bytesToBinary, encryptedPayload, protectionOf, readEntity, signedBytes, signedEntity, smimeEncryptedEntity, splitSigned } from './mime';
import { judgeAll } from './signer';
import * as smime from './smime';
import { growsWithSize } from '../../testing/pace';

/** What was found about the only signature there is. */
async function verify(der: string, detached: string | null) {
  const { content, signatures } = await smime.verify(der, detached);
  expect(signatures).toHaveLength(1);
  return { content, ...signatures[0] };
}

const inner = 'Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nBlåbær at ten.\r\n';
const binary = bytesToBinary(new TextEncoder().encode(inner));

/** A PKCS#12 file for a self-signed certificate. */
function pkcs12(name: string, password: string): string {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const pair = { privateKey: forge.pki.privateKeyFromPem(privateKey), publicKey: forge.pki.publicKeyFromPem(publicKey) };
  const cert = forge.pki.createCertificate();
  cert.publicKey = pair.publicKey;
  cert.serialNumber = '1f';
  cert.validity.notBefore = new Date(Date.now() - 86_400_000);
  cert.validity.notAfter = new Date(Date.now() + 86_400_000);
  const names = [{ name: 'commonName', value: name }];
  cert.setSubject(names);
  cert.setIssuer(names);
  cert.setExtensions([{ name: 'subjectAltName', altNames: [{ type: 1, value: `${name}@example.test` }] }]);
  cert.sign(pair.privateKey, forge.md.sha256.create());
  return btoa(forge.asn1.toDer(forge.pkcs12.toPkcs12Asn1(pair.privateKey, [cert], password, { algorithm: '3des' })).getBytes());
}

const MALFORMED = 'it is not built as it should be';

describe('S/MIME', () => {
  let alice: smime.Unlocked;
  let bob: smime.Unlocked;
  beforeAll(async () => {
    alice = await smime.unlock(pkcs12('alice', 'file password'), 'file password');
    bob = await smime.unlock(pkcs12('bob', 'file password'), 'file password');
  });

  test('a PKCS#12 file is locked again with the passphrase, and only that opens it', async () => {
    const kept = await smime.importP12(pkcs12('alice', 'file password'), 'file password', 'passphrase');
    expect(kept.info).toMatchObject({ label: 'alice', emails: ['alice@example.test'], issuer: 'alice' });
    expect((await smime.ownCertificate(await smime.unlock(kept.data, 'passphrase'))).id).toBe(kept.info.id);
    await expect(smime.unlock(kept.data, 'file password')).rejects.toThrow();
  }, 60_000);

  test('a signature verifies after its trip through a message', async () => {
    const entity = signedEntity(binary, await smime.sign(signedBytes(binary), alice), 'smime');
    expect(protectionOf(entity)).toBe('smime-signed');
    const { signed, signature } = splitSigned(entity, 'smime-signed')!;
    expect(await verify(signature, signed)).toMatchObject({ status: 'valid', signer: 'alice', emails: ['alice@example.test'] });
    expect(await verify(signature, signed.replace('ten', 'two'))).toMatchObject({ status: 'invalid' });
    expect((await readEntity(signed)).text.trimEnd()).toBe('Blåbær at ten.');
  }, 60_000);

  test('a signature by another key is refused', async () => {
    // Alice's certificate under Bob's signature.
    const signature = await smime.sign(binary, { ...alice, key: bob.key });
    expect(await verify(signature, binary)).toMatchObject({ status: 'invalid', note: 'The signature does not match.' });
  });

  test('only a recipient decrypts', async () => {
    const pem = (await smime.ownCertificate(alice)).pem;
    const entity = smimeEncryptedEntity(await smime.encrypt(binary, [pem]));
    expect(protectionOf(entity)).toBe('smime-encrypted');
    expect(await smime.decrypt(encryptedPayload(entity)!, [alice])).toBe(binary);
    const mallory = await smime.unlock(pkcs12('mallory', 'x'), 'x');
    await expect(smime.decrypt(encryptedPayload(entity)!, [mallory])).rejects.toThrow('not encrypted to any');
  });

  test('deeply nested BIT STRINGs in a signature are refused, not followed', async () => {
    let der = '';
    for (let depth = 0; depth < 20_000; depth++) {
      const length = der.length + 1;
      const size = length < 128 ? String.fromCharCode(length) : `\x83${String.fromCharCode(length >> 16, (length >> 8) & 0xff, length & 0xff)}`;
      der = `\x03${size}\0${der}`;
    }
    expect(await verify(der, '')).toMatchObject({ status: 'unchecked', reason: MALFORMED });
  });
});

/** What other programs sign, here OpenSSL; keys go through the environment, not through files. */
describe('S/MIME as others make it', () => {
  const run = (script: string, env: Record<string, string> = {}, input = '') => execFileSync('bash', ['-c', `set -eo pipefail; ${script}`], { env: { PATH: process.env.PATH!, ...env }, input: binaryToBytes(input), stdio: 'pipe', maxBuffer: 64 << 20 }).toString('latin1');
  const RSA = 'rsa:2048';
  const curve = (name: string) => `ec -pkeyopt ec_paramgen_curve:${name}`;
  const signedByOneself = (alg: string, name = 'Bob Smith', mail = 'email:bob@contoso.test,email:bob@home.test') => run(`openssl req -x509 -newkey ${alg} -nodes -days 30 -set_serial 1 -subj "/CN=${name}" -addext subjectAltName=${mail} -keyout - -out -`);
  /** A certificate by an authority under another one, all with the serial number 1; the signer's is not the first. */
  const chain = (alg: string) => run(`
    root=$(openssl req -x509 -newkey ${alg} -nodes -days 30 -set_serial 1 -subj "/CN=Root" -keyout - -out -)
    issue() { openssl x509 -req -days 30 -set_serial 1 -in <(openssl req -new -key <(printf %s "$1") -subj "$2") -CA <(printf %s "$3") -CAkey <(printf %s "$3") -extfile <(printf %s "$4"); }
    key() { openssl genpkey -algorithm ${alg === RSA ? 'RSA' : `EC -pkeyopt ec_paramgen_curve:${alg.split(':')[1]}`}; }
    middle=$(key); middle="$middle"$'\\n'"$(issue "$middle" "/CN=Middle" "$root" basicConstraints=critical,CA:TRUE)"
    leaf=$(key); leaf="$leaf"$'\\n'"$(issue "$leaf" "/CN=Bob Smith" "$middle" subjectAltName=email:bob@contoso.test)"
    printf '%s\\n' "$leaf"; printf '%s\\n' "$root" "$middle" | sed -n '/BEGIN CERT/,/END CERT/p'`);
  const multipart = ['Content-Type: multipart/mixed; boundary=m', '', '--m', 'Content-Type: text/plain; charset=utf-8', '', 'Bl\xc3\xa5b\xc3\xa6r.', '--m', 'Content-Type: application/octet-stream', 'Content-Disposition: attachment; filename=a.bin', 'Content-Transfer-Encoding: base64', '', 'x'.repeat(76_000).replace(/.{76}/g, '$&\r\n'), '--m--', ''].join('\r\n');
  /** The CMS data of `text`, signed with what is in `pem`: the key, its certificate, and any others. */
  const signed = (pem: string, text: string, options = '') => run(`openssl cms -sign -binary -nodetach -outform DER -signer <(printf %s "$PEM") -inkey <(printf %s "$PEM") -certfile <(printf %s "$PEM") ${options}`, { PEM: pem }, text);
  let rsa: string;
  beforeAll(() => { rsa = signedByOneself(RSA); });

  test('a message inside its signature is read and checked', async () => {
    const issued = await smime.describeCertificate(rsa);
    for (const [pem, ...options] of [
      // DER, then in pieces of no length given beforehand, by the identifier of the key, and with no attributes.
      [rsa, '', '-stream', '-keyid', '-noattr', '-md sha512'],
      [signedByOneself(curve('P-256')), '', '-stream', '-keyid', '-noattr'],
      [signedByOneself(curve('P-384')), '-md sha384'],
      [signedByOneself(curve('P-521')), '-md sha512 -stream'],
      [chain(RSA), '', '-stream'],
      [chain(curve('P-256')), '', '-stream'],
    ]) {
      for (const option of options) {
        for (const text of [binary, multipart]) {
          const der = signed(pem, text, option);
          expect(smime.isSigned(der)).toBe(true);
          const result = await verify(der, null);
          expect({ option, ...result }).toMatchObject({ option, status: 'valid', signer: 'Bob Smith', content: text });
          expect(result.emails[0]).toBe('bob@contoso.test');
          expect(result.note ?? result.reason).toBeUndefined();
          // One letter of the text, wherever that is.
          const at = der.indexOf('text/plain') + 5;
          const changed = await verify(`${der.slice(0, at)}q${der.slice(at + 1)}`, null);
          expect(changed.status).toBe('invalid');
          expect(changed.emails).toEqual([]);
        }
      }
    }
    // The fingerprint is the one that OpenSSL gives.
    expect(issued.id).toBe(run('printf %s "$PEM" | openssl x509 -noout -fingerprint -sha256', { PEM: rsa }).split('=')[1].replace(/[^0-9A-F]/g, ''));
    expect(issued).toMatchObject({ emails: ['bob@contoso.test', 'bob@home.test'], issuer: 'Bob Smith', encrypts: true });
  }, 60_000);

  test('beside the message, inside encryption, and with its parts as they were', async () => {
    for (const pem of [rsa, signedByOneself(curve('P-256'))]) {
      const der = run('openssl cms -sign -binary -outform DER -signer <(printf %s "$PEM") -inkey <(printf %s "$PEM")', { PEM: pem }, binary);
      expect(await verify(der, binary)).toMatchObject({ status: 'valid', content: binary });
      expect(await verify(der, binary.replace('ten', 'two'))).toMatchObject({ status: 'invalid', note: 'The message was changed after it was signed.' });
      expect(await verify(der, null)).toMatchObject({ status: 'unchecked', reason: 'what was signed is not in the message' });
    }
    const bob = await smime.unlock(pkcs12('bob', 'x'), 'x');
    const opaque = `Content-Type: application/pkcs7-mime; smime-type=signed-data; name=smime.p7m\r\nContent-Transfer-Encoding: base64\r\n\r\n${btoa(signed(rsa, multipart, '-stream'))}\r\n`;
    const sealed = run('openssl cms -encrypt -binary -stream -aes256 -outform DER <(printf %s "$PEM")', { PEM: (await smime.ownCertificate(bob)).pem }, opaque);
    expect(smime.isSigned(sealed)).toBe(false);
    const opened = await smime.decrypt(sealed, [bob]);
    expect(protectionOf(opened)).toBe('smime-opaque');
    const { status, content } = await verify(encryptedPayload(opened)!, null);
    const shown = await readEntity(content!);
    expect([status, shown.text.trimEnd(), shown.attachments.map((one) => one.content.length)]).toEqual(['valid', 'Blåbær.', [57_000]]);
  }, 60_000);

  test('what cannot be checked is not called changed, and what does not fit is refused', async () => {
    const UNKNOWN = 'the method is not known here';
    const brainpool = signedByOneself(curve('brainpoolP256r1'));
    for (const [pem, option] of [[rsa, '-keyopt rsa_padding_mode:pss'], [rsa, '-md sha3-256'], [rsa, '-md sha224'], [brainpool, '']]) {
      expect(await verify(signed(pem, binary, option), null)).toMatchObject({ status: 'unchecked', signer: 'Bob Smith', reason: UNKNOWN, content: binary, emails: [] });
    }
    // As OpenSSL finds it good, but weak, and what is too weak for anything.
    expect(await verify(signed(rsa, binary, '-md sha1'), null)).toMatchObject({ status: 'valid', note: 'It is made with SHA-1, which is weak.' });
    expect(await verify(signed(rsa, binary, '-md md5'), null)).toMatchObject({ status: 'invalid', reason: 'it is made with a method that is too weak to say anything', content: binary });
    // Of another certificate with the same name and number.
    const other = signedByOneself(RSA);
    const der = signed(rsa, binary);
    const [mine, hers] = [rsa, other].map((pem) => atob(pem.slice(pem.indexOf('CERTIFICATE-----') + 16, pem.indexOf('-----END CERT')).replace(/\s/g, '')));
    expect(der.includes(mine)).toBe(true);
    // By a function, as `$&` and the like mean something in a text to put in, and a certificate can have them.
    if (mine.length === hers.length) expect(await verify(der.replaceAll(mine, () => hers), null)).toMatchObject({ status: 'invalid', note: 'The signature does not match.', emails: [] });
    // Cut short, or with something else than octets for the content.
    const at = der.indexOf(binary) - 2;
    expect(der[at]).toBe('\x04');
    for (const bad of [der.slice(0, -1), der.slice(0, 40), `${der.slice(0, at)}\x0c${der.slice(at + 1)}`, '']) {
      expect(await verify(bad, null)).toMatchObject({ status: 'unchecked', reason: MALFORMED, content: null });
    }
  }, 60_000);

  test('line breaks and padding after the data are not part of it', async () => {
    const der = signed(rsa, binary);
    for (const after of ['\r\n', '\0\0\0', '\n\n ']) expect((await verify(der + after, null)).status).toBe('valid');
    expect(await verify(`${der}more`, null)).toMatchObject({ status: 'unchecked', reason: MALFORMED });
    const opaque = 'Content-Type: application/pkcs7-mime; smime-type=signed-data\r\nContent-Transfer-Encoding: base64\r\n\r\n';
    for (const text of [binary, `${binary}x`, `${binary}xy`]) {
      for (const after of ['', '\r\n', '\r\n\r\n', '=\r\n', '\r\n-- \r\n=']) {
        const { status, content } = await verify(encryptedPayload(`${opaque}${btoa(signed(rsa, text))}${after}`)!, null);
        if (!after.includes('--') || /=$/.test(btoa(signed(rsa, text)))) expect([after, status, content]).toEqual([after, 'valid', text]);
      }
    }
  }, 60_000);

  describe('nothing but what is defined', () => {
    type Node = forge.asn1.Asn1;
    const { asn1 } = forge;
    const { UNIVERSAL } = asn1.Class;
    const { Type } = asn1;
    const list = (node: Node) => node.value as Node[];
    const copy = (node: Node): Node => ({ ...node, value: typeof node.value === 'string' ? node.value : node.value.map(copy) }) as Node;
    const whole = (value: number) => asn1.create(UNIVERSAL, Type.INTEGER, false, String.fromCharCode(value));
    /** The parts of SignedData, to change them; `attributes` are those of the first signer. */
    const taken = (der: string) => {
      const info = asn1.fromDer(der);
      const data = list(list(info)[1])[0];
      const signers = list(data).at(-1)!;
      const signer = list(signers)[0];
      return { info, data, inside: list(data)[2], certificates: list(data)[3], signers, signer, attributes: list(signer)[3] };
    };
    const changed = (der: string, change: (of: ReturnType<typeof taken>) => void) => {
      const of = taken(der);
      change(of);
      return asn1.toDer(of.info).getBytes();
    };
    const named = (attributes: Node, oid: string) => list(attributes).find((one) => asn1.derToOid(list(one)[0].value as string) === oid)!;
    const DIGEST = forge.pki.oids.messageDigest;
    const TYPE = forge.pki.oids.contentType;

    test('elements that are left over, missing or twice', async () => {
      const der = signed(rsa, binary);
      expect((await verify(changed(der, () => undefined), null)).status).toBe('valid');
      const extra = () => whole(1);
      for (const [name, change] of Object.entries<(of: ReturnType<typeof taken>) => void>({
        'after the content info': ({ info }) => { list(info).push(extra()); },
        'after the signed data': ({ info }) => { list(list(info)[1]).push(extra()); },
        'after the signers': ({ data }) => { list(data).push(extra()); },
        'before the certificates': ({ data }) => { list(data).splice(3, 0, extra()); },
        'certificates twice': ({ data, certificates }) => { list(data).splice(3, 0, copy(certificates)); },
        'after the content': ({ inside }) => { list(inside).push(extra()); },
        'content twice': ({ inside }) => { list(list(inside)[1]).push(copy(list(list(inside)[1])[0])); },
        'in the signer': ({ signer }) => { list(signer).push(extra()); },
        'before the attributes': ({ signer }) => { list(signer).splice(3, 0, extra()); },
        'attributes twice': ({ signer, attributes }) => { list(signer).splice(3, 0, copy(attributes)); },
        'no such digest given': ({ data }) => { data.value = list(data).map((one, index) => (index === 1 ? { ...one, value: [] } : one)) as never; },
        'a digest twice': ({ attributes }) => { list(attributes).push(copy(named(attributes, DIGEST))); },
        'no digest': ({ attributes }) => { attributes.value = list(attributes).filter((one) => one !== named(attributes, DIGEST)); },
        'a digest with two values': ({ attributes }) => { const values = list(list(named(attributes, DIGEST))[1]); values.push(copy(values[0])); },
        'a digest without a value': ({ attributes }) => { list(named(attributes, DIGEST))[1].value = []; },
        'a type twice': ({ attributes }) => { list(attributes).push(copy(named(attributes, TYPE))); },
        'no type': ({ attributes }) => { attributes.value = list(attributes).filter((one) => one !== named(attributes, TYPE)); },
        'another type': ({ attributes }) => { list(list(named(attributes, TYPE))[1])[0].value = asn1.oidToDer(forge.pki.oids.signedData).getBytes(); },
      })) {
        expect([name, await verify(changed(der, change), null)]).toMatchObject([name, { status: 'unchecked', reason: MALFORMED, emails: [] }]);
      }
      const other = changed(der, ({ inside }) => { list(inside)[0].value = asn1.oidToDer(forge.pki.oids.signedData).getBytes(); });
      expect(await verify(other, null)).toMatchObject({ status: 'unchecked', reason: 'what was signed is not a message', content: null });
    }, 60_000);

    test('a signer that names no certificate has none, also when there is only one', async () => {
      const missing = { status: 'unchecked', reason: 'the signer’s certificate is not in the message' };
      const der = signed(rsa, binary);
      expect(await verify(changed(der, ({ certificates }) => { certificates.value = []; }), null)).toMatchObject({ ...missing, content: binary });
      expect(await verify(changed(der, ({ signer }) => { list(list(signer)[1])[1] = whole(2); }), null)).toMatchObject(missing);
      expect(await verify(changed(der, ({ signer }) => { list(list(signer)[1])[0].value = []; }), null)).toMatchObject(missing);
      const byKey = signed(rsa, binary, '-keyid');
      expect(await verify(changed(byKey, ({ signer }) => { list(signer)[1].value = 'x'.repeat(20); }), null)).toMatchObject(missing);
    }, 60_000);

    test('every signature counts, and who else signed is said', async () => {
      const second = signedByOneself(curve('P-256'), 'Carol', 'email:carol@contoso.test');
      const both = run('openssl cms -sign -binary -nodetach -outform DER -signer <(printf %s "$ONE") -inkey <(printf %s "$ONE") -signer <(printf %s "$TWO") -inkey <(printf %s "$TWO")', { ONE: rsa, TWO: second }, binary);
      const states = async (der: string) => (await smime.verify(der, null)).signatures.map((one) => one.status).sort();
      expect(await states(both)).toEqual(['valid', 'valid']);
      const said = judgeAll((await smime.verify(both, null)).signatures.map((one) => ({ ...one, kind: 'smime' })), 'Carol <carol@contoso.test>', []);
      expect(said).toMatchObject({ tone: 'ok', sender: 'carol@contoso.test', text: 'Signed by carol@contoso.test (S/MIME); the signature is valid. It is also signed, just as validly, by Bob Smith <bob@contoso.test>.' });
      // One that does not hold, and one by nobody.
      const wrong = changed(both, ({ signers }) => { const of = list(list(signers)[1]).at(-1)!; const all = of.value as string; of.value = all.slice(0, -1) + String.fromCharCode(all.charCodeAt(all.length - 1) ^ 1); });
      expect(await states(wrong)).toEqual(['invalid', 'valid']);
      const nobody = changed(both, ({ signers }) => { list(list(list(signers)[1])[1])[1] = whole(9); });
      expect(await states(nobody)).toEqual(['unchecked', 'valid']);
      expect(await verify(changed(both, ({ signers }) => { signers.value = []; }), null)).toMatchObject({ status: 'unchecked', content: binary });
      const many = changed(both, ({ signers }) => { signers.value = Array.from({ length: 50 }, () => copy(list(signers)[0])); });
      expect(await verify(many, null)).toMatchObject({ status: 'unchecked', reason: 'too many people signed it' });
    }, 60_000);

    test('two numbers above zero, written as DER has it', async () => {
      const der = signed(signedByOneself(curve('P-256')), binary);
      const signature = (change: (r: string, s: string) => string) => changed(der, ({ signer }) => {
        const of = list(signer).at(-1)!;
        const [r, s] = list(asn1.fromDer(of.value as string)).map((one) => one.value as string);
        of.value = change(r, s);
      });
      const int = (value: string) => `\x02${String.fromCharCode(value.length)}${value}`;
      const pair = (...all: string[]) => `0${String.fromCharCode(all.join('').length)}${all.join('')}`;
      expect((await verify(signature((r, s) => pair(int(r), int(s))), null)).status).toBe('valid');
      for (const change of [
        (r: string, s: string) => pair(int(`\0${r}`), int(s)),
        (r: string, s: string) => pair(int(r), int(s), int('\x01')),
        (r: string, s: string) => `${pair(int(r), int(s))}\0`,
        (r: string, s: string) => `0\x81${pair(int(r), int(s)).slice(1)}`,
        (r: string) => pair(int(r), int('\0')),
        (r: string) => pair(int(r)),
        (_: string, s: string) => pair(int(''), int(s)),
        (r: string, s: string) => pair(int(`\xff${r}`), int(s)),
        () => pair(int('\x01'), int('\x01')),
        () => '',
      ]) expect(await verify(signature(change), null)).toMatchObject({ status: 'invalid', emails: [] });
    }, 60_000);

    test('of any changed byte none is good for anything else than was signed', async () => {
      const { info } = taken(signed(rsa, binary));
      const der = asn1.toDer(info).getBytes();
      const count = { valid: 0, other: 0 };
      for (let at = 0; at < der.length; at += 1) {
        const { content, signatures } = await smime.verify(`${der.slice(0, at)}${String.fromCharCode(der.charCodeAt(at) ^ 1)}${der.slice(at + 1)}`, null);
        const good = signatures.every((one) => one.status === 'valid');
        count[good ? 'valid' : 'other'] += 1;
        if (good && content !== binary) throw new Error(`another content is good, with byte ${at} changed`);
      }
      expect(count.other).toBeGreaterThan(binary.length + 300);
    }, 60_000);
  });

  test('content in pieces without end is refused, and many pieces are quick', async () => {
    const tlv = (tag: string, body: string) => `${tag}\x83${String.fromCharCode(body.length >> 16, (body.length >> 8) & 0xff, body.length & 0xff)}${body}`;
    const wrap = (content: string) => tlv('0', `\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02${tlv('\xa0', tlv('0', `\x02\x01\x011\0${tlv('0', `\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01${tlv('\xa0', content)}`)}1\0`))}`);
    let deep = '\x04\x01x';
    for (let depth = 0; depth < 5000; depth++) deep = tlv('$', deep);
    expect(await verify(wrap(deep), null)).toMatchObject({ status: 'unchecked', reason: MALFORMED, content: null });
    await growsWithSize(1_000_000, async (size) => {
      expect(await verify(wrap(tlv('$', '\x04\x01x'.repeat(size))), null)).toMatchObject({ status: 'unchecked', reason: 'nobody signed it', content: 'x'.repeat(size) });
    });
  }, 60_000);
});

describe('the parts of a decrypted message', () => {
  test('text, HTML, inline images and attachments keep their bytes', async () => {
    const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
    const base64 = btoa(bytesToBinary(bytes));
    const shown = await readEntity([
      'Content-Type: multipart/mixed; boundary=m', '',
      '--m', 'Content-Type: multipart/related; boundary=r', '',
      '--r', 'Content-Type: text/html; charset=iso-8859-1', '', '<p>Caf\xe9 <img src="cid:logo@x"></p>',
      '--r', 'Content-Type: image/png', 'Content-ID: <logo@x>', 'Content-Disposition: inline', 'Content-Transfer-Encoding: base64', '', base64,
      '--r--',
      '--m', 'Content-Type: application/pdf', "Content-Disposition: attachment; filename*=utf-8''bl%C3%A5.pdf", 'Content-Transfer-Encoding: base64', '', base64,
      '--m--', '',
    ].join('\r\n'));
    expect(shown.html).toContain('<p>Café <img src="cid:logo@x"></p>');
    expect(shown.attachments.map(({ content, ...rest }) => rest)).toEqual([
      { filename: 'attachment-1', mimeType: 'image/png', contentId: 'logo@x', inline: true },
      { filename: 'blå.pdf', mimeType: 'application/pdf', contentId: null, inline: false },
    ]);
    for (const attachment of shown.attachments) expect(attachment.content).toEqual(bytes);
  });
});

test('bytes survive the binary-string form', () => {
  const bytes = Uint8Array.from({ length: 70_000 }, (_, i) => i & 0xff);
  expect(binaryToBytes(bytesToBinary(bytes))).toEqual(bytes);
});

test('a line without a colon in a header does not turn the rest into text', async () => {
  const html = 'Content-Type: text/html\r\n\r\n<b>hi</b>\r\n';
  const part = `--b\r\nstray\r\n folded: on\r\n${html}--b--\r\n`;
  const inner = `Content-Type: multipart/alternative;\r\n boundary="b"\r\n\r\n${part}`;
  for (const entity of [
    `Subject: x\r\nstray line\r\n${html}`,
    `S\xfcbject: x\r\n${html}`,
    inner,
    `Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\n${inner}--a--\r\n`,
  ]) {
    const shown = await readEntity(entity);
    expect(shown.html?.trim()).toBe('<b>hi</b>');
    expect(shown.text).not.toContain('stray');
  }
  // After the last field about the content, too, in text and in an attachment.
  const text = await readEntity('Content-Type: text/plain\r\nstray\r\nX-Other: 1\r\n\r\nbody\r\n');
  expect(text.text.trimEnd()).toBe('body');
  const file = await readEntity('Content-Type: application/pdf\r\nstray\r\n\r\n%PDF\r\n');
  expect(bytesToBinary(file.attachments[0].content)).toBe('%PDF\r\n');
  // White space in place of the empty line ends the header as well.
  const spaced = await readEntity('Content-Type: text/html\r\nstray\r\n \r\n<b>hi</b>\r\n\r\nmore\r\n');
  expect(spaced.html).toContain('<b>hi</b>\n\nmore');
});

test('lines dropped from a header are named, and bodies keep theirs', async () => {
  const dropped = 'Hello Bob,\r\nthe price is 900.\r\n';
  const offer = await readEntity(`Content-Type: text/plain\r\n${dropped}\r\nRegards\r\n`);
  expect(offer.text.trimEnd()).toBe('Regards');
  expect(offer.unread).toEqual({ text: 'Hello Bob,\nthe price is 900.', cut: 0 });

  // Those that would pass for a field without a name do not show either, nor
  // folds, wherever they are.
  for (const [entity, text, unread] of [
    ['Content-Type: text/plain\r\nFrom now on 900\r\n\r\nbody', 'body', 'From now on 900'],
    ['From now on 900\r\n\r\nbody', 'body', 'From now on 900'],
    ['Content-Type: text/plain\r\n: 900\r\n\r\nbody', 'body', ': 900'],
    [' it is 900\r\nContent-Type: text/plain\r\n\r\nbody', 'body', ' it is 900'],
    [' it is 900\r\nor so\r\n\r\nbody', 'or so\n\nbody', ' it is 900'],
    ['Content-Type: text/plain\r\nit is\r\n 900 \u00e2\u0082\u00ac\r\nX: y\r\n\r\nbody', 'body', 'it is\n 900 €'],
    ['Content-Type: text/plain\r\nFrom now on 900\r\nbody\r\nFrom me', 'body\nFrom me', 'From now on 900'],
    ['Content-Type: text/plain\r\nX: y\r\n z\r\n\r\nFrom me\r\nstray', 'From me\nstray', null],
    ['Hello Bob\r\nas agreed\r\n\r\nmore', 'Hello Bob\nas agreed\n\nmore', null],
    [' \r\nHello\r\n\r\nmore', 'Hello\n\nmore', null],
  ] as const) {
    const shown = await readEntity(entity);
    expect([shown.text.trimEnd(), shown.unread?.text ?? null]).toEqual([text, unread]);
  }

  // Of a part as well; its content stays as it is.
  const quoted = `Content-Type: text/plain\r\n${dropped}\r\nend`;
  const mixed = await readEntity([
    'Content-Type: multipart/mixed; boundary=b', '',
    '--b', 'Content-Type: text/plain', '', 'hi',
    '--b', 'Content-Type: text/x-mail', 'it is 900', 'Content-Disposition: attachment; filename=a.txt', '', quoted,
    '--b--', '',
  ].join('\r\n'));
  expect(mixed.unread).toEqual({ text: 'it is 900', cut: 0 });
  expect(bytesToBinary(mixed.attachments[0].content)).toBe(quoted);
});

test('the notice about dropped lines is bounded plain text', async () => {
  const line = `<b>${'x'.repeat(996)}\u00f0\u009f\u0099\u0082 end`;
  const { unread } = await readEntity(`Content-Type: text/plain\r\n${line}\r\n\r\nbody`);
  expect(unread).toEqual({ text: `<b>${'x'.repeat(996)}`, cut: 6 });
  const html = renderToStaticMarkup(createElement(UnreadLines, { unread: unread! }));
  expect(html).toContain('These header lines could not be read:');
  expect(html).toContain('&lt;b&gt;xxx');
  expect(html).toContain('6 more characters are not shown.');
});

test('text that is no header stays', async () => {
  for (const [entity, expected] of [
    ['Hello Bob\r\nas agreed\r\n\r\nmore\r\n', 'Hello Bob\nas agreed\n\nmore'],
    // A part whose empty line is missing, up to the next delimiter.
    ['Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\nbody\r\n--b--\r\n', 'body'],
  ]) {
    expect((await readEntity(entity)).text.trimEnd()).toBe(expected);
  }
});

test('white space before the colon of a content field', async () => {
  const shown = await readEntity([
    'Content-Type : multipart/mixed; boundary=b', '',
    '--b', 'content-type\t: text/html', '', '<b>hi</b>',
    '--b', 'Content-Type : text/plain', 'Content-Disposition :attachment; filename=a.txt', '', 'Content-Type : kept',
    '--b--', '',
  ].join('\r\n'));
  expect(shown.html?.trim()).toBe('<b>hi</b>');
  expect(shown.attachments.map((one) => one.filename)).toEqual(['a.txt']);
  expect(bytesToBinary(shown.attachments[0].content)).toBe('Content-Type : kept');
});

test('an attachment that quotes mail source keeps every byte', async () => {
  const inner = ['Content-Type: multipart/alternative; boundary=in', '', '--in', 'Content-Type: text/plain', '', 'hi'];
  const quoted = ['--in', 'stray', 'Content-Type : text/html', '', '<b>x</b>', '--in--', '--in', 'more', 'Content-Type: a/b', '', 'end'].join('\r\n');
  // Whether the inner multipart was ended or the outer one simply went on.
  for (const ending of [['--in--'], []]) {
    const shown = await readEntity([
      'Content-Type: multipart/mixed; boundary=out', '', '--out', ...inner, ...ending,
      '--out  ', 'Content-Type: text/x-mail', 'Content-Disposition: attachment; filename=source.txt', '', quoted,
      '--out--', '',
    ].join('\r\n'));
    expect(shown.text.trimEnd()).toBe('hi');
    expect(bytesToBinary(shown.attachments[0].content)).toBe(quoted);
  }
});
