import { beforeAll, describe, expect, test } from 'bun:test';
import { generateKeyPairSync } from 'node:crypto';
import forge from 'node-forge';
import { binaryToBytes, bytesToBinary, encryptedPayload, protectionOf, readEntity, signedBytes, signedEntity, smimeEncryptedEntity, splitSigned } from './mime';
import * as smime from './smime';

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
  });

  test('a signature verifies after its trip through a message', async () => {
    const entity = signedEntity(binary, await smime.sign(signedBytes(binary), alice), 'smime');
    expect(protectionOf(entity)).toBe('smime-signed');
    const { signed, signature } = splitSigned(entity)!;
    expect(await smime.verify(signature, signed)).toMatchObject({ status: 'valid', signer: 'alice', emails: ['alice@example.test'] });
    expect(await smime.verify(signature, signed.replace('ten', 'two'))).toMatchObject({ status: 'invalid' });
    expect((await readEntity(signed)).text.trimEnd()).toBe('Blåbær at ten.');
  });

  test('a signature by another key is refused', async () => {
    // Alice's certificate under Bob's signature.
    const signature = await smime.sign(binary, { ...alice, key: bob.key });
    expect(await smime.verify(signature, binary)).toMatchObject({ status: 'invalid', reason: 'the signature does not match' });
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
    await expect(smime.verify(der, '')).rejects.toThrow();
  });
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
  // Without a blank line before it, the body is still all there.
  const shown = await readEntity('Content-Type: text/plain\r\nbody starts\r\nnote: here\r\n\r\nrest\r\n');
  expect(shown.text).toContain('body starts\nnote: here\n\nrest');
});
