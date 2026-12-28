import { beforeAll, describe, expect, test } from 'bun:test';
import * as openpgp from 'openpgp';
import type { MessageDetail } from '../types';
import { changedInWindow, changedNote, onceKnown, openDraft, protectionOf, protectionOfAnswer, uploadsOf } from './draft';
import type { Crypto } from './hook';
import type { CryptoState } from './keys';
import { pgpEncryptedEntity } from './mime';
import * as pgp from './pgp';

type Said = MessageDetail['draft_protection'];
const said = (security: string, technology: string | null = null, changed_elsewhere = false) => ({ security, technology, changed_elsewhere }) as Said;

test('a draft is to be protected as was chosen', () => {
  for (const security of ['none', 'sign', 'encrypt', 'sign-encrypt'] as const) {
    for (const technology of ['pgp', 'smime', null] as const) {
      expect(protectionOf({ draft_protection: said(security, technology) })).toEqual({ security, technology });
    }
  }
  // Whatever is not understood is asked.
  for (const unclear of [said('ask'), said('later', 'pgp'), said('encrypt', 'age'), said('')]) {
    expect(protectionOf({ draft_protection: unclear })).toEqual({ security: 'ask', technology: null });
  }
  // One of before: what it is counts, and that is mostly nothing.
  expect(protectionOf({})).toEqual({ security: 'none', technology: null });
  expect(protectionOf({ protection: 'pgp-signed' })).toEqual({ security: 'sign', technology: 'pgp' });
  expect(protectionOf({ protection: 'smime-encrypted' })).toEqual({ security: 'encrypt', technology: 'smime' });
  expect(protectionOf({ protection: 'pgp-encrypted' }, true)).toEqual({ security: 'sign-encrypt', technology: 'pgp' });
  // A block in the text does not protect the text.
  for (const protection of ['pgp-inline', 'pgp-inline-signed']) expect(protectionOf({ protection })).toEqual({ security: 'none', technology: null });
  // Nor is one that is encrypted taken for one that need not be.
  expect(protectionOf({ protection: 'pgp-encrypted', draft_protection: said('none') })).toEqual({ security: 'encrypt', technology: 'pgp' });
});

test('what came encrypted is answered signed and encrypted, by whoever has a key for it', () => {
  const open = { security: 'none', technology: null };
  for (const [protection, technology, other] of [['pgp-encrypted', 'pgp', 'smime'], ['pgp-inline', 'pgp', 'smime'], ['smime-encrypted', 'smime', 'pgp']] as const) {
    const closed = { security: 'sign-encrypt', technology };
    expect(protectionOfAnswer({ protection }, [technology])).toEqual(closed as never);
    expect(protectionOfAnswer({ protection }, ['pgp', 'smime'])).toEqual(closed as never);
    // As long as it is not known which keys there are it is not left open without a word.
    const assumed = protectionOfAnswer({ protection }, null);
    expect(assumed).toEqual({ ...closed, assumed: true } as never);
    expect(onceKnown(closed as never, [technology])).toEqual(closed as never);
    for (const have of [[], [other]]) expect(onceKnown(closed as never, have)).toEqual(open as never);
    expect(protectionOfAnswer({ protection }, [other])).toEqual(open as never);
    expect(protectionOfAnswer({ protection }, [])).toEqual(open as never);
  }
  for (const protection of [undefined, 'pgp-signed', 'pgp-inline-signed', 'smime-signed', 'smime-opaque', 'other']) {
    for (const have of [null, [], ['pgp', 'smime'] as const]) expect(protectionOfAnswer({ protection }, have as never)).toEqual(open as never);
  }
});

test('that another program changed a draft is said', () => {
  expect(changedNote({})).toBeUndefined();
  expect(changedNote({ draft_protection: said('encrypt', 'pgp') })).toBeUndefined();
  expect(changedNote({ draft_protection: said('sign-encrypt', 'pgp', true) })).toContain('It was to be signed and encrypted');
  expect(changedNote({ draft_protection: said('ask', null, true) })).toContain('Choose how to protect it before you send it');
});

test('that another window changed a draft is said, with what was chosen there', () => {
  expect(changedInWindow({ security: 'encrypt', technology: 'pgp' })).toContain('It, or one like it, was to be encrypted, and that is chosen now');
  expect(changedInWindow({ security: 'ask', technology: null })).toContain('Choose how to protect it before you send it');
});

describe('a message that was taken back', () => {
  const file = new Uint8Array([0, 255, 13, 10, 1]);
  const text = [
    'Content-Type: multipart/mixed; boundary=b', '',
    '--b', 'Content-Type: text/html', '', '<p>Hello <img src="cid:pic@x"></p>',
    '--b', 'Content-Type: image/png', 'Content-ID: <pic@x>', 'Content-Disposition: inline; filename=pic.png', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgo=',
    '--b', 'Content-Type: application/x-boat', 'Content-Disposition: attachment; filename=boat.bin', 'Content-Transfer-Encoding: base64', '', btoa(String.fromCharCode(...file)),
    '--b--', '',
  ].join('\r\n');
  let key: string;
  let raw: string;
  const message = { from: 'Al <al@y.test>', protection: 'pgp-encrypted', text_body: '' } as MessageDetail;
  beforeAll(async () => {
    ({ privateKey: key } = await openpgp.generateKey({ userIDs: [{ name: 'Al', email: 'al@y.test' }], format: 'armored', passphrase: 'phrase' }));
    raw = `From: Al <al@y.test>\r\nSubject: Boats\r\n${pgpEncryptedEntity(await pgp.encrypt(text, [await pgp.publicOf(key)], null))}`;
  });
  const crypto = (more: Partial<Crypto>) => {
    const state: CryptoState = { storage: 'browser', publicKeys: [], keys: [{ id: `OWN${Math.random()}`, kind: 'pgp', label: 'Al', data: key, created: 0 }] };
    return { state, ask: async () => false, latest: async () => state, ...more } as unknown as Crypto;
  };

  test('is not opened without its key, and stays where it is', async () => {
    const opening = (more: Partial<Crypto>) => openDraft(crypto(more), message, async () => raw);
    await expect(opening({})).rejects.toThrow('it needs your passphrase. It is still in Drafts.');
    await expect(opening({ state: null, latest: async () => { throw new Error('busy'); } })).rejects.toThrow('your keys could not be loaded. It is still in Drafts.');
    await expect(opening({ state: { storage: 'browser', keys: [], publicKeys: [] } })).rejects.toThrow('It is still in Drafts.');
  });

  test('is not opened when it would lose what stands beside the signed part', async () => {
    const { unlock } = await import('./keys');
    const signed = (beside: string) => ['Content-Type: multipart/signed; micalg=pgp-sha512; protocol="application/pgp-signature"; boundary=s', '',
      '--s', 'Content-Type: text/plain', '', 'Hello', '--s', 'Content-Type: application/pgp-signature', '', '-----BEGIN PGP SIGNATURE-----', '', 'AAAA', '-----END PGP SIGNATURE-----', `${beside}--s--`, ''].join('\r\n');
    const opening = async (beside: string) => {
      const entity = pgpEncryptedEntity(await pgp.encrypt(signed(beside), [await pgp.publicOf(key)], null));
      return openDraft(crypto({ ask: async (own) => { await unlock(own, 'phrase'); return true; } }), message, async () => `From: Al <al@y.test>\r\n${entity}`);
    };
    expect((await opening('')).shown.text.trim()).toBe('Hello');
    await expect(opening('--s\r\nContent-Type: text/plain\r\n\r\nAdded.\r\n')).rejects.toThrow('it is not one that was written here. It is still in Drafts.');
  });

  test('is written on with all that was in it', async () => {
    const { unlock } = await import('./keys');
    const { shown, signed } = await openDraft(crypto({ ask: async (own) => { await unlock(own, 'phrase'); return true; } }), message, async () => raw);
    expect(signed).toBe(false);
    expect(shown.html).toContain('Hello');
    // The image is in the text, and not a file besides.
    expect(uploadsOf(shown)).toEqual([{ filename: 'boat.bin', content_type: 'application/x-boat', data: btoa(String.fromCharCode(...file)), size: file.length }]);
  });
});
