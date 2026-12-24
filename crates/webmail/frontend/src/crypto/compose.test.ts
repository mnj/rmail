import { expect, test } from 'bun:test';
import * as openpgp from 'openpgp';
import { protect } from './compose';
import { Crypto } from './hook';
import { CryptoState, PublicKeyEntry } from './keys';

const make = async (name: string, email: string) => {
  const { privateKey } = await openpgp.generateKey({ userIDs: [{ name, email }], format: 'object' });
  return privateKey;
};

test('mail is encrypted with the keys as they are now, or not at all', async () => {
  const [me, bob, other] = [await make('Al', 'al@y.test'), await make('Bob', 'bob@contoso.test'), await make('Bob', 'bob@contoso.test')];
  const own = { id: 'OWN', kind: 'pgp' as const, label: 'Al', data: (await openpgp.encryptKey({ privateKey: me, passphrase: 'phrase' })).armor(), created: 0 };
  const entry = (key: openpgp.PrivateKey, used: string[]): PublicKeyEntry => ({ id: key.getFingerprint(), kind: 'pgp', addresses: ['bob@contoso.test'], used, label: '', data: key.toPublic().armor(), created: 0 });
  const state = (...publicKeys: PublicKeyEntry[]): CryptoState => ({ storage: 'browser', keys: [own], publicKeys });
  const inUse = ['bob@contoso.test'];
  const send = (then: CryptoState, latest: () => Promise<CryptoState>, seen = { current: then.publicKeys }) => {
    const crypto = { state: then, latest, api: async () => ({ entity: 'Content-Type: text/plain\r\n\r\nHello.\r\n', from: 'al@y.test', recipients: inUse }), ask: async () => true, address: 'al@y.test' } as unknown as Crypto;
    return protect(crypto, {}, 'encrypt', 'pgp', seen);
  };
  const readers = async (entity: string) => {
    const message = await openpgp.readMessage({ armoredMessage: /-----BEGIN PGP MESSAGE-----[^]*-----END PGP MESSAGE-----/.exec(entity)![0] });
    return message.getEncryptionKeyIDs().map((id) => id.toHex()).sort();
  };
  const ids = async (...keys: openpgp.PrivateKey[]) => (await Promise.all(keys.map(async (key) => (await key.getEncryptionKey()).getKeyID().toHex()))).sort();

  const before = state(entry(bob, inUse));
  expect(await readers(await send(before, async () => before))).toEqual(await ids(me, bob));
  // One that was added since is used, never one that is not in use any more.
  const now = state(entry(bob, []), entry(other, inUse));
  expect(await readers(await send(before, async () => now, { current: now.publicKeys }))).toEqual(await ids(me, other));
  expect(await readers(await send(state(), async () => now))).toEqual(await ids(me, other));
  await expect(send(before, async () => state(entry(bob, [])))).rejects.toThrow('is in use: choose one under Encryption');
  // Not by those of before when nobody knows.
  await expect(send(before, async () => { throw new Error('offline'); })).rejects.toThrow('Nothing was sent');
  await expect(send(before, async () => ({ ...before, keys: [] }))).rejects.toThrow('Your own key was removed');
});

test('what was to be encrypted is not sent as it is', async () => {
  const asked: string[] = [];
  const api = async (url: string) => { asked.push(url); };
  const crypto = (state: CryptoState | null) => ({ state, api }) as unknown as Crypto;
  const none: CryptoState = { storage: 'server', keys: [], publicKeys: [] };
  for (const security of ['sign', 'encrypt', 'sign-encrypt'] as const) {
    // The mailbox was busy when the keys were asked for.
    for (const unknown of [undefined, crypto(null)]) await expect(protect(unknown, {}, security, undefined, { current: undefined })).rejects.toThrow('could not be loaded yet. Nothing was sent');
    await expect(protect(crypto(none), {}, security, undefined, { current: [] })).rejects.toThrow('You have no key');
  }
  expect(asked).toEqual([]);
});
