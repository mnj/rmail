import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { Details, newestFor } from './details';
import { question } from './keep';
import { Kept, plan } from './kept';

const bob = 'bob@contoso.test';
const home = 'bob@home.test';
const mallory = 'mallory2@evil.test';
const kept = (id: string, ...addresses: string[]): Kept => ({ id, kind: 'smime', addresses });
const key = (id: string, ...emails: string[]) => ({ id, kind: 'smime' as const, emails });

describe('what a key is kept for', () => {
  test('all its addresses, the sender’s first', () => {
    expect(plan(key('N', bob, home), [])).toEqual({ addresses: [bob, home], main: bob, others: [], left: [], was: null, release: [] });
    expect(plan(key('N', bob, home), [], home).addresses).toEqual([home, bob]);
    // Kept already: nothing changes places.
    expect(plan(key('N', bob, home), [kept('N', bob)], home)).toMatchObject({ addresses: [bob, home], main: home, others: [] });
  });

  test('another one for the same address is asked about', () => {
    const old = kept('O', bob, home);
    expect(plan(key('N', bob, home), [old])).toMatchObject({ addresses: [bob, home], others: [old], left: [], release: [] });
    expect(plan(key('N', bob), [{ ...old, kind: 'pgp' }]).others).toEqual([]);
    // Once agreed to it is not asked again.
    expect(plan(key('N', bob), [old, kept('N', bob)]).others).toEqual([]);
    // Each address of a person with two old ones, one after the other.
    const two = [kept('A', bob), kept('B', home)];
    expect(plan(key('N', bob, home), two)).toMatchObject({ addresses: [bob], others: [two[0]], left: [home] });
    expect(plan(key('N', bob, home), [...two, kept('N', bob)], home)).toMatchObject({ addresses: [bob, home], others: [two[1]], left: [] });
  });

  test('somebody else’s key does not take an address along', () => {
    // Bob's key is there first.
    expect(plan(key('M', mallory, bob), [kept('B', bob)])).toMatchObject({ addresses: [mallory], others: [], left: [bob] });
    // Mallory's is: it is not for Bob any more once Bob's own is kept.
    const hers = kept('M', mallory, bob);
    expect(plan(key('B', bob), [hers])).toMatchObject({ addresses: [bob], others: [hers], release: [hers] });
    // It changed hands, or so it says.
    expect(plan(key('M', bob), [kept('M', mallory), kept('B', bob)])).toMatchObject({ addresses: [bob], was: mallory, others: [kept('B', bob)] });
    expect(plan(key('M', bob), [kept('M', mallory)]).was).toBe(mallory);
  });

  test('of any keys at all, nothing is taken from another key without asking', () => {
    let state = 11;
    const random = (below: number) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 2 ** 32) * below); };
    const some = () => [bob, home, mallory, 'al@y.test'].filter(() => random(2));
    for (let i = 0; i < 20_000; i += 1) {
      const all = ['A', 'B', 'N'].map((id) => kept(id, ...some().sort(() => random(3) - 1))).filter((one) => one.addresses.length && random(4));
      const emails = some();
      if (!emails.length) continue;
      const { addresses, main, others, left } = plan(key('N', ...emails), all, random(2) ? emails[random(emails.length)] : undefined);
      const before = all.find((one) => one.id === 'N')?.addresses ?? [];
      const rivals = (address: string) => all.filter((one) => one.id !== 'N' && one.addresses.includes(address));
      const asked = others.map((one) => one.id);
      const right = addresses.includes(main) && addresses.every((one) => emails.includes(one))
        && [...addresses, ...left].sort().join() === [...emails].sort().join()
        && addresses.every((one) => before.includes(one) || rivals(one).every((rival) => asked.includes(rival.id)));
      if (!right) throw new Error(JSON.stringify({ emails, all, addresses, main, others, left }));
    }
  });
});

describe('the question', () => {
  const details = (id: string, over: Partial<Details> = {}): Details => ({ id: id.repeat(64), kind: 'smime', label: 'Bob Smith', emails: [bob], from: 1_700_000_000, expires: 1_800_000_000, issuer: 'Some CA', problem: null, data: '', ...over });
  const ask = (one: Details, all: Kept[], known: Details[] = []) => {
    const asked = question(one, plan(one, all), known);
    return asked && { ...asked, body: renderToStaticMarkup(asked.body) };
  };

  test('is only asked where there is something to say', () => {
    expect(ask(details('A'), [])).toBe(false);
    expect(ask(details('A', { emails: [bob, home] }), [])).toMatchObject({ careful: true, title: 'Add the certificate of Bob Smith?', body: expect.stringContaining(`2 addresses: ${bob}, ${home}`) });
  });

  test('shows what tells one from the other', () => {
    const asked = ask(details('A', { label: '<b>x' }), [kept('B', bob)], [details('B', { issuer: '<i>Other</i>', expires: 1_000_000_000 })]);
    if (!asked) throw new Error('nothing asked');
    expect(asked).toMatchObject({ careful: true, title: `Another certificate for ${bob}?`, confirm: `Keep this certificate for ${bob}` });
    for (const part of ['may simply have renewed it', 'The one you have stays as well.', 'Ask them another way', 'Some CA (not checked)', '&lt;i&gt;Other&lt;/i&gt; (not checked)', ' (expired)', 'AAAA AAAA', 'BBBB BBBB', 'The new certificate', 'The certificate you have']) expect(asked.body).toContain(part);
  });

  test('says what becomes of the other one', () => {
    const asked = ask(details('B'), [kept('M', mallory, bob)], [details('M', { emails: [mallory, bob] })]);
    if (!asked) throw new Error('nothing asked');
    expect(asked.body).toContain(`stays for ${mallory}, and is not for ${bob} any more.`);
    expect(asked.body).not.toContain('stays as well');
  });

  test('of a key that now has another address', () => {
    const asked = ask(details('M', { kind: 'pgp', issuer: undefined, expires: null }), [{ id: 'M'.repeat(64), kind: 'pgp', addresses: [mallory] }]);
    if (!asked) throw new Error('nothing asked');
    for (const part of [mallory, 'No end']) expect(asked.body).toContain(part);
    expect(asked).toMatchObject({ title: `Is this key now for ${bob}?`, confirm: `Keep this key for ${bob}` });
  });
});

test('mail is encrypted with the newest key that can be used, or it is said whose cannot', async () => {
  const openpgp = await import('openpgp');
  const day = 86_400_000;
  const make = async (age: number, options: object = {}) => {
    const { privateKey } = await openpgp.generateKey({ userIDs: [{ email: bob }], date: new Date(Date.now() - age * day), format: 'object', ...options });
    return privateKey;
  };
  const entry = (one: Awaited<ReturnType<typeof make>>) => ({ id: one.getFingerprint(), kind: 'pgp' as const, addresses: [bob], data: one.toPublic().armor() });
  const old = await make(20);
  const recent = await make(10);
  const expired = entry(await make(5, { keyExpirationTime: 86400 }));
  const revoked = entry(await (await make(4)).revoke());
  const signing = entry(await make(3, { subkeys: [{ sign: true }] }));
  const all = [entry(old), entry(recent), expired, revoked, signing, { ...signing, data: 'nothing' }];
  expect(await newestFor('pgp', bob.toUpperCase(), all)).toBe(entry(recent).data);
  expect(await newestFor('pgp', bob, [entry(recent), entry(old)])).toBe(entry(recent).data);
  for (const [one, why] of [[expired, 'has expired'], [revoked, 'has been revoked'], [signing, 'cannot be used to encrypt'], [{ ...signing, data: 'nothing' }, 'cannot be read']] as const) {
    await expect(newestFor('pgp', bob, [one])).rejects.toThrow(`The OpenPGP key for ${bob} ${why}: ask them for a new one.`);
  }
  await expect(newestFor('pgp', bob, [expired, revoked])).rejects.toThrow('and there is no other one to use');
  await expect(newestFor('smime', bob, all)).rejects.toThrow(`You have no S/MIME certificate for ${bob}`);
});
