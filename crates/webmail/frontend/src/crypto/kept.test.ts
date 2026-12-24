import { describe, expect, test } from 'bun:test';
import { renderToStaticMarkup } from 'react-dom/server';
import { Details, keyFor } from './details';
import { question } from './keep';
import { Kept, changed, plan, undecided } from './kept';

const bob = 'bob@contoso.test';
const home = 'bob@home.test';
const mallory = 'mallory2@evil.test';
/** Used for all of them, or for those in `used`. */
const kept = (id: string, addresses: string[], used = addresses): Kept => ({ id, kind: 'smime', addresses, used });
const key = (id: string, ...emails: string[]) => ({ id, kind: 'smime' as const, emails });

describe('what a key is used for', () => {
  test('all its addresses, the sender’s first, once the user has agreed', () => {
    expect(plan(key('N', bob, home), [])).toEqual({ addresses: [bob, home], used: [bob, home], main: bob, others: [], known: false, left: [], was: null, agreed: false });
    expect(plan(key('N', bob, home), [], home).addresses).toEqual([home, bob]);
    // Already so: nothing changes places, and there is nothing to ask.
    expect(plan(key('N', bob, home), [kept('N', [bob, home])], home)).toMatchObject({ addresses: [bob, home], main: home, others: [], agreed: true });
    expect(plan(key('N', bob, home), [kept('N', [bob])], home)).toMatchObject({ addresses: [bob, home], used: [home, bob], agreed: false });
  });

  test('in place of another one for the same address, which stays', () => {
    const old = kept('O', [bob, home]);
    expect(plan(key('N', bob, home), [old])).toMatchObject({ used: [bob, home], others: [old], left: [], agreed: false });
    expect(plan(key('N', bob), [{ ...old, kind: 'pgp' }]).others).toEqual([]);
    // Once agreed to it is not asked again.
    expect(plan(key('N', bob), [kept('O', [bob, home], [home]), kept('N', [bob])]).agreed).toBe(true);
    // To choose the first one again is asked about as well.
    expect(plan(key('O', bob, home), [kept('O', [bob, home], []), kept('N', [bob, home])], bob)).toMatchObject({ used: [bob, home], known: true, agreed: false });
    // Each address of a person with two old ones, one after the other.
    const two = [kept('A', [bob]), kept('B', [home])];
    expect(plan(key('N', bob, home), two)).toMatchObject({ addresses: [bob, home], used: [bob], others: [two[0]], left: [home] });
    expect(plan(key('N', bob, home), [kept('A', [bob], []), two[1], kept('N', [bob, home], [bob])], home)).toMatchObject({ used: [home, bob], others: [two[1]], left: [] });
  });

  test('somebody else’s key does not take an address along', () => {
    // Bob's key is there first.
    expect(plan(key('M', mallory, bob), [kept('B', [bob])])).toMatchObject({ used: [mallory], others: [], left: [bob] });
    // Mallory's is: it is not for Bob any more once Bob's own is kept.
    const hers = kept('M', [mallory, bob]);
    expect(plan(key('B', bob), [hers])).toMatchObject({ used: [bob], others: [hers] });
    // One that is not in use any more is shown as well, after the one that is.
    const unused = kept('U', [bob], []);
    expect(plan(key('B', bob), [unused, hers]).others).toEqual([hers, unused]);
    expect(plan(key('B', bob), [unused])).toMatchObject({ others: [unused], agreed: false });
    // It changed hands, or so it says.
    expect(plan(key('M', bob), [kept('M', [mallory]), kept('B', [bob])])).toMatchObject({ addresses: [bob], was: mallory, others: [kept('B', [bob])] });
    expect(plan(key('M', bob), [kept('M', [mallory])]).was).toBe(mallory);
  });

  test('of any keys at all, nothing is taken from another key without asking, and the last one agreed to is used', () => {
    let state = 11;
    const random = (below: number) => { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return Math.floor((state / 2 ** 32) * below); };
    const everybody = [bob, home, mallory, 'al@y.test'];
    const some = (of = everybody) => of.filter(() => random(2));
    for (let round = 0; round < 3000; round += 1) {
      let all: Kept[] = [];
      const givenBy = new Map(['A', 'B', 'C'].map((id) => [id, some()]));
      for (let step = 0; step < 8; step += 1) {
        const id = ['A', 'B', 'C'][random(3)];
        if (!random(6)) givenBy.set(id, some());
        const emails = givenBy.get(id)!;
        if (!emails.length) continue;
        const { addresses, used, main, others, left, agreed } = plan(key(id, ...emails), all, random(2) ? emails[random(emails.length)] : undefined);
        const holder = (address: string) => all.find((one) => one.used.includes(address))?.id ?? id;
        const asked = others.map((one) => one.id);
        const right = used.includes(main) && [...addresses].sort().join() === [...emails].sort().join() && [...used, ...left].sort().join() === [...emails].sort().join()
          && used.every((one) => holder(one) === id || asked.includes(holder(one)))
          && left.every((one) => all.some((it) => it.id !== id && it.addresses.includes(one)) && !all.some((it) => it.id === id && it.used.includes(one)))
          && used.every((one) => holder(one) === id || all.some((it) => it.used.includes(one)))
          && (!agreed || used.every((one) => holder(one) === id && all.some((it) => it.id === id)));
        if (!right) throw new Error(JSON.stringify({ id, emails, all, addresses, used, main, others, left, agreed }));
        // As the server stores it.
        all = [...all.filter((one) => one.id !== id).map((one) => ({ ...one, used: one.used.filter((address) => !used.includes(address)) })), kept(id, addresses, used)];
      }
    }
  }, 60_000);
});

describe('when the key in use is removed', () => {
  const [bobs, hers] = [kept('B', [bob], []), kept('M', [mallory, bob], [mallory])];

  test('those that are left are still others for the address', () => {
    expect(plan(key('N', bob), [bobs])).toMatchObject({ others: [bobs], agreed: false });
    // Also when an old entry says less than the certificate in it.
    expect(plan(key('N', home), [{ ...bobs, gives: [bob, home] }], home).others).toHaveLength(1);
    // And it is not taken along with somebody else's address.
    expect(plan(key('M', mallory, bob), [bobs])).toMatchObject({ used: [mallory], left: [bob] });
    expect(plan(key('N', bob, home), [kept('O', [bob, home], [])])).toMatchObject({ used: [bob, home], left: [] });
  });

  test('it is said for which addresses there is one to choose', () => {
    expect(undecided([bobs, hers, kept('H', [home])])).toEqual([{ kind: 'smime', address: bob, keys: [bobs, hers] }]);
    expect(undecided([{ ...bobs, used: [bob] }, hers])).toEqual([]);
    expect(undecided([bobs, { ...kept('P', [bob]), kind: 'pgp' }])).toHaveLength(1);
  });

  test('a change in another window is seen for the recipients it is about', () => {
    const [was, is] = [[kept('M', [bob]), kept('H', [home])], [kept('M', [bob], []), kept('B', [bob]), kept('H', [home])]];
    expect(changed('smime', ['Bob@Contoso.test', bob, home], was, is)).toEqual([{ address: bob, before: was[0], now: is[1] }]);
    for (const [kind, to, before, now] of [['smime', home, was, is], ['pgp', bob, was, is], ['smime', bob, was, was], ['smime', bob, [], is], ['smime', bob, was, [is[0]]]] as const) expect(changed(kind, [to], [...before], [...now])).toEqual([]);
  });
});

describe('the question', () => {
  const details = (id: string, over: Partial<Details> = {}): Details => ({ id: id.repeat(64), kind: 'smime', label: 'Bob Smith', emails: [bob], from: 1_700_000_000, expires: 1_800_000_000, issuer: 'Some CA', problem: null, data: '', ...over });
  const ask = (one: Details, all: Kept[], known: Details[] = [], sender?: string) => {
    const asked = question(one, plan(one, all, sender), known);
    return { ...asked, body: renderToStaticMarkup(asked.body) };
  };

  test('is short for the first one', () => {
    const asked = ask(details('A'), []);
    expect(asked).toMatchObject({ careful: true, title: `Keep this certificate for ${bob}?`, confirm: `Keep this certificate for ${bob}` });
    for (const part of [`<dd>${bob}</dd>`, 'Some CA (not checked)', 'AAAA AAAA', 'Ask them another way']) expect(asked.body).toContain(part);
    expect(asked.body).not.toContain('Valid until');
    expect(ask(details('A', { emails: [bob, home] }), []).body).toContain(`2 addresses: ${bob}, ${home}`);
  });

  test('says which one is used from now on, and what tells it from the other', () => {
    const asked = ask(details('A', { label: '<b>x' }), [kept('B', [bob])], [details('B', { issuer: '<i>Other</i>', expires: 1_000_000_000 })]);
    expect(asked).toMatchObject({ careful: true, title: `Another certificate for ${bob}?`, confirm: `Keep this certificate for ${bob}` });
    for (const part of ['may simply have renewed it', `From now on this one is used for ${bob}`, 'The one you have stays under Encryption', 'Ask them another way', 'Some CA (not checked)', '&lt;i&gt;Other&lt;/i&gt; (not checked)', ' (expired)', 'BBBB BBBB', `The certificate you have: not used for ${bob} from now on`]) expect(asked.body).toContain(part);
    expect(asked.body).toMatch(/This certificate: used from now on<\/h3>.*AAAA AAAA.*The certificate you have/);
    // Chosen again later.
    const again = ask(details('B'), [kept('B'.repeat(64), [bob], []), kept('A', [bob])], [details('A')], bob);
    expect(again).toMatchObject({ title: `Use this certificate for ${bob}?`, confirm: `Use this certificate for ${bob}` });
    expect(again.body).not.toContain('renewed');
  });

  test('says what it cannot be used for', () => {
    expect(ask(details('A', { problem: 'cannot be used to encrypt' }), []).body).toContain(`It cannot be used to encrypt: it is good for checking signatures only. Mail to ${bob} cannot be encrypted until you have another certificate of theirs.`);
    expect(ask(details('A', { problem: 'has expired' }), []).body).toContain('It has expired. Mail to');
    expect(ask(details('M', { emails: [mallory, bob] }), [kept('B', [bob])]).body).toContain(`You have another certificate for ${bob}: this one is not used there.`);
  });

  test('of a key that now has another address', () => {
    const asked = ask(details('M', { kind: 'pgp', issuer: undefined, expires: null }), [{ id: 'M'.repeat(64), kind: 'pgp', addresses: [mallory], used: [mallory] }]);
    for (const part of [mallory, 'No end']) expect(asked.body).toContain(part);
    expect(asked).toMatchObject({ title: `Is this key now for ${bob}?`, confirm: `Keep this key for ${bob}` });
  });
});

test('mail is encrypted with the key that is used for the address and with no other, or it is said why it cannot', async () => {
  const openpgp = await import('openpgp');
  const day = 86_400_000;
  const make = async (age: number, options: object = {}) => {
    const { privateKey } = await openpgp.generateKey({ userIDs: [{ email: bob }], date: new Date(Date.now() - age * day), format: 'object', ...options });
    return privateKey;
  };
  const entry = (one: Awaited<ReturnType<typeof make>>) => ({ id: one.getFingerprint(), kind: 'pgp' as const, addresses: [bob], used: [bob], data: one.toPublic().armor() });
  const old = await make(20);
  const recent = await make(10);
  const expired = entry(await make(5, { keyExpirationTime: 86400 }));
  const revoked = entry(await (await make(4)).revoke());
  const signing = entry(await make(3, { subkeys: [{ sign: true }] }));
  const unused = { ...entry(recent), used: [] };
  // Not the one that was made last, or that says so.
  for (const all of [[entry(old), unused], [unused, entry(old)], [entry(old), { ...entry(old), kind: 'smime' as const, data: 'nothing' }]]) expect(await keyFor('pgp', bob.toUpperCase(), all)).toBe(entry(old).data);
  for (const [one, why] of [[expired, 'has expired'], [revoked, 'has been revoked'], [signing, 'cannot be used to encrypt'], [{ ...signing, data: 'nothing' }, 'cannot be read']] as const) {
    await expect(keyFor('pgp', bob, [one, unused])).rejects.toThrow(`The OpenPGP key for ${bob} ${why}: ask them for a new one.`);
  }
  await expect(keyFor('pgp', bob, [unused])).rejects.toThrow(`None of the OpenPGP keys you have for ${bob} is in use: choose one under Encryption.`);
  await expect(keyFor('smime', bob, [entry(old)])).rejects.toThrow(`You have no S/MIME certificate for ${bob}`);
});
