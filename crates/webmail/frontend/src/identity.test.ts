import { expect, test } from 'bun:test';
import { resolveSender, senderNote, senderOf, senderProblem, shortSender } from './identity';
import type { Identity } from './types';

const one = (id: string, name: string, email: string): Identity => ({ id, name, email, text_signature: '', html_signature: '' });
const own = 'ann@x.test';
const [ann, sales, shop, shopToo] = [one('1', 'Ann', own), one('2', 'Sales', 'sales@x.test'), one('3', 'Shop', 'shop@m\u00fcller.test'), one('4', 'Doe, Shop', 'shop@m\u00fcller.test')];
const all = [sales, ann, shop, shopToo];
const of = (from: string, id = '', identities: Identity[] | null = all) => resolveSender({ id, from }, identities, own);

test('a new message is from the usual address, also when that is known later', () => {
  expect(of('').identity).toBe(ann);
  expect(of('', '', [sales]).identity).toBe(sales);
  expect(of('', '', null)).toEqual({ identity: undefined, stranger: '' });
  expect(senderProblem(of('', '', null), null, own)).toBe(null);
});

test('a draft is from the address that it was saved with', () => {
  for (const [from, identity] of [
    ['Sales <sales@x.test>', sales], ['sales@x.test', sales], ['SALES@X.test', sales], ['Another name <sales@x.test>', sales], ['Ann <ann@x.test>', ann],
    ['Shop <shop@xn--mller-kva.test>', shop], ['"Doe, Shop" <shop@xn--mller-kva.test>', shopToo], ['shop@M\u00dcLLER.test', shop],
  ] as const) {
    expect(of(from)).toEqual({ identity, stranger: '' });
    expect(senderProblem(of(from), all, own)).toBe(null);
  }
});

test('an address that is not one of the user is never replaced', () => {
  for (const from of ['Old <old@x.test>', 'old@x.test', 'ann@x.test, sales@x.test', 'Ann <ann@x.test>, Jo <jo@x.test>', 'Ann <ann@y.test>', '"ann@x.test" <old@x.test>', '"ann x"@x.test', 'Ann <ann@[192.0.2.1]>', '"Ann <ann@x.test>" <unknown@sender.invalid>']) {
    expect(of(from)).toEqual({ stranger: from });
    expect(senderProblem(of(from), all, own)).toContain('choose one of your addresses');
    expect(senderNote(of(from).stranger)).toContain(`from ${from}, which is not one of your addresses`);
    expect(of(from, 'gone')).toEqual({ stranger: from });
  }
  // As a header has them, and read back they are the same.
  for (const [from, shown] of [['"Old Name" <old@x.test>', 'Old Name <old@x.test>'], ['"Doe, Old" <old@x.test>', '"Doe, Old" <old@x.test>'], ['<old@x.test>', 'old@x.test']]) {
    expect(of(from)).toEqual({ stranger: shown });
    expect(of(shown)).toEqual({ stranger: shown });
  }
});

test('while the addresses are not known only the own one can send', () => {
  expect(senderProblem(of('Ann <ANN@x.test>', '', null), null, own)).toBe(null);
  expect(senderProblem(of('Sales <sales@x.test>', '', null), null, own)).toContain('could not be loaded');
});

test('what was chosen counts, and is still known when the identity is gone', () => {
  const chosen = senderOf(shopToo);
  expect(chosen).toEqual({ id: '4', from: '"Doe, Shop" <shop@m\u00fcller.test>' });
  expect(resolveSender({ ...chosen, from: 'Old <old@x.test>' }, all, own).identity).toBe(shopToo);
  expect(resolveSender(chosen, [ann, shop], own).identity).toBe(shop);
  expect(resolveSender(chosen, [ann], own)).toEqual({ stranger: chosen.from });
});

test('a long one is shortened, and its address is still seen', () => {
  expect(shortSender('')).toBe('');
  const long = shortSender(`${'Very long name '.repeat(20)} <jo@x.test>`);
  expect(long).toMatch(/^Very long .*… <jo@x\.test>$/);
  expect(long.length).toBeLessThan(60);
  expect(shortSender(`Jo <${'a'.repeat(300)}@x.test>`).length).toBeLessThan(90);
  expect(shortSender(`jo@x.test, ${'Al <al@y.test>, '.repeat(50)}`).length).toBeLessThan(130);
});
