import { expect, test } from 'bun:test';
import { Kept } from './kept';

function store() {
  const items = new Map<string, string>();
  return { items, getItem: (name: string) => items.get(name) ?? null, setItem: (name: string, value: string) => { items.set(name, value); }, removeItem: (name: string) => { items.delete(name); } };
}

test('a key says nothing, stays the same, and survives a reload', () => {
  const tab = store();
  const kept = new Kept(tab);
  const key = kept.key('jo@example.com');
  expect(key).toMatch(/^[0-9a-z]{18}$/);
  expect(kept.key('jo@example.com')).toBe(key);
  expect(kept.key('other')).not.toBe(key);
  expect(new Kept(tab).value(key)).toBe('jo@example.com');
  expect(kept.value('nonsense')).toBeUndefined();
});

test('nothing is left after signing out, nor for another account', () => {
  const tab = store();
  const kept = new Kept(tab);
  expect(kept.belongTo('alice@example.com')).toBe(false);
  const key = kept.key('secret');
  // The session ended by itself, and the same person is back.
  expect(new Kept(tab).belongTo('alice@example.com')).toBe(false);
  const next = new Kept(tab);
  expect(next.belongTo('bob@example.com')).toBe(true);
  expect(next.value(key)).toBeUndefined();
  expect([...tab.items.values()].join()).not.toContain('secret');
  next.key('more');
  next.forget();
  expect(tab.items.size).toBe(0);
});

test('the oldest go first, and what is stored may be anything', () => {
  const kept = new Kept(store());
  const first = kept.key('0');
  for (let i = 1; i <= 200; i += 1) kept.key(String(i));
  expect(kept.value(first)).toBeUndefined();
  for (const text of ['', '{', '7', '{"account":1}', '{"account":"a","items":[1,["x"],["k",5],["k","v"]]}']) {
    const tab = store();
    tab.setItem('rmail-webmail-kept', text);
    expect(() => new Kept(tab).value('k')).not.toThrow();
  }
  expect(new Kept(null).key('works without storage')).toHaveLength(18);
});
