import { expect, test } from 'bun:test';
import { Loads, type Renewal } from './loads';

const loading: Renewal = { is: 'loading', at: 0 };

test('the last request says how things are', () => {
  const loads = new Loads();
  const first = loads.ask();
  expect(loads.waits).toBe(true);
  expect(loads.now(loading)).toEqual(loading);
  expect(loads.answered(first, 10)).toBe(true);
  expect(loads.now(loading)).toEqual({ is: 'done', at: 10 });
  expect([loads.isFresh(70, 60), loads.isFresh(71, 60)]).toEqual([true, false]);
  loads.failed(loads.ask());
  expect(loads.now(loading)).toEqual({ is: 'failed', at: 10 });
  expect(loads.isFresh(11, 60)).toBe(false);
});

test('while an old request hangs, another one can be made after a failure', () => {
  const loads = new Loads();
  const hangs = loads.ask();
  loads.failed(loads.ask());
  expect(loads.waits).toBe(false);
  const again = loads.ask();
  // That the old one fails in the end changes nothing, and the new one is waited for.
  loads.failed(hangs);
  expect(loads.waits).toBe(true);
  expect(loads.now(loading).is).toBe('loading');
  loads.answered(again, 30);
  expect(loads.now(loading)).toEqual({ is: 'done', at: 30 });
});

test('an old answer does not make a later failure good', () => {
  const loads = new Loads();
  const old = loads.ask();
  loads.failed(loads.ask());
  // It is newer than nothing, and is taken for what it is.
  expect(loads.answered(old, 10)).toBe(true);
  expect(loads.now(loading)).toEqual({ is: 'failed', at: 10 });
  expect(loads.isFresh(11, 60)).toBe(false);
});

test('an answer that was overtaken is left out', () => {
  const loads = new Loads();
  const old = loads.ask();
  loads.answered(loads.ask(), 20);
  expect(loads.answered(old, 10)).toBe(false);
  expect(loads.now(loading)).toEqual({ is: 'done', at: 20 });
  // Nor is it one that failed.
  loads.failed(old);
  expect(loads.now(loading)).toEqual({ is: 'done', at: 20 });
});
