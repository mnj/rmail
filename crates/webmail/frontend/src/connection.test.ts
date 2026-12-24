import { beforeEach, expect, test } from 'bun:test';

// The module listens to the window it is loaded in.
const timers: { run: () => void; delay: number }[] = [];
Object.assign(globalThis, {
  window: {
    addEventListener: () => {},
    clearTimeout: () => {},
    setTimeout: (run: () => void, delay: number) => timers.push({ run, delay }),
  },
});
const { busy, isBusy, isGatewayError } = await import('./connection');

beforeEach(() => { timers.length = 0; });

test('a busy mailbox is not a server that is away', () => {
  const ours = new Response('The mailbox is busy.', { status: 503, headers: { 'Retry-After': '5' } });
  expect(isBusy(ours)).toBe(true);
  expect(isGatewayError(ours)).toBe(false);
  const proxy = new Response('<h1>Service Unavailable</h1>', { status: 503 });
  expect(isBusy(proxy)).toBe(false);
  expect(isGatewayError(proxy)).toBe(true);
  expect(isGatewayError(new Response('', { status: 502 }))).toBe(true);
  expect(isGatewayError(new Response('', { status: 500 }))).toBe(false);
});

test('what was busy is asked for again, once for all of it and less often as it lasts', () => {
  const delays: number[] = [];
  for (let turn = 0; turn < 6; turn += 1) {
    busy();
    busy();
    expect(timers.length).toBe(1);
    const { run, delay } = timers.pop()!;
    delays.push(delay);
    run();
  }
  expect(delays).toEqual([5000, 10000, 20000, 30000, 30000, 30000]);
});
