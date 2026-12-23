// Whether the server can be reached. Any request that gets no answer reports
// it; from then on this asks until there is one, and the views catch up.
import { useSyncExternalStore } from 'react';

const RETRY_SECONDS = [2, 5, 10, 20, 30];

/** How long to wait after so many failures in a row. */
export const retryDelay = (failures: number) => RETRY_SECONDS[Math.min(failures, RETRY_SECONDS.length) - 1] * 1000;

let offline = false;
let attempts = 0;
let timer: number | undefined;
const listeners = new Set<() => void>();

function set(next: boolean) {
  if (offline === next) return;
  offline = next;
  listeners.forEach((listener) => listener());
}

/** Any answer from the server itself counts, signed in or not; a proxy answers 502 to 504 for a server that is down. */
async function probe() {
  window.clearTimeout(timer);
  timer = undefined;
  try {
    const response = await fetch('/api/session', { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(15000) });
    if (!isGatewayError(response)) {
      reached();
      return;
    }
  } catch { /* still away */ }
  set(true);
  if (timer === undefined) timer = window.setTimeout(probe, retryDelay(++attempts));
}

/** The server is there, but something else is using the mailbox. A proxy does not say when to come back. */
export const isBusy = (response: Response) => response.status === 503 && response.headers.has('Retry-After');
export const isGatewayError = (response: Response) => response.status >= 502 && response.status <= 504 && !isBusy(response);

let turn = 0;
let busyTurns = 0;
let lastTurn = 0;
let nextTurn: number | undefined;
const waiting = new Set<() => void>();

/** Something could not be read because the mailbox was busy: have it asked for again, less often the longer that lasts. */
export function busy() {
  if (nextTurn !== undefined) return;
  busyTurns = Date.now() - lastTurn > 60_000 ? 1 : busyTurns + 1;
  nextTurn = window.setTimeout(() => {
    nextTurn = undefined;
    lastTurn = Date.now();
    turn += 1;
    waiting.forEach((listener) => listener());
  }, retryDelay(busyTurns + 1));
}

/** Changes when what was busy is worth asking for again. */
export function useBusyTurn(): number {
  return useSyncExternalStore((listener) => { waiting.add(listener); return () => waiting.delete(listener); }, () => turn);
}

/** A request got an answer. */
export function reached() {
  attempts = 0;
  window.clearTimeout(timer);
  timer = undefined;
  set(false);
}

/** A request got none: say so, and keep trying. */
export function unreachable() {
  if (offline) return;
  set(true);
  probe();
}

/** A gateway error may come from one feature's upstream: ask before saying the server is away. */
export function suspect() {
  if (!offline && timer === undefined) probe();
}

window.addEventListener('offline', unreachable);
window.addEventListener('online', () => { if (offline) probe(); });

export function useOffline(): boolean {
  return useSyncExternalStore((listener) => { listeners.add(listener); return () => listeners.delete(listener); }, () => offline);
}
