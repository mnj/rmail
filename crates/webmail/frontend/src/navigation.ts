// Back, Forward and links. The address bar holds the route (routes.ts); this
// keeps it, the browser's history and what is on screen together.
//
// Two things need more than pushState. Dialogs, menus and, on a phone, the
// message being written are "layers": opening one adds a history entry at the
// same address, so that Back closes it instead of leaving what is behind it.
// And a view with changes that are not saved asks before it is left, however
// it is left.
import { useSyncExternalStore } from 'react';
import { INBOX, Route, formatRoute, parseRoute, sameRoute } from './routes';

/** The parts of the browser this uses, so that tests can stand in for it. */
export type Host = {
  hash: () => string;
  state: () => unknown;
  push: (state: Entry, url: string) => void;
  replace: (state: Entry, url: string) => void;
  /** Moves in the history; a `popped` follows later. */
  go: (delta: number) => void;
};
/** `under` of a layer's entry: where the address below it, and below others it is on top of, is. */
type Entry = { at: number; layer?: number; under?: number };
type Layer = { at: number; close: () => void };

const entryOf = (state: unknown): Entry | null =>
  (typeof state === 'object' && state !== null && typeof (state as Entry).at === 'number' ? (state as Entry) : null);

export class Navigation {
  route: Route;
  private entry: Entry;
  private layers = new Map<number, Layer>();
  private nextLayer: number;
  private listeners = new Set<() => void>();
  /** Addresses that were replaced while a layer was on top: only the entry on screen can be changed, the others when they are returned to. */
  private stale = new Map<number, { was: string; now: Route }>();
  private leaving: (() => Promise<boolean>) | null = null;
  /** To do once a move of its own has arrived as a `popped`. */
  private returned: (() => void) | null = null;

  constructor(private host: Host) {
    this.route = parseRoute(host.hash());
    // After a reload the entry may be one of a dialog that is not open any more.
    const { at = 0, layer, under } = entryOf(host.state()) ?? {};
    this.entry = { at, ...(layer ? { layer: -1, under } : {}) };
    // Layers of before the reload are still in the history: never the same number again.
    this.nextLayer = Date.now();
    host.replace(this.entry, formatRoute(this.route));
  }

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  /**
   * Show `next`. `replace` when it takes the place of what is shown, so that
   * Back does not return to that; what is open on top of it stays open.
   */
  go(next: Route, { replace = false } = {}): void {
    if (sameRoute(next, this.route)) return;
    if (this.leaving) {
      this.leaving().then((ok) => { if (ok) { this.leaving = null; this.go(next, { replace }); } });
      return;
    }
    // Going somewhere from a dialog leaves the dialog: its entry makes way.
    const over = this.entry.layer !== undefined;
    if (over && replace) {
      const was = formatRoute(this.route);
      for (let at = this.entry.under ?? this.entry.at; at < this.entry.at; at += 1) this.stale.set(at, { was: this.stale.get(at)?.was ?? was, now: next });
    } else {
      if (over) {
        const layer = this.layers.get(this.entry.layer!);
        if (layer) layer.at = -1;
      }
      this.entry = { at: this.entry.at + (replace || over ? 0 : 1) };
    }
    this.enter(replace || over, next);
    this.show(next);
  }

  /** Write the entry on screen into the history. A new one ends what lay ahead. */
  private enter(replace: boolean, route: Route): void {
    if (!replace) for (const at of [...this.stale.keys()]) if (at >= this.entry.at) this.stale.delete(at);
    this.host[replace ? 'replace' : 'push'](this.entry, formatRoute(route));
  }

  /** Something is open on top; Back calls `close`. Returns what to call when it is closed in another way. */
  open(close: () => void): () => void {
    const layer = (this.nextLayer += 1);
    const over = this.entry.layer !== undefined && !this.layers.has(this.entry.layer);
    const under = this.entry.layer === undefined ? this.entry.at : this.entry.under;
    this.entry = { at: this.entry.at + (over ? 0 : 1), layer, under };
    this.enter(over, this.route);
    this.layers.set(layer, { at: this.entry.at, close });
    return () => { this.layers.delete(layer); };
  }

  /** Ask before leaving what is shown, until the returned function is called. */
  hold(ask: () => Promise<boolean>): () => void {
    this.leaving = ask;
    return () => { if (this.leaving === ask) this.leaving = null; };
  }

  /** What was held for has been saved or thrown away: nothing to ask any more, already before the view has noticed. */
  settled(): void {
    this.leaving = null;
  }

  /** Whether what is shown can go, asking if it wants to be asked. For leaving other than to another route. */
  async mayLeave(): Promise<boolean> {
    if (this.leaving && !(await this.leaving())) return false;
    this.leaving = null;
    return true;
  }

  /** The browser moved in its history, or the address was edited by hand. */
  popped(): void {
    const entry = entryOf(this.host.state());
    const stale = entry && this.stale.get(entry.at);
    if (stale) {
      this.stale.delete(entry.at);
      if (stale.was === this.host.hash()) this.host.replace(entry, formatRoute(stale.now));
    }
    const next = parseRoute(this.host.hash());
    if (this.returned) {
      const { returned } = this;
      this.returned = null;
      if (entry) this.entry = entry;
      returned();
      return;
    }
    const before = this.entry;
    if (!entry) {
      // Typed into the address bar: a new entry, not one of ours yet.
      if (this.leaving && !sameRoute(next, this.route)) return this.askFirst(next, before.at + 1);
      this.entry = { at: before.at + 1 };
      this.host.replace(this.entry, formatRoute(next));
      if (!sameRoute(next, this.route)) this.show(next);
      return;
    }
    const step = entry.at - before.at;
    if (this.leaving && !sameRoute(next, this.route)) return this.askFirst(next, entry.at);
    this.entry = entry;
    const closed = step < 0 ? [...this.layers].filter(([, layer]) => layer.at > entry.at).reverse() : [];
    for (const [id, layer] of closed) {
      this.layers.delete(id);
      layer.close();
    }
    if (!sameRoute(next, this.route)) {
      this.show(next);
    } else if (!closed.length && step !== 0) {
      // An entry that looks like the one before it (a dialog closed with its
      // own button, a message that was deleted): on to the next, so that a
      // press of Back always does something.
      this.host.go(Math.sign(step));
    }
  }

  /**
   * Take everything that was shown out of the history: the next to use this
   * tab has no business with it. Entries of before the page was opened anew
   * (by its address, or by signing in elsewhere) are out of reach.
   */
  forget(): void {
    this.leaving = null;
    this.layers.clear();
    this.stale.clear();
    // On screen at once; the history follows. (Not compared: writing the old
    // address out would keep what it stands for once more.)
    this.show(INBOX);
    const start = () => {
      this.entry = { at: 0 };
      this.enter(true, INBOX);
      // What lay ahead goes when something new is added.
      this.entry = { at: 1 };
      this.enter(false, INBOX);
    };
    if (this.entry.at === 0) return start();
    this.returned = start;
    this.host.go(-this.entry.at);
  }

  /** Back to where it was, and only then ask: the question is a layer in the history itself. */
  private askFirst(next: Route, at: number): void {
    const ask = this.leaving!;
    this.returned = () => ask().then((ok) => {
      if (!ok) return;
      this.leaving = null;
      // What lay ahead is gone from the history once a layer has been added.
      if (at < this.entry.at) this.host.go(at - this.entry.at);
      else this.go(next);
    });
    this.host.go(this.entry.at - at);
  }

  private show(next: Route): void {
    this.route = next;
    this.listeners.forEach((listener) => listener());
  }
}

let navigation: Navigation | null = null;

/** The browser's one. Made when first needed, so that tests can import this file. */
export function nav(): Navigation {
  if (!navigation) {
    const made = new Navigation({
      hash: () => window.location.hash,
      state: () => window.history.state,
      push: (state, url) => window.history.pushState(state, '', url),
      replace: (state, url) => window.history.replaceState(state, '', url),
      go: (delta) => window.history.go(delta),
    });
    navigation = made;
    window.addEventListener('popstate', () => made.popped());
  }
  return navigation;
}

export const useRoute = (): Route => useSyncExternalStore(nav().subscribe, () => nav().route);
