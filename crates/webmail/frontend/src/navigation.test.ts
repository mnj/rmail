import { expect, test } from 'bun:test';
import { Host, Navigation } from './navigation';
import { INBOX, MailRoute, Route, formatRoute } from './routes';

/** A browser's history: entries, and moves that arrive later as a `popped`. */
class Browser implements Host {
  entries: { state: unknown; url: string }[] = [{ state: null, url: '' }];
  index = 0;
  left = false;
  nav!: Navigation;
  hash = () => this.entries[this.index].url;
  state = () => this.entries[this.index].state;
  push = (state: unknown, url: string) => {
    this.entries = [...this.entries.slice(0, this.index + 1), { state, url }];
    this.index += 1;
  };
  replace = (state: unknown, url: string) => { this.entries[this.index] = { state, url }; };
  private queue: number[] = [];
  go = (delta: number) => { this.queue.push(delta); };
  /** The user moves `delta` entries; everything that follows from it happens. */
  async move(delta: number) {
    this.queue.push(delta);
    await this.settle();
  }
  async settle() {
    for (let i = 0; i < 20; i += 1) {
      const delta = this.queue.shift();
      if (delta !== undefined) {
        const to = this.index + delta;
        if (to < 0) this.left = true;
        else if (to < this.entries.length) {
          this.index = to;
          this.nav.popped();
        }
      }
      await Promise.resolve();
    }
  }
  /** Reload: the page starts over with the same history. */
  start() {
    this.nav = new Navigation(this);
    return this.nav;
  }
}

function browser() {
  const it = new Browser();
  return { it, nav: it.start() };
}
const message = (uid: number): MailRoute => ({ ...INBOX, message: { uid, uidvalidity: 1 } });
const archive: MailRoute = { ...INBOX, folder: 'Archive' };
const tasks: Route = { view: 'tasks' };

test('back and forward go through what was shown', async () => {
  const { it, nav } = browser();
  const seen: string[] = [];
  nav.subscribe(() => seen.push(formatRoute(nav.route)));
  nav.go(archive);
  nav.go(message(1));
  nav.go(message(1));
  await it.move(-1);
  expect(nav.route).toEqual(archive);
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
  await it.move(2);
  expect(nav.route).toEqual(message(1));
  expect(seen).toHaveLength(5);
});

test('what was replaced is not returned to', async () => {
  const { it, nav } = browser();
  nav.go(message(1));
  nav.go(message(2), { replace: true });
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
});

test('one press of Back does something after a message closed with its own button', async () => {
  const { it, nav } = browser();
  nav.go(archive);
  nav.go({ ...archive, message: { uid: 5, uidvalidity: 1 } });
  nav.go(archive, { replace: true });
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
  expect(it.index).toBe(0);
  await it.move(-1);
  expect(it.left).toBe(true);
});

test('back closes the dialog on top, and only that', async () => {
  const { it, nav } = browser();
  nav.go(tasks);
  const closed: string[] = [];
  nav.open(() => closed.push('dialog'));
  nav.open(() => closed.push('menu'));
  await it.move(-1);
  expect(closed).toEqual(['menu']);
  expect(nav.route).toEqual(tasks);
  await it.move(-1);
  expect(closed).toEqual(['menu', 'dialog']);
  expect(nav.route).toEqual(tasks);
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
});

test('a dialog closed with its own button leaves no dead press of Back', async () => {
  const { it, nav } = browser();
  nav.go(tasks);
  nav.open(() => { throw new Error('closed already'); })();
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
  // One dialog after another uses the same entry.
  nav.go(archive);
  for (let i = 0; i < 3; i += 1) nav.open(() => undefined)();
  expect(it.entries).toHaveLength(3);
});

test('going somewhere from a dialog takes its place', async () => {
  const { it, nav } = browser();
  const close = nav.open(() => { throw new Error('gone already'); });
  nav.go(archive);
  close();
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
  expect(it.index).toBe(0);
});

test('entries of dialogs from before a reload are passed over', async () => {
  const { it, nav } = browser();
  nav.go(tasks);
  nav.open(() => undefined);
  const after = it.start();
  expect(after.route).toEqual(tasks);
  await it.move(-1);
  expect(after.route).toEqual(INBOX);
});

test('unsaved changes: staying keeps the place in the history, leaving goes on', async () => {
  const { it, nav } = browser();
  nav.go(tasks);
  nav.go({ view: 'notes' });
  let answer = false;
  let asked = 0;
  // The question is a dialog, so an entry of its own.
  nav.hold(async () => { asked += 1; nav.open(() => undefined)(); return answer; });
  await it.move(-1);
  expect(nav.route).toEqual({ view: 'notes' });
  nav.go(archive);
  await it.settle();
  expect(nav.route).toEqual({ view: 'notes' });
  answer = true;
  await it.move(-1);
  expect(nav.route).toEqual(tasks);
  expect(asked).toBe(3);
  await it.move(-1);
  expect(asked).toBe(3);
});

test('unsaved changes: leaving forwards, and to an address typed by hand', async () => {
  const { it, nav } = browser();
  nav.go({ view: 'notes' });
  nav.go(tasks);
  await it.move(-1);
  nav.hold(async () => { nav.open(() => undefined)(); return true; });
  await it.move(1);
  expect(nav.route).toEqual(tasks);
  await it.move(-1);
  expect(nav.route).toEqual({ view: 'notes' });
  nav.hold(async () => { nav.open(() => undefined)(); return true; });
  it.push(null, '#/mail/Archive');
  nav.popped();
  await it.settle();
  expect(nav.route).toEqual(archive);
  await it.move(-1);
  expect(nav.route).toEqual({ view: 'notes' });
});

test('an address typed by hand is gone to, and back from', async () => {
  const { it, nav } = browser();
  it.push(null, '#/mail/Archive');
  nav.popped();
  expect(nav.route).toEqual(archive);
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
});

test('nothing is asked once the changes are saved', async () => {
  const { it, nav } = browser();
  let asked = 0;
  nav.hold(async () => { asked += 1; return false; });
  nav.settled();
  nav.go(tasks);
  await it.settle();
  expect(nav.route).toEqual(tasks);
  expect(asked).toBe(0);
});

test('signing out asks too, and only until the answer is to leave', async () => {
  const { nav } = browser();
  let answer = false;
  let asked = 0;
  nav.hold(async () => { asked += 1; return answer; });
  expect(await nav.mayLeave()).toBe(false);
  answer = true;
  expect(await nav.mayLeave()).toBe(true);
  expect(await nav.mayLeave()).toBe(true);
  expect(asked).toBe(2);
});

test('what is replaced under something open is not returned to, and that stays open', async () => {
  const { it, nav } = browser();
  nav.go(archive);
  nav.go(message(1));
  const closed: string[] = [];
  nav.open(() => closed.push('writing'));
  nav.open(() => closed.push('menu'));
  // The draft being written was saved: the message behind the window is gone.
  nav.go(INBOX, { replace: true });
  expect(closed).toEqual([]);
  expect(it.entries).toHaveLength(5);
  await it.move(-1);
  expect(closed).toEqual(['menu']);
  expect(it.hash()).toBe(formatRoute(INBOX));
  await it.move(-1);
  expect(closed).toEqual(['menu', 'writing']);
  expect(it.hash()).toBe(formatRoute(INBOX));
  expect(nav.route).toEqual(INBOX);
  await it.move(-1);
  expect(nav.route).toEqual(archive);
  // Forward again: not the message that was replaced.
  await it.move(1);
  expect(nav.route).toEqual(INBOX);
});

test('one message after another behind a closed menu is still one step of Back', async () => {
  const { it, nav } = browser();
  nav.go(message(1));
  nav.open(() => undefined)();
  nav.go(message(2), { replace: true });
  nav.go(message(3), { replace: true });
  await it.move(-1);
  expect(nav.route).toEqual(INBOX);
  expect(it.index).toBe(0);
});

test('an entry that takes the place of a replaced one is itself', async () => {
  const { it, nav } = browser();
  nav.go(message(1));
  nav.open(() => undefined);
  nav.go(message(2), { replace: true });
  await it.move(-2);
  nav.go(message(1));
  nav.go(archive);
  await it.move(-1);
  expect(nav.route).toEqual(message(1));
});

test('after signing out nothing that was shown is in the history', async () => {
  const { it, nav } = browser();
  nav.go({ ...INBOX, folder: 'Divorce' });
  nav.go(message(1));
  nav.open(() => { throw new Error('nobody is there'); });
  await it.move(0);
  nav.go(tasks);
  await it.move(-1);
  nav.forget();
  await it.settle();
  expect(nav.route).toEqual(INBOX);
  expect([...new Set(it.entries.map((entry) => entry.url))]).toEqual([formatRoute(INBOX)]);
  await it.move(-1);
  expect(it.left).toBe(true);
});
