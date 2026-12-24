// How long work takes, on a machine that can have much else to do: the time
// the processor spent on it and not that of the clock, and the least of
// several tries, as others can only make it longer. The time limits of the
// tests themselves are for what hangs.

/** Less than this nobody notices, and it is too little to compare. */
const NOTHING = 20;
const TRIES = 6;

/** The processor's milliseconds for some work. */
async function cost(work: () => unknown): Promise<number> {
  const before = process.cpuUsage();
  await work();
  const { user, system } = process.cpuUsage(before);
  return (user + system) / 1000;
}

/**
 * Fails when work grows faster than its input. It is done for a small part of
 * `size`, then for four times as much, and so on up to all of it: that may take
 * four times as long, and some more. With the square it would be sixteen times,
 * which shows at a small size already, before it takes minutes.
 *
 * Work can also become slower once, where a pattern needs more room than its
 * compiled form has. From there on it goes by the size again, so what is
 * steep has to be so for twice as much as well.
 */
export async function growsWithSize(size: number, work: (size: number) => unknown, what = 'this'): Promise<void> {
  let before = 0;
  for (const part of [1024, 256, 64, 16, 4, 1]) {
    const now = Math.ceil(size / part);
    const steep = before ? await compare(work, before, now, 8) : null;
    const still = steep && await compare(work, now, 2 * now, 3);
    if (still) throw new Error(`${what} takes ${steep}, and ${still}`);
    before = now;
  }
}

/** What work takes for `less` and for `more`, when the second is `most` times the first in every one of the tries. */
async function compare(work: (size: number) => unknown, less: number, more: number, most: number): Promise<string | null> {
  let [first, second] = [Infinity, Infinity];
  for (let tried = 1; tried <= TRIES; tried += 1) {
    second = Math.min(second, await cost(() => work(more)));
    if (second < NOTHING) return null;
    first = Math.min(first, await cost(() => work(less)));
    // Not by the first tries: the smaller one can have been unlucky.
    if (tried >= 3 && second < most * first) return null;
  }
  return `${first.toFixed(1)} ms for ${less} and ${second.toFixed(1)} ms for ${more}`;
}

/** What some work gives, which may take `most` milliseconds: for input that is small, but could be the wrong one. */
export function soon<T>(most: number, work: () => T, what: () => string): T {
  let least = Infinity;
  for (let tried = 1; ; tried += 1) {
    const before = process.cpuUsage();
    const result = work();
    const { user, system } = process.cpuUsage(before);
    least = Math.min(least, (user + system) / 1000);
    if (least <= most) return result;
    if (tried === TRIES) throw new Error(`${Math.round(least)} ms: ${what()}`);
  }
}
