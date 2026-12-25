// Which of several requests for the same thing counts, as they can overtake
// each other and some are never answered.

/** What is there: whether the last request for it is done, on its way or failed, and from when it is. */
export type Renewal = { is: 'done' | 'loading' | 'failed'; at: number };

/**
 * The last request says how things are: that it failed is not made good by the
 * answer to an older one, however late that comes. What such an answer brings
 * is taken all the same when it is newer than what is there.
 */
export class Loads {
  private asked = 0;
  private got = 0;
  /** Of the last request, once it has ended. */
  private last: 'waits' | 'done' | 'failed' = 'done';
  /** When what is there was asked for. */
  at = 0;

  ask(): number {
    this.last = 'waits';
    return (this.asked += 1);
  }

  /** Request `id`, made at `at`, was answered: whether that is newer than what is there. */
  answered(id: number, at: number): boolean {
    if (id === this.asked) this.last = 'done';
    if (id < this.got) return false;
    this.got = id;
    this.at = at;
    return true;
  }

  failed(id: number): void {
    if (id === this.asked) this.last = 'failed';
  }

  /** What is there is by the last request, and not older than `age`. */
  isFresh(now: number, age: number): boolean {
    return this.last === 'done' && now - this.at <= age;
  }

  /** The last request is on its way. One before it that is not answered yet is none to wait for. */
  get waits(): boolean {
    return this.last === 'waits';
  }

  /** What to say now. That one is on its way is for whoever waits for it to say. */
  now(before: Renewal): Renewal {
    return { is: this.last === 'waits' ? before.is : this.last, at: this.at };
  }
}
