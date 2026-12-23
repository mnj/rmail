// What an address refers to without saying it. Addresses stay in the
// browser's history and in bookmarks after the user has signed out, so what
// was searched for and which contact was looked at are a random key there;
// what it stands for is kept in this tab, for one account, until sign-out.

/** The parts of `sessionStorage` this uses, so that tests can stand in for it. */
type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
const NAME = 'rmail-webmail-kept';
/** More places than anybody goes back through; the oldest go first. */
const MOST = 200;

export class Kept {
  private account = '';
  private values = new Map<string, string>();
  private keys = new Map<string, string>();

  constructor(private store: Store | null) {
    try {
      const read = JSON.parse(store?.getItem(NAME) ?? 'null') as { account: string; items: [string, string][] } | null;
      if (typeof read?.account !== 'string') return;
      const items = new Map(read.items);
      if (![...items].flat().every((part) => typeof part === 'string')) return;
      this.account = read.account;
      this.values = items;
      this.keys = new Map([...items].map(([key, value]) => [value, key]));
    } catch { /* not there, or not ours: start empty */ }
  }

  /** The key for `value`: always the same one, and one that says nothing about it. */
  key(value: string): string {
    const known = this.keys.get(value);
    if (known) return known;
    const key = Array.from(crypto.getRandomValues(new Uint8Array(9)), (byte) => byte.toString(36).padStart(2, '0')).join('');
    if (this.values.size >= MOST) {
      const [oldest, was] = this.values.entries().next().value!;
      this.values.delete(oldest);
      this.keys.delete(was);
    }
    this.values.set(key, value);
    this.keys.set(value, key);
    this.write();
    return key;
  }

  /** What `key` stands for, if that is known here. */
  value(key: string): string | undefined {
    return this.values.get(key);
  }

  /** `account` is signed in: what was kept for another is dropped. Whether there was another. */
  belongTo(account: string): boolean {
    const other = this.account !== '' && this.account !== account;
    if (other) this.clear();
    this.account = account;
    this.write();
    return other;
  }

  forget(): void {
    this.account = '';
    this.clear();
    try { this.store?.removeItem(NAME); } catch { /* storage unavailable */ }
  }

  private clear(): void {
    this.values.clear();
    this.keys.clear();
  }

  private write(): void {
    try { this.store?.setItem(NAME, JSON.stringify({ account: this.account, items: [...this.values] })); } catch { /* storage unavailable or full: known until the page is reloaded */ }
  }
}

function tabStorage(): Store | null {
  try { return typeof window === 'undefined' ? null : window.sessionStorage; } catch { return null; }
}

/** This tab's. */
export const kept = new Kept(tabStorage());
