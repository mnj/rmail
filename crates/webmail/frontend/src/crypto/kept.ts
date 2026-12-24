// Which addresses other people's keys and certificates are used for. A key
// can give any address, and there can be several for one, so each address has
// the one key that the user agreed to last: mail to there is encrypted with
// it, and signed mail from there is theirs when it is signed with it. What a
// key says about itself, such as when it was made, decides nothing.

export type KeyKind = 'pgp' | 'smime';
/** The first of `addresses` is the one its owner is known by; `used` are those that it is the key for. */
export type Kept = {
  id: string; kind: KeyKind; addresses: string[]; used: string[];
  /** All that the key itself gives, where that was looked up: it can be more than it was kept for. */
  gives?: string[];
};

/**
 * Whether there is this key for `address`, in use or not. This is what makes
 * a first key for an address the first one: when the one in use is removed,
 * those that are left still say that somebody else's is another one.
 */
export const isFor = ({ addresses, used, gives = [] }: Kept, address: string) => {
  const wanted = address.toLowerCase();
  return [addresses, used, gives].some((all) => all.some((one) => one.toLowerCase() === wanted));
};

/** The addresses that keys were kept for of which none is in use, with those keys. */
export function undecided<T extends Kept>(kept: T[]): { kind: KeyKind; address: string; keys: T[] }[] {
  return (['pgp', 'smime'] as const).flatMap((kind) => {
    const all = kept.filter((one) => one.kind === kind);
    const used = new Set(all.flatMap((one) => one.used));
    return [...new Set(all.flatMap((one) => one.addresses))].filter((one) => one && !used.has(one))
      .map((address) => ({ kind, address, keys: all.filter((one) => one.addresses.includes(address)) }));
  });
}

/** Of `addresses`, those that had one key in use `before` and have another one `now`. */
export function changed<T extends Kept>(kind: KeyKind, addresses: string[], before: T[], now: T[]): { address: string; before: T; now: T }[] {
  const holder = (all: T[], address: string) => all.find((one) => one.kind === kind && one.used.includes(address));
  return [...new Set(addresses.map((one) => one.toLowerCase()))].flatMap((address) => {
    const [was, is] = [holder(before, address), holder(now, address)];
    return was && is && was.id !== is.id ? [{ address, before: was, now: is }] : [];
  });
}

export type Plan = {
  /** What it is about, and what to keep it with and use it for. */
  main: string; addresses: string[]; used: string[];
  /** The others that give `main`, first the one that has been used for it: which is right only its owner can say. */
  others: Kept[];
  /** Kept for `main` already, but not used for it. */
  known: boolean;
  /** Where it was kept for an address that it does not give any more, that address. */
  was: string | null;
  /** Addresses in it that there is somebody else's key for, in use or not. */
  left: string[];
  /** The user has agreed to all of this before. */
  agreed: boolean;
};

/** What keeping a key with these `emails` means, on a message from `sender` or without one. */
export function plan({ id, kind, emails }: { id: string; kind: KeyKind; emails: string[] }, kept: Kept[], sender?: string): Plan {
  const same = kept.filter((one) => one.kind === kind);
  const mine = same.find((one) => one.id === id);
  const before = mine?.addresses ?? [];
  const main = sender ?? before.find((one) => emails.includes(one)) ?? emails[0] ?? '';
  const holder = (address: string) => same.find((one) => one.used.includes(address));
  const inUse = holder(main);
  // The other addresses of somebody who renewed their key go with it; those that somebody else's key is used for do not.
  const left = emails.filter((address) => {
    if (address === main) return false;
    const used = holder(address);
    return used ? used !== mine && used !== inUse : same.some((one) => one !== mine && isFor(one, address) && !isFor(one, main));
  });
  const used = [...new Set([main, ...emails])].filter((one) => !left.includes(one));
  const was = before.length && !emails.includes(before[0]) ? before[0] : null;
  const others = same.filter((one) => one !== mine && isFor(one, main));
  return {
    main, used, left, was,
    addresses: [...new Set([...before.filter((one) => emails.includes(one)), main, ...emails])],
    others: others.sort((a, b) => Number(b === inUse) - Number(a === inUse)),
    known: before.includes(main),
    agreed: !was && used.every((one) => mine?.used.includes(one)),
  };
}
