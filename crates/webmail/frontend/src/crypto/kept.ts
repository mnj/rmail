// Which addresses other people's keys and certificates are kept for. A key
// can give any address, so it is only kept for what the user has agreed to:
// signed mail from there is then theirs, and mail to there is encrypted with it.

export type KeyKind = 'pgp' | 'smime';
/** The first of `addresses` is the one its owner is known by. */
export type Kept = { id: string; kind: KeyKind; addresses: string[] };

export type Plan = {
  /** What to keep it for, and which of them it is about. */
  addresses: string[]; main: string;
  /** Those that `main` has already: which one is right only its owner can say. */
  others: Kept[];
  /** Where it was kept for an address that it does not give any more, that address. */
  was: string | null;
  /** Addresses in it that stay with another key. */
  left: string[];
  /** Keys of somebody else that gave `main` as well: they are not for it from now on. */
  release: Kept[];
};

/** What keeping a key with these `emails` means, on a message from `sender` or without one. */
export function plan({ id, kind, emails }: { id: string; kind: KeyKind; emails: string[] }, kept: Kept[], sender?: string): Plan {
  const before = kept.find((one) => one.kind === kind && one.id === id)?.addresses ?? [];
  const still = before.filter((one) => emails.includes(one));
  const main = sender ?? still[0] ?? emails[0] ?? '';
  const rivals = (address: string) => (still.includes(address) ? [] : kept.filter((one) => one.kind === kind && one.id !== id && one.addresses.includes(address)));
  const others = rivals(main);
  // The other addresses of somebody who renewed their key go with it; those that somebody else's key is kept for do not.
  const left = emails.filter((one) => one !== main && rivals(one).some((rival) => !others.includes(rival)));
  return {
    addresses: [...new Set([...still, main, ...emails.filter((one) => !left.includes(one))])],
    main, others, left,
    was: before.length && !emails.includes(before[0]) ? before[0] : null,
    release: others.filter((one) => one.addresses[0] !== main && !emails.includes(one.addresses[0])),
  };
}
