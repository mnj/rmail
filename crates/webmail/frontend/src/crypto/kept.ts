// Which addresses other people's keys and certificates are used for. A key
// can give any address, and there can be several for one, so each address has
// the one key that the user agreed to last: mail to there is encrypted with
// it, and signed mail from there is theirs when it is signed with it. What a
// key says about itself, such as when it was made, decides nothing.

export type KeyKind = 'pgp' | 'smime';
/** The first of `addresses` is the one its owner is known by; `used` are those that it is the key for. */
export type Kept = { id: string; kind: KeyKind; addresses: string[]; used: string[] };

export type Plan = {
  /** What it is about, and what to keep it with and use it for. */
  main: string; addresses: string[]; used: string[];
  /** The others that give `main`, first the one that has been used for it: which is right only its owner can say. */
  others: Kept[];
  /** Kept for `main` already, but not used for it. */
  known: boolean;
  /** Where it was kept for an address that it does not give any more, that address. */
  was: string | null;
  /** Addresses in it that go on with another key. */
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
  const left = emails.filter((one) => one !== main && ![undefined, mine, inUse].includes(holder(one)));
  const used = [...new Set([main, ...emails])].filter((one) => !left.includes(one));
  const was = before.length && !emails.includes(before[0]) ? before[0] : null;
  const others = same.filter((one) => one !== mine && (one === inUse || one.addresses.includes(main)));
  return {
    main, used, left, was,
    addresses: [...new Set([...before.filter((one) => emails.includes(one)), main, ...emails])],
    others: others.sort((a, b) => Number(b === inUse) - Number(a === inUse)),
    known: before.includes(main),
    agreed: !was && used.every((one) => mine?.used.includes(one)),
  };
}
