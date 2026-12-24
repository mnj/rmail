// What there is to know about a key or certificate of somebody, of either
// kind, and the one of theirs to encrypt with.
import { KeyKind, Kept, isFor } from './kept';
import * as pgp from './pgp';
import * as smime from './smime';

/** `from` is when it was made or is valid from, and `problem` why nothing can be encrypted to it now. */
export type Details = { id: string; kind: KeyKind; label: string; emails: string[]; from: number; expires: number | null; issuer?: string; problem: string | null; data: string };

export async function details(kind: KeyKind, data: string): Promise<Details> {
  if (kind === 'smime') {
    const info = await smime.describeCertificate(data);
    return { ...info, kind, problem: smime.encryptionProblem(info), data: info.pem };
  }
  const info = await pgp.describe(data);
  return { ...info, id: info.fingerprint, kind, from: info.created, problem: await pgp.encryptionProblem(data), data };
}

const given = new Map<string, Promise<string[]>>();
/** The keys with all the addresses that they give: an old entry has only the one that it was kept for. */
export const withGiven = <T extends Kept & { data: string }>(kept: T[]): Promise<T[]> => Promise.all(kept.map(async (one) => {
  const known = `${one.kind} ${one.data}`;
  if (!given.has(known)) given.set(known, details(one.kind, one.data).then(({ emails }) => emails, () => []));
  return { ...one, gives: await given.get(known) };
}));

/** The key to encrypt with to `address`: the one that the user chose for it, and never another one in its place. */
export async function keyFor(kind: KeyKind, address: string, kept: (Kept & { data: string })[]): Promise<string> {
  const what = kind === 'pgp' ? 'OpenPGP key' : 'S/MIME certificate';
  const wanted = address.toLowerCase();
  const all = kept.filter((one) => one.kind === kind);
  const found = all.find((one) => one.used.includes(wanted));
  if (!found) {
    throw new Error((await withGiven(all)).some((one) => isFor(one, wanted))
      ? `None of the ${what}s you have for ${address} is in use: choose one under Encryption.`
      : `You have no ${what} for ${address}: add theirs under Encryption.`);
  }
  const { problem } = await details(kind, found.data).catch(() => ({ problem: 'cannot be read' }));
  if (problem) throw new Error(`The ${what} for ${address} ${problem}: ask them for a new one.`);
  return found.data;
}
