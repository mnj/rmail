// What there is to know about a key or certificate of somebody, of either
// kind, and which one of theirs to encrypt with.
import { KeyKind, Kept } from './kept';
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

/**
 * The newest key kept for `address` that something can be encrypted to: not
 * an older one as well, which its owner may have given up for a reason.
 */
export async function newestFor(kind: KeyKind, address: string, kept: (Kept & { data: string })[]): Promise<string> {
  const what = kind === 'pgp' ? 'OpenPGP key' : 'S/MIME certificate';
  const found = kept.filter((one) => one.kind === kind && one.addresses.includes(address.toLowerCase()));
  if (!found.length) throw new Error(`You have no ${what} for ${address}: add theirs under Encryption.`);
  const read = await Promise.all(found.map(({ data }) => details(kind, data).catch(() => ({ data, from: 0, problem: 'cannot be read' }))));
  const [newest, other] = read.sort((a, b) => Number(a.problem !== null) - Number(b.problem !== null) || b.from - a.from);
  if (newest.problem) throw new Error(`The ${what} for ${address} ${newest.problem}${other ? ', and there is no other one to use' : ''}: ask them for a new one.`);
  return newest.data;
}
