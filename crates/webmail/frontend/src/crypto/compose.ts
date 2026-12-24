// Signing and encrypting a message being sent: the server builds the body
// (`/api/compose/entity`), the browser protects it, and `/api/send` sends
// the result as it is.

import { confirmed } from '../ask';
import { details, keyFor } from './details';
import { Crypto } from './hook';
import { changedQuestion } from './keep';
import { changed } from './kept';
import * as keys from './keys';
import { pgpEncryptedEntity, signedBytes, signedEntity, smimeEncryptedEntity } from './mime';
import * as pgp from './pgp';
import * as smime from './smime';

export type Security = 'none' | 'sign' | 'encrypt' | 'sign-encrypt';
/** `ask`: something was chosen for a draft, and it is not known what. */
export type Chosen = Security | 'ask';
export type Technology = 'pgp' | 'smime';

export const encrypts = (security: Chosen) => security === 'encrypt' || security === 'sign-encrypt';
const nameOf = (kind: Technology) => (kind === 'pgp' ? 'OpenPGP key' : 'S/MIME certificate');

/** The technologies the user has a key for. */
export function technologies(crypto: Pick<Crypto, 'state'>): Technology[] {
  const kinds = new Set(crypto.state?.keys.map((k) => k.kind) ?? []);
  return (['pgp', 'smime'] as Technology[]).filter((kind) => kinds.has(kind));
}

async function ownKey(crypto: Crypto, kind: Technology, from: string): Promise<keys.OwnKey> {
  const mine = crypto.state?.keys.filter((k) => k.kind === kind) ?? [];
  if (!mine.length) throw new Error(`You have no ${nameOf(kind)}. Add one under Encryption.`);
  const address = from.toLowerCase();
  if (kind === 'pgp') {
    for (const key of mine) if ((await pgp.describe(key.data)).emails.includes(address)) return key;
    // An OpenPGP key often serves several addresses; the first one does.
    return mine[0];
  }
  // A certificate names its address, and receivers check it against From:
  // only a matching one will do. Reading it needs the certificate unlocked.
  for (const key of mine) {
    if (!(await keys.ensureUnlocked(key, crypto.ask))) throw new Error('cancelled');
    if ((await smime.ownCertificate(keys.openedSmime(key.id)!)).emails.includes(address)) return key;
  }
  throw new Error(`None of your S/MIME certificates is for ${from}.`);
}

/**
 * The keys of other people as they are now, not as this page once got them:
 * they may have been changed in another browser. Where another one is in use
 * for a recipient than in `seen`, the user has to agree first.
 */
async function currentKeys(crypto: Crypto, own: keys.OwnKey, recipients: string[], seen: Seen): Promise<keys.PublicKeyEntry[]> {
  const now = await crypto.latest().catch(() => { throw new Error('It is not known which keys are in use now, as they could not be loaded again. Nothing was sent: try again in a moment, or send without encryption.'); });
  if (!now.keys.some((one) => one.id === own.id)) throw new Error('Your own key was removed in another window. Nothing was sent.');
  const others = changed(own.kind, recipients, seen.current ?? [], now.publicKeys);
  if (others.length) {
    const all = await Promise.all(others.map(async (one) => ({
      address: one.address, now: await details(own.kind, one.now.data), before: await details(own.kind, one.before.data).catch(() => null),
    })));
    if (!(await confirmed(changedQuestion(own.kind, all)))) throw new Error('cancelled');
  }
  seen.current = now.publicKeys;
  return now.publicKeys;
}

/** The keys that were there when the user began to write, or last agreed to others. */
export type Seen = { current: keys.PublicKeyEntry[] | undefined };

/** The kind of key to use: the one that was chosen and no other, as another says something else about the sender. */
function usable(kinds: Technology[], chosen: Technology | null): Technology {
  if (!kinds.length) throw new Error('You have no key to sign or encrypt with. Nothing was sent: add one under Encryption, or choose “Not signed”.');
  if (chosen && !kinds.includes(chosen)) throw new Error(`You have no ${nameOf(chosen)} any more, which this message was to be protected with. Nothing was sent: choose your ${nameOf(kinds[0])} instead, or “Not signed”.`);
  if (!chosen && kinds.length > 1) throw new Error('Choose OpenPGP or S/MIME for this message first. Nothing was sent.');
  return chosen ?? kinds[0];
}

/** The body to send for `payload`, signed and/or encrypted; fails when it cannot be, so that it is not sent as it is. */
export async function protect(given: Crypto | undefined, payload: { bcc?: string[] }, security: Chosen, chosen: Technology | null, seen: Seen): Promise<string> {
  if (security === 'ask') throw new Error('Choose beside Send whether to sign or encrypt this message, or “Not signed”. Nothing was sent.');
  const state = given?.state ?? await given?.latest().catch(() => null);
  if (!given || !state) throw new Error('Your keys could not be loaded yet. Nothing was sent: try again in a moment, or choose “Not signed”.');
  const crypto = { ...given, state };
  const kind = usable(technologies(crypto), chosen);
  const encrypting = encrypts(security);
  // Every recipient's key is named in an encrypted message, so Bcc would not stay hidden.
  if (encrypting && payload.bcc?.length) throw new Error('Encrypted mail cannot have Bcc recipients: the others could see whose keys it is encrypted to. Send them a separate copy.');
  const made = await crypto.api<{ entity: string; from: string; recipients: string[] }>('/api/compose/entity', { method: 'POST', body: JSON.stringify(payload) });
  const own = await ownKey(crypto, kind, made.from);
  const signing = security === 'sign' || security === 'sign-encrypt';
  // S/MIME needs the user's own certificate to encrypt to themselves.
  if ((signing || (encrypting && kind === 'smime')) && !(await keys.ensureUnlocked(own, crypto.ask))) throw new Error('cancelled');
  let recipientKeys: string[] = [];
  if (encrypting) {
    // The user's own addresses are covered by their own key.
    const ownEmails = kind === 'pgp' ? (await pgp.describe(own.data)).emails : (await smime.ownCertificate(keys.openedSmime(own.id)!)).emails;
    const problems: string[] = [];
    const problem = kind === 'pgp' ? await pgp.encryptionProblem(own.data) : null;
    if (problem) problems.push(`Your own OpenPGP key ${problem}, so you could not read your copy.`);
    const recipients = made.recipients.filter((address) => !ownEmails.includes(address.toLowerCase()) && address.toLowerCase() !== made.from.toLowerCase());
    const publicKeys = await currentKeys(crypto, own, recipients, seen);
    for (const address of recipients) {
      try { recipientKeys.push(await keyFor(kind, address, publicKeys)); } catch (err) { problems.push((err as Error).message); }
    }
    if (problems.length) throw new Error(`${problems.join(' ')} Or send without encryption.`);
  }
  if (kind === 'pgp') {
    const signer = signing ? keys.openedPgp(own.id) : null;
    if (!encrypting) return signedEntity(made.entity, await pgp.sign(signedBytes(made.entity), signer!), 'pgp');
    // Encrypted to the user too, so the Sent copy can be read.
    recipientKeys = [...recipientKeys, await pgp.publicOf(own.data)];
    return pgpEncryptedEntity(await pgp.encrypt(made.entity, recipientKeys, signer));
  }
  const unlocked = keys.openedSmime(own.id)!;
  let inner = made.entity;
  if (signing) inner = signedEntity(inner, await smime.sign(signedBytes(inner), unlocked), 'smime');
  if (!encrypting) return inner;
  const self = (await smime.ownCertificate(unlocked)).pem;
  return smimeEncryptedEntity(await smime.encrypt(inner, [...recipientKeys, self]));
}
