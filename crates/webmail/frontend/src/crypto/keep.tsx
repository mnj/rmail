// Keeping somebody's key or certificate, and what the user is asked before:
// from then on it says who signed a message, and mail is encrypted with it.
import { confirmed } from '../ask';
import { brief, formatFullDate } from '../types';
import { Details, details } from './details';
import { Crypto } from './hook';
import * as keys from './keys';
import { Kept, Plan, plan } from './kept';

/** Enough of them to see that something is wrong. */
const some = (addresses: string[]) => (addresses.length > 20 ? `${addresses.slice(0, 20).join(', ')} and ${addresses.length - 20} more` : addresses.join(', '));

/** What tells one key from another, for somebody who reads it to its owner. */
export function KeyFacts({ of, title }: { of: Details; title: string }) {
  return (
    <section className="key-facts">
      <h3>{title}</h3>
      <dl>
        <dt>Address</dt><dd>{some(of.emails) || 'None'}</dd>
        {of.kind === 'smime'
          ? <><dt>Issued by</dt><dd>{brief(of.issuer || 'Nobody named', 100)} (not checked)</dd></>
          : <><dt>Made on</dt><dd>{formatFullDate(of.from)}</dd></>}
        <dt>Valid until</dt><dd>{of.expires === null ? 'No end' : `${formatFullDate(of.expires)}${of.expires < Date.now() / 1000 ? ' (expired)' : ''}`}</dd>
        <dt>Fingerprint</dt><dd className="fingerprint">{of.id.replace(/(.{4})(?=.)/g, '$1 ')}</dd>
      </dl>
    </section>
  );
}

/** What there is to ask before `key` is kept as planned, if anything. */
export function question(key: Details, { main, others, was, left, release }: Plan, known: Details[]) {
  const what = key.kind === 'pgp' ? 'key' : 'certificate';
  const more = [
    key.emails.length > 1 && `It is for ${key.emails.length} addresses: ${some(key.emails)}. Keep it only if all of them are theirs.`,
    left.length > 0 && `You have another ${what} for ${some(left)}, so this one is not kept for that.`,
  ].filter((one) => typeof one === 'string').map((one) => <p key={one}>{one}</p>);
  const careful = true;
  const rest = [...new Set(release.flatMap((one) => one.addresses))].filter((one) => one !== main);
  if (others.length || was) {
    return {
      careful, confirm: `Keep this ${what} for ${main}`,
      title: others.length ? `Another ${what} for ${main}?` : `Is this ${what} now for ${main}?`,
      body: <>
        {was && <p>You keep this {what} for <strong>{was}</strong>, which it does not give any more. Now it is for <strong>{main}</strong>.</p>}
        <p>{others.length ? `You already have a ${what} for this address. Its owner may simply have renewed it, but anybody can make one in their name.` : `Anybody can write any address into their ${what}.`} Ask them another way, on the phone for example, whether the fingerprint of this one is theirs.</p>
        {more}
        <KeyFacts of={key} title={others.length ? `The new ${what}` : `This ${what}`} />
        {known.map((one) => <KeyFacts key={one.id} of={one} title={`The ${what} you have`} />)}
        {others.length > known.length && <p>You have {others.length - known.length} more for this address.</p>}
        {release.length > 0 && <p>The one you have stays for {some(rest)}, and is not for {main} any more.</p>}
        {others.length > release.length && <p>The one you have stays as well. Mail to {main} is encrypted with the newest one that is valid.</p>}
      </>,
    };
  }
  return key.emails.length > 1 && { careful, title: `Add the ${what} of ${brief(key.label, 100)}?`, body: <>{more}</>, confirm: `Add ${what}` };
}

/** Keep a key, for `sender` when it came with a message from there. False when the user would rather not. */
export async function keep(crypto: Crypto, key: Details, sender?: string): Promise<boolean> {
  // As it is now, also when it was changed in another window.
  const { publicKeys } = await keys.load(crypto.api, crypto.address);
  const planned = plan(key, publicKeys, sender);
  const entry = (one: Kept) => publicKeys.find((stored) => stored.id === one.id)!;
  const known = await Promise.all(planned.others.slice(0, 3).map(async (one) => details(one.kind, entry(one).data)));
  const ask = question(key, planned, known);
  if (ask && !(await confirmed(ask))) return false;
  await keys.savePublicKey(crypto.api, { id: key.id, kind: key.kind, addresses: planned.addresses, label: key.label, data: key.data });
  for (const one of planned.release) await keys.savePublicKey(crypto.api, { ...entry(one), addresses: one.addresses.filter((address) => address !== planned.main) });
  return true;
}
