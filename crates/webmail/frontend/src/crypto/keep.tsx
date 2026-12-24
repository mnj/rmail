// Keeping somebody's key or certificate, and what the user is asked before:
// from then on it says who signed a message, and mail is encrypted with it.
// There is always a question, as anybody can put any address into a key.
import React from 'react';
import { confirmed } from '../ask';
import { brief, formatFullDate } from '../types';
import { Details, details, withGiven } from './details';
import { Crypto } from './hook';
import * as keys from './keys';
import { KeyKind, Plan, plan } from './kept';

/** Enough of them to see that something is wrong. */
const some = (addresses: string[]) => (addresses.length > 20 ? `${addresses.slice(0, 20).join(', ')} and ${addresses.length - 20} more` : addresses.join(', '));

const fingerprint = (id: string) => id.replace(/(.{4})(?=.)/g, '$1 ');

/** What tells one key from another, for somebody who reads it to its owner. */
function KeyFacts({ of, title, brief: short }: { of: Details; title?: string; brief?: boolean }) {
  return (
    <section className="key-facts">
      {title && <h3>{title}</h3>}
      <dl>
        <dt>Address</dt><dd>{some(of.emails) || 'None'}</dd>
        {of.kind === 'smime'
          ? <><dt>Issued by</dt><dd>{brief(of.issuer || 'Nobody named', 100)} (not checked)</dd></>
          : <><dt>Made on</dt><dd>{formatFullDate(of.from)}</dd></>}
        {!short && <><dt>Valid until</dt><dd>{of.expires === null ? 'No end' : `${formatFullDate(of.expires)}${of.expires < Date.now() / 1000 ? ' (expired)' : ''}`}</dd></>}
        <dt>Fingerprint</dt><dd className="fingerprint">{fingerprint(of.id)}</dd>
      </dl>
    </section>
  );
}

/** What to ask before `key` is kept and used as planned; `known` are the others for the address, the one in use first. */
export function question(key: Details, { main, others, known: chosen, was, left, used }: Plan, known: Details[]) {
  const what = key.kind === 'pgp' ? 'key' : 'certificate';
  const several = others.length > 0 || Boolean(was);
  const more = [
    key.problem && `It ${key.problem}${key.problem.startsWith('cannot') ? ': it is good for checking signatures only' : ''}. Mail to ${main} cannot be encrypted until you have another ${what} of theirs.`,
    key.emails.length > 1 && `It is for ${key.emails.length} addresses: ${some(key.emails)}. Keep it only if all of them are theirs.`,
    left.length > 0 && `You have another ${what} for ${some(left)}: this one is not used there.`,
  ].filter((one) => typeof one === 'string').map((one) => <p key={one}>{one}</p>);
  const act = chosen ? 'Use' : 'Keep';
  return {
    careful: true, confirm: `${act} this ${what} for ${main}`,
    title: was ? `Is this ${what} now for ${main}?` : others.length && !chosen ? `Another ${what} for ${main}?` : `${act} this ${what} for ${main}?`,
    body: <>
      {was && <p>You keep this {what} for <strong>{was}</strong>, which it does not give any more. Now it is for <strong>{main}</strong>.</p>}
      <p>{others.length && !chosen ? `You already have a ${what} for this address. Its owner may simply have renewed it, but anybody can make one in their name.` : `Anybody can write any address into their ${what}.`} Ask them another way, on the phone for example, whether {several ? 'the fingerprint of this one' : 'this fingerprint'} is theirs.</p>
      {others.length > 0 && <p>From now on this one is used for {some(used)}: mail to them is encrypted with it, and only mail that is signed with it counts as signed by them. {others.length === 1 ? 'The one you have stays' : 'Those you have stay'} under Encryption, where you can choose again.</p>}
      {more}
      <KeyFacts of={key} title={others.length ? `This ${what}: used from now on` : undefined} brief={!several} />
      {known.map((one, index) => <KeyFacts key={one.id} of={one} title={`The ${what} you have${index ? ' as well' : ''}: not used for ${main} from now on`} />)}
      {others.length > known.length && <p>You have {others.length - known.length} more for this address, which {others.length - known.length === 1 ? 'is' : 'are'} not used either.</p>}
    </>,
  };
}

/** What to ask before mail is encrypted with other keys than those that were in use when it was begun. */
export function changedQuestion(kind: KeyKind, all: { address: string; now: Details; before: Details | null }[]) {
  const what = kind === 'pgp' ? 'key' : 'certificate';
  return {
    careful: true, confirm: `Encrypt with ${all.length === 1 ? `this ${what}` : `these ${what}s`}`,
    title: all.length === 1 ? `Another ${what} is in use for ${all[0].address}` : `Other ${what}s are in use now`,
    body: <>
      <p>This was changed after you began to write, perhaps in another window or browser. If it was not you, do not send this.</p>
      {all.slice(0, 3).map(({ address, now, before }) => <React.Fragment key={address}>
        <KeyFacts of={now} title={`In use now for ${address}`} />
        {before && <KeyFacts of={before} title={`Before, for ${address}`} brief />}
      </React.Fragment>)}
      {all.length > 3 && <p>Also changed: {some(all.slice(3).map((one) => one.address))}</p>}
    </>,
  };
}

/** Keep a key and use it, for `sender` when it came with a message from there. False when the user would rather not. */
export async function keep(crypto: Crypto, key: Details, sender?: string): Promise<boolean> {
  // As it is now, also when it was changed in another window.
  const { publicKeys } = await keys.load(crypto.api, crypto.address);
  const kept = await withGiven(publicKeys);
  const planned = plan(key, kept, sender);
  if (!planned.main) throw new Error(`This ${key.kind === 'pgp' ? 'key' : 'certificate'} gives no address to use it for.`);
  if (!planned.agreed) {
    const known = await Promise.all(planned.others.slice(0, 3).map(async (one) => details(one.kind, kept.find((stored) => stored === one)!.data)));
    if (!(await confirmed(question(key, planned, known)))) return false;
  }
  await keys.savePublicKey(crypto.api, { id: key.id, kind: key.kind, addresses: planned.addresses, used: planned.used, label: key.label, data: key.data });
  return true;
}
