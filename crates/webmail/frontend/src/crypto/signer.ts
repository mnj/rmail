// What a signature says about a message's sender. That it is valid says only
// that whoever holds the key signed these words: anybody can make a key or a
// certificate in any name. So the one thing it is good for is whether the
// address in it is the one that the reader sees above the message.
import { isAddress, splitSender } from '../mail/sender';
import { brief } from '../types';
import { Kept, isFor } from './kept';

/** A signature as OpenPGP or S/MIME found it: `emails` are the addresses in the key or certificate. One that is `unchecked` may be good or not. */
export type Checked = {
  kind: 'pgp' | 'smime'; status: 'valid' | 'invalid' | 'unchecked' | 'unknown_key'; signer: string | null; emails: string[];
  /** The id of the key or certificate, as it is kept. */
  key?: string;
  /** Why it does not count or cannot be checked, when that is not for the words that were signed. */
  reason?: string;
  /** What else there is to say about it. */
  note?: string;
};
/** The same, as it is shown. `sender` is the address of the sender, when the key gives it. */
export type Verdict = { tone: 'ok' | 'warn' | 'danger'; text: string; sender?: string };

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** The owner of a key by the address it is known by; the name in front only where it cannot be taken for another. */
function named(signer: string | null, address: string): string {
  const { name } = splitSender(signer ?? '');
  return /^[\p{L}\p{M}\p{N} .,'’()-]{1,80}$/u.test(name) ? `${name} <${address}>` : address;
}

/** Some of the addresses of a key, without what only its maker says it is. */
function listed(emails: string[]): string {
  const proper = emails.filter(isAddress);
  return proper.length ? `${proper.slice(0, 3).join(', ')}${proper.length > 3 ? ` and ${proper.length - 3} more` : ''}` : '';
}

/**
 * What to say about a signature on a message whose sender line is `from`. This
 * is the only place that finds one to be good, for either kind: when the
 * address that the header shows is in the key or the certificate. A key can
 * give any address besides the one its owner is known by, so it is said whose
 * it is, and it is not good while there is another one for the address, in
 * use or not: only the first one of all is taken at its word.
 */
export function judge({ kind, status, signer, key, emails, reason, note }: Checked, from: string, kept: Kept[]): Verdict {
  const tech = kind === 'pgp' ? 'OpenPGP' : 'S/MIME';
  const said = (text: string) => (note ? `${text} ${note}` : text);
  if (status === 'unknown_key') return { tone: 'warn', text: said(`Signed (${tech}) with ${brief(signer ?? 'a key', 160)} you do not have. Add the sender's public key to check it.`) };
  if (status === 'invalid') return { tone: 'danger', text: said(`The ${tech} signature${signer ? ` from ${brief(signer, 160)}` : ''} ${reason ? `does not count: ${reason}` : 'is not valid: the message may have been changed'}.`) };
  if (status === 'unchecked') return { tone: 'warn', text: said(`This is signed (${tech})${signer ? `, by its own account by ${brief(signer, 160)},` : ''} in a way that cannot be checked here: ${reason ?? 'the method is not known here'}.`) };
  const { address } = splitSender(from);
  const what = kind === 'pgp' ? 'key' : 'certificate';
  if (address && emails.some((one) => same(one, address))) {
    const mine = kept.filter((one) => one.kind === kind && one.id === key);
    const used = (one: Kept) => one.used.some((it) => same(it, address));
    const known = mine.some(used);
    const others = kept.filter((one) => one.kind === kind && one.id !== key && isFor(one, address));
    const none = others.some(used) ? '' : ` None is in use for ${address}: choose one under Encryption.`;
    const usual = mine[0]?.addresses[0] || emails[0];
    const whose = same(usual, address) || mine.some((one) => same(one.addresses[0], address)) ? '' : ` with the ${what} of ${named(signer, usual)}`;
    if (!known && mine.some((one) => one.addresses.some((it) => same(it, address)))) {
      return { tone: 'warn', text: said(`This may not be the sender: it is signed (${tech}) with a ${what} that you do not use for ${address}${whose && `, ${whose.replace(' with ', '')}`}. ${none ? none.trim() : 'In mail from before you changed to another one that is to be expected.'}`), sender: address };
    }
    if (others.length && !known) {
      const then = kind === 'pgp' ? 'add this one under Encryption' : 'keep this one';
      return { tone: 'warn', text: said(`This may not be the sender: it is signed (${tech})${whose || ` with another ${what}`}, and you have a different one for ${address}. If they may have renewed it, ask them another way before you ${then}.${none}`), sender: address };
    }
    return { tone: 'ok', text: said(`Signed by ${address} (${tech})${whose}; the signature is valid.`), sender: address };
  }
  const whose = `the ${what} ${listed(emails) ? `is for ${listed(emails)}` : 'gives no address'}`;
  return {
    tone: 'warn',
    text: said(address
      ? `The signer is not the sender: this is signed (${tech}), but ${whose}, and the message is from ${address}.`
      : `This is signed (${tech}), but nobody can say whether by the sender: the message has no valid sender address, and ${whose}.`),
  };
}

/**
 * What to say about all the signatures on the same words. They are good when
 * every one is; `of` is the one that it is about, the sender's if there is one.
 */
export function judgeAll(all: Checked[], from: string, kept: Kept[]): Verdict & { of: Checked } {
  const judged = all.map((of) => ({ ...judge(of, from, kept), of }));
  const bad = ['invalid', 'unchecked', 'unknown_key'].flatMap((status) => judged.filter(({ of }) => of.status === status))[0];
  const main = bad ?? judged.find(({ tone }) => tone === 'ok') ?? judged.find(({ sender }) => sender) ?? judged[0];
  const others = judged.filter((one) => one !== main).map(({ of }) => {
    const usual = kept.find((one) => one.kind === of.kind && one.id === of.key)?.addresses[0] || of.emails.find(isAddress);
    return of.status === 'valid' && usual ? named(of.signer, usual) : 'somebody whose address is not known';
  });
  if (!others.length) return main;
  const said = [...new Set(others)];
  const more = said.length > 5 ? [...said.slice(0, 5), 'others'] : said;
  return { ...main, text: `${main.text} It is ${bad ? 'one of several signatures; the others are' : 'also signed, just as validly,'} by ${more.join(more.length > 2 ? ', and by ' : ' and by ')}.` };
}
