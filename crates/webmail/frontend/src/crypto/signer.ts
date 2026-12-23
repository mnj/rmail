// What a signature says about a message's sender. That it is valid says only
// that whoever holds the key signed these words: anybody can make a key or a
// certificate in any name. So the one thing it is good for is whether the
// address in it is the one that the reader sees above the message.
import { isAddress, splitSender } from '../mail/sender';
import { brief } from '../types';
import { Kept } from './kept';

/** A signature as OpenPGP or S/MIME found it: `emails` are the addresses in the key or certificate. */
export type Checked = {
  kind: 'pgp' | 'smime'; status: 'valid' | 'invalid' | 'unknown_key'; signer: string | null; emails: string[];
  /** The id of the key or certificate, as it is kept. */
  key?: string;
  /** Why it does not count, when that is not for the words that were signed. */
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
 * it is, and it is not good while another one is `kept` for the address.
 */
export function judge({ kind, status, signer, key, emails, reason, note }: Checked, from: string, kept: Kept[]): Verdict {
  const tech = kind === 'pgp' ? 'OpenPGP' : 'S/MIME';
  const said = (text: string) => (note ? `${text} ${note}` : text);
  if (status === 'unknown_key') return { tone: 'warn', text: said(`Signed (${tech}) with ${brief(signer ?? 'a key', 160)} you do not have. Add the sender's public key to check it.`) };
  if (status === 'invalid') return { tone: 'danger', text: said(`The ${tech} signature${signer ? ` from ${brief(signer, 160)}` : ''} ${reason ? `does not count: ${reason}` : 'is not valid: the message may have been changed'}.`) };
  const { address } = splitSender(from);
  const what = kind === 'pgp' ? 'key' : 'certificate';
  if (address && emails.some((one) => same(one, address))) {
    const mine = kept.filter((one) => one.kind === kind && one.id === key);
    const known = mine.some((one) => one.addresses.some((it) => same(it, address)));
    const others = kept.some((one) => one.kind === kind && one.id !== key && one.addresses.some((it) => same(it, address)));
    const usual = mine[0]?.addresses[0] || emails[0];
    const whose = same(usual, address) || mine.some((one) => same(one.addresses[0], address)) ? '' : ` with the ${what} of ${named(signer, usual)}`;
    if (others && !known) {
      const then = kind === 'pgp' ? 'remove the old one under Encryption' : 'keep this one';
      return { tone: 'warn', text: said(`This may not be the sender: it is signed (${tech})${whose || ` with another ${what}`}, and you have a different one for ${address}. If they may have renewed it, ask them another way before you ${then}.`), sender: address };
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
