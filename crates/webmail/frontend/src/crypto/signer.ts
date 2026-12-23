// What a signature says about a message's sender. That it is valid says only
// that whoever holds the key signed these words: anybody can make a key or a
// certificate in any name. So the one thing it is good for is whether the
// address in it is the one that the reader sees above the message.
import { isAddress, splitSender } from '../mail/sender';
import { brief } from '../types';

/** A signature as OpenPGP or S/MIME found it: `emails` are the addresses in the key or certificate. */
export type Checked = {
  kind: 'pgp' | 'smime'; status: 'valid' | 'invalid' | 'unknown_key'; signer: string | null; emails: string[];
  /** What else there is to say about it. */
  note?: string;
};
/** The same, as it is shown. `sender` is the address of the sender, when it is the one that signed. */
export type Verdict = { tone: 'ok' | 'warn' | 'danger'; text: string; sender?: string };

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

/** Some of the addresses of a key, without what only its maker says it is. */
function listed(emails: string[]): string {
  const proper = emails.filter(isAddress);
  return proper.length ? `${proper.slice(0, 3).join(', ')}${proper.length > 3 ? ` and ${proper.length - 3} more` : ''}` : '';
}

/**
 * What to say about a signature on a message whose sender line is `from`. This
 * is the only place that finds one to be good, for either kind: when the
 * address that the header shows is in the key or the certificate.
 */
export function judge({ kind, status, signer, emails, note }: Checked, from: string): Verdict {
  const tech = kind === 'pgp' ? 'OpenPGP' : 'S/MIME';
  const said = (text: string) => (note ? `${text} ${note}` : text);
  if (status === 'unknown_key') return { tone: 'warn', text: said(`Signed (${tech}) with ${brief(signer ?? 'a key', 160)} you do not have. Add the sender's public key to check it.`) };
  if (status === 'invalid') return { tone: 'danger', text: said(`The ${tech} signature${signer ? ` from ${brief(signer, 160)}` : ''} is not valid: the message may have been changed.`) };
  const { address } = splitSender(from);
  if (address && emails.some((one) => same(one, address))) return { tone: 'ok', text: said(`Signed by ${address} (${tech}); the signature is valid.`), sender: address };
  const whose = `the ${kind === 'pgp' ? 'key' : 'certificate'} ${listed(emails) ? `is for ${listed(emails)}` : 'gives no address'}`;
  return {
    tone: 'warn',
    text: said(address
      ? `The signer is not the sender: this is signed (${tech}), but ${whose}, and the message is from ${address}.`
      : `This is signed (${tech}), but nobody can say whether by the sender: the message has no valid sender address, and ${whose}.`),
  };
}
