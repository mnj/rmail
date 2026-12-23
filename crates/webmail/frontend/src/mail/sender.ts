// What is odd about a message's sender, from the message itself. The name in
// front of an address is whatever the sender typed; these are the ways it is
// used to pass for somebody else. Red is for what cannot be right: a warning
// on ordinary mail teaches people not to look.
import { MessageDetail, addressList, splitAddress } from '../types';
import { brand, mixesScripts, readable, related } from './domains';

export type SenderNote = { text: string; suspicious: boolean };

/** Longer names than this are not looked at any further than this. */
const MAX_NAME = 1000;

/** Characters that show nothing: directions, joiners, fillers. */
const invisible = /[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu;
/** An address in a sentence: what does not show in it is made to, and cannot turn the sentence around. */
const seen = (text: string) => text.replace(invisible, '\ufffd');
/** These turn the text after them around, letter by letter: `moc.knab@olleh` reads as an address. No language needs them. */
const reversing = /[\u202d\u202e]/;
/** An address line as it was written, without the marks that would turn it, and the address in it, around. */
export const straight = (line: string) => line.replace(/[\u202d\u202e]/g, '\ufffd');

/** A text as it looks: full-width and other forms of a letter are that letter, and what does not show is not there. */
const plain = (text: string) => text.slice(0, MAX_NAME).normalize('NFKC').replace(invisible, '').replace(/[。｡]/g, '.').replace(/\s+/g, ' ').trim();

/** An address in a text, also written so that it is not found: `ceo @ example.com`, `ceo[at]example(dot)com`. */
const spelled = /([^\s<>"'(),;:@[\]{}]+)\s?(?:@|[[({<] ?(?:at|@) ?[\])}>])\s?((?:[\p{L}\p{M}\p{N}-]+\.)+(?=[\p{M}\p{N}-]*\p{L})[\p{L}\p{M}\p{N}-]{2,})/giu;
const dots = / ?[[({] ?dot ?[\])}] ?/gi;
/** A name that is a domain and nothing else. */
const bare = /^(?:www\.)?((?:[\p{L}\p{M}\p{N}-]+\.)+([\p{L}\p{M}\p{N}-]{2,}))$/iu;
/** Endings that are not surnames or file types; those of countries can be (`anna.li`). */
const ending = /^(?:com|net|org|info|biz|gov|edu|mil|int|bank|shop|online|xn--.+)$/i;
const country = /^(?!js$)[a-z]{2}$/i;

const domainOf = (address: string) => address.slice(address.lastIndexOf('@') + 1).toLowerCase().replace(/\.$/, '');
/** Without a tag: `jo+news@…` is Jo. */
const mailboxOf = (address: string) => `${address.slice(0, address.lastIndexOf('@')).toLowerCase().replace(/\+.*$/, '')}@${readable(domainOf(address))}`;

/** `jo@x.example (Jo Doe)`: a comment after the address is a name like the one before it. */
function sender(from: string): { name: string; address: string } {
  const text = from.slice(0, 2 * MAX_NAME).trim();
  const commented = text.endsWith(')') ? /^([^()]*<[^<>]*>|"[^"]*"\s*<[^<>]*>|[^\s()<>]+@[^\s()<>]+)\s*(\(.*\))$/s.exec(text) : null;
  if (!commented) return splitAddress(text);
  const { name, address } = splitAddress(commented[1]);
  return { name: `${name === address ? '' : name} ${commented[2]}`.trim(), address };
}

/** What the name says the address is, when that is not so. */
function claim(name: string, address: string): SenderNote | null {
  if (reversing.test(name)) return { suspicious: true, text: `The sender’s name has characters in it that turn text around, so that it can be read as something else. The address is ${seen(address)}.` };
  const shown = plain(name).replace(dots, '.');
  const domain = domainOf(address);
  const said = [...shown.matchAll(spelled)].map(([, local, at]) => `${local}@${at}`).filter((one) => mailboxOf(one) !== mailboxOf(address));
  const other = said.find((one) => !related(domainOf(one), domain));
  if (other) {
    // Lists send in their own name for the one who wrote, and say so.
    if (/\bvia\b/i.test(shown)) return { suspicious: false, text: `The name gives ${other}, but this was sent from ${seen(address)}, as mailing lists do.` };
    return { suspicious: true, text: `The sender calls itself ${other}, but the address is ${seen(address)}.` };
  }
  // The same organisation, or another mailbox of the same provider.
  if (said.some((one) => domainOf(one) === domain)) return { suspicious: false, text: `The sender calls itself ${said[0]}, but the address is ${seen(address)}.` };
  const [, site, last] = bare.exec(shown) ?? [];
  if (!site || related(site.toLowerCase(), domain) || site.toLowerCase() === address.slice(0, address.lastIndexOf('@')).toLowerCase()) return null;
  if (!ending.test(last) && !country.test(last)) return null;
  return { suspicious: brand(site) !== brand(domain) && (ending.test(last) || site.split('.').length > 2), text: `The sender calls itself ${site}, but the address is ${seen(address)}.` };
}

/** A domain in other letters than a to z. Most are what they seem. */
function international(address: string): SenderNote | null {
  const domain = domainOf(address);
  const shown = readable(domain);
  if (seen(address) !== address) return { suspicious: true, text: `The address ${seen(address)} has characters in it that do not show.` };
  if (!/[^\x00-\x7f]/.test(shown)) return null;
  if (mixesScripts(shown) || plain(domain) !== domain.normalize('NFC')) return { suspicious: true, text: `The address ${address} mixes letters that look alike. Check it before you trust it.` };
  return { suspicious: false, text: `The sender’s domain is ${shown}, which has other letters than a to z${shown === domain ? '' : ` (${domain})`}.` };
}

export function senderNotes(message: Pick<MessageDetail, 'from' | 'reply_to'>): SenderNote[] {
  const { name, address } = sender(message.from);
  const notes = [name === address ? null : claim(name, address), international(address)].filter((note) => note !== null);
  // Also another mailbox of the same provider: that is where the answer goes.
  const replies = addressList(message.reply_to).map((one) => sender(one).address);
  const elsewhere = [...new Set(replies)].filter((one) => one.includes('@') && one.toLowerCase() !== address.toLowerCase());
  // Usual for newsletters and lists; with a false name it is not.
  if (elsewhere.length) notes.push({ suspicious: notes.some((note) => note.suspicious), text: `Replies go to ${elsewhere.map(seen).join(', ')}.` });
  return notes;
}
