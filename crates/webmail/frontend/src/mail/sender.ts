// What is odd about a message's sender, from the message itself. The name in
// front of an address is whatever the sender typed; these are the ways it is
// used to pass for somebody else. Red is for what cannot be right, such as an
// address of the reader's own organisation in front of one from elsewhere. An
// address of others there is ordinary (help desks, lists, shared documents),
// and a warning on ordinary mail teaches people not to look.
import { Folder, Identity, MessageDetail, addressList, splitAddress } from '../types';
import { mixesScripts, ownDomain, readable, related } from './domains';

export type SenderNote = { text: string; suspicious: boolean };
/** Addresses the reader knows: their own, and those of their contacts. */
export type Known = { own: string[]; contacts: string[] };
/** The reader's own addresses, and those of mailboxes shared with them: they work with the people there. */
export const ownAddresses = (address: string, identities: Identity[] | null, folders: Folder[]): string[] =>
  [...new Set([address, ...(identities ?? []).map((one) => one.email), ...folders.flatMap((one) => one.owner ?? [])])];

/** Longer names than this are not looked at any further than this. */
const MAX_NAME = 1000;

/** Characters that show nothing: directions, joiners, fillers, controls, and the braille blank. */
const invisible = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]|(?!\s)\p{Cc}/gu;
/** An address in a sentence: what does not show in it is made to, and cannot turn the sentence around. */
const seen = (text: string) => text.replace(invisible, '\ufffd');
/** These turn the text after them around, letter by letter: `moc.knab@olleh` reads as an address. No language needs them. */
const reversing = /[\u202d\u202e]/;
/** An address line as it was written, without the marks that would turn it, and the address in it, around. */
export const straight = (line: string) => line.replace(/[\u202d\u202e]/g, '\ufffd');

/** A text as it looks: full-width and other forms of a letter are that letter, and what does not show is not there. */
const plain = (text: string) => text.normalize('NFKC').replace(invisible, '').replace(/[。｡]/g, '.').replace(/\s+/g, ' ').trim().slice(0, MAX_NAME);

/** An address in a text, also written so that it is not found: `ceo @ example.com`, `ceo[at]example(dot)com`. */
const spelled = /([^\s<>"'(),;:@[\]{}]+)\s?(?:@|[[({<] ?(?:at|@) ?[\])}>])\s?((?:[\p{L}\p{M}\p{N}-]+\.)+(?=[\p{M}\p{N}-]*\p{L})[\p{L}\p{M}\p{N}-]{2,})/giu;
const ats = /[[({<] ?(?:at|@) ?[\])}>]/gi;
const dots = / ?[[({] ?dot ?[\])}] ?/gi;
/** A name that is a domain and nothing else. */
const bare = /^(?:www\.)?((?:[\p{L}\p{M}\p{N}-]+\.)+([\p{L}\p{M}\p{N}-]{2,}))$/iu;
/** Endings that are not surnames or file types; those of countries can be (`anna.li`). */
const ending = /^(?:com|net|org|info|biz|gov|edu|mil|int|bank|shop|online|xn--.+)$/i;
const country = /^(?!js$)[a-z]{2}$/i;

const domainOf = (address: string) => address.slice(address.lastIndexOf('@') + 1).toLowerCase().replace(/\.$/, '');
/** Without a tag: `jo+news@…` is Jo. */
const mailboxOf = (address: string) => `${address.slice(0, address.lastIndexOf('@')).toLowerCase().replace(/\+.*$/, '')}@${readable(domainOf(address))}`;

/**
 * The name and the address of a sender, for what is shown and for what is said
 * about it. A comment after the address (`jo@x.example (Jo Doe)`) is a name
 * like the one before it, and the last address in angle brackets is the
 * address, whatever is in front of it.
 */
export function splitSender(from: string): { name: string; address: string } {
  const text = from.trim();
  const commented = text.endsWith(')') ? /^([^()]*<[^<>]*>|"[^"]*"\s*<[^<>]*>|[^\s()<>@]+@[^\s()<>]+)\s*(\(.*\))$/s.exec(text) : null;
  const line = commented ? commented[1].trim() : text;
  let { name, address } = splitAddress(line);
  const open = line.lastIndexOf('<');
  if (address === line && line.endsWith('>') && line.slice(open, -1).includes('@')) {
    address = line.slice(open + 1, -1);
    name = line.slice(0, open).trim() || address;
  }
  if (!commented) return { name, address };
  return { name: name === address ? commented[2].slice(1, -1).trim() || address : `${name} ${commented[2]}`, address };
}

/** The addresses the mail can be from: usually one, but a line can give several, and nobody knows which one counts then. */
function realAddresses(from: string): string[] {
  // Of an endless line the ends: an address is at one of them.
  const line = (from.length > 8000 ? `${from.slice(0, 4000)} ${from.slice(-4000)}` : from).replace(/"(?:\\.|[^"\\])*"/g, '').replace(/\([^()]*\)/g, '');
  const angled = [...line.matchAll(/<([^<>]+)>/g)].map((one) => one[1]);
  const alone = addressList(line).filter((part) => !part.includes('<')).flatMap((part) => part.split(/\s+/).filter((word) => word.includes('@')).slice(0, 1));
  const { address } = splitSender(from);
  return [...(/[\s,;]/.test(address) ? [] : [address]), ...angled, ...alone].filter((one) => one.includes('@'));
}

/** Whether one of the `domains` stands after an at sign in `text` as it looks, whatever is between its letters that does not show. */
function namesDomain(text: string, domains: string[]): boolean {
  const shown = text.normalize('NFKC').replace(/[。｡]/g, '.').replace(invisible, ' ').replace(/\s+/g, ' ').replace(ats, '@').replace(dots, '.');
  const forms = [...new Set(domains.flatMap((one) => [ownDomain(one), ownDomain(readable(one))]))].filter(Boolean)
    .map((one) => [...one].map((letter) => letter.replace(/[^\p{L}\p{N}]/u, '\\$&')).join(' ?'));
  if (!forms.length) return false;
  // Itself or a part of it (`help.example.com`), but not the start of another (`example.com.evil.test`, `example.community`).
  const after = new RegExp(`^ ?(?:[\\p{L}\\p{M}\\p{N}_-]+ ?\\. ?)*(?:${forms.join('|')})(?![\\p{L}\\p{N}]|\\.[\\p{L}\\p{N}])`, 'iu');
  return shown.split('@').slice(1).some((rest) => after.test(rest.slice(0, 600)));
}

/** An address the name gives, and how to quote it: as it is there, never put together from parts of it. */
type Claim = { address: string; written: string };

/** The addresses in a name that are not the sender's. */
function claims(name: string, address: string): Claim[] {
  const written = plain(name);
  return [...written.replace(dots, '.').matchAll(spelled)]
    .map(([raw, local, at]) => ({ address: `${local}@${at}`, written: written.includes(`${local}@${at}`) ? `${local}@${at}` : `“${written.includes(raw) ? raw : written.slice(0, 100)}”` }))
    .filter((one) => mailboxOf(one.address) !== mailboxOf(address));
}

/** Whether the name gives an address that only the reader's contacts can tell more about. */
export function namesOthers(from: string): boolean {
  const { name, address } = splitSender(from);
  return name !== address && claims(name, address).length > 0;
}

/**
 * Red when an address of the reader's own domains stands anywhere in the line,
 * and the mail is from elsewhere. What else is there ("via", "on behalf of")
 * the sender wrote as well: it explains nothing.
 */
function falseOwn(from: string, known: Known): SenderNote | null {
  const domains = known.own.map(domainOf);
  const stranger = realAddresses(from).find((one) => !domains.some((mine) => related(domainOf(one), mine)));
  if (!stranger || !namesDomain(from, domains)) return null;
  const { name, address } = splitSender(from);
  const claimed = claims(name === address ? from : name, stranger).find((one) => domains.some((mine) => related(domainOf(one.address), mine)));
  return { suspicious: true, text: `The sender calls itself ${claimed?.written ?? `“${plain(name).slice(0, 100)}”`}, but the address is ${seen(stranger)}.` };
}

/** What the name says the address is, when that is not so. */
function claim(name: string, address: string, known: Known): SenderNote | null {
  if (reversing.test(name)) return { suspicious: true, text: `The sender’s name has characters in it that turn text around, so that it can be read as something else. The address is ${seen(address)}.` };
  const domain = domainOf(address);
  const own = (one: string) => known.own.some((mine) => related(one, domainOf(mine)));
  const contact = (one: string) => known.contacts.some((theirs) => mailboxOf(theirs) === mailboxOf(one));
  const red = (what: string) => ({ suspicious: true, text: `The sender calls itself ${what}, but the address is ${seen(address)}.` });
  const blue = (what: string) => ({ suspicious: false, text: `The name gives ${what}, but this was sent from ${seen(address)}.` });

  const said = claims(name, address);
  if (!own(domain)) {
    // Another part of the contact's own organisation is not somebody else; another mailbox next to theirs can be.
    const theirs = contact(address) ? undefined : said.find((one) => contact(one.address) && (domainOf(one.address) === domain || !related(domainOf(one.address), domain)));
    if (theirs) return red(theirs.written);
    // Made to look like a domain that it is not.
    const lookalike = said.find((one) => mixesScripts(readable(domainOf(one.address))));
    if (lookalike) return red(lookalike.written);
  }
  const other = said.find((one) => !related(domainOf(one.address), domain)) ?? said.find((one) => domainOf(one.address) === domain);
  if (other) return blue(other.written);

  const [, site, last] = bare.exec(plain(name).replace(dots, '.')) ?? [];
  if (!site || related(site.toLowerCase(), domain)) return null;
  if (own(site.toLowerCase()) && !own(domain)) return red(site);
  if (mixesScripts(readable(site)) && !own(domain)) return red(site);
  if (site.toLowerCase() === address.slice(0, address.lastIndexOf('@')).toLowerCase()) return null;
  return ending.test(last) || country.test(last) ? blue(site) : null;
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

export function senderNotes(message: Pick<MessageDetail, 'from' | 'reply_to'>, known: Known): SenderNote[] {
  const { name, address } = splitSender(message.from);
  const turned = name !== address && reversing.test(name);
  const notes = [(turned ? null : falseOwn(message.from, known)) ?? (name === address ? null : claim(name, address, known)), international(address)].filter((note) => note !== null);
  // Also another mailbox of the same provider: that is where the answer goes.
  const replies = addressList(message.reply_to).map((one) => splitSender(one).address);
  const elsewhere = [...new Set(replies)].filter((one) => one.includes('@') && one.toLowerCase() !== address.toLowerCase());
  // Usual for newsletters and lists; with a false name it is not.
  if (elsewhere.length) notes.push({ suspicious: notes.some((note) => note.suspicious), text: `Replies go to ${elsewhere.map(seen).join(', ')}.` });
  return notes;
}
