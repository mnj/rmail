// What is odd about a message's sender, from the message itself. The name in
// front of an address is whatever the sender typed; these are the ways it is
// used to pass for somebody else. Red is for what cannot be right, such as an
// address of the reader's own organisation in front of one from elsewhere. An
// address of others there is ordinary (help desks, lists, shared documents),
// and a warning on ordinary mail teaches people not to look.
import { Folder, Identity, MessageDetail, addressList, brief, splitAddress } from '../types';
import { mixesScripts, ownDomain, readable, related } from './domains';

export type SenderNote = { text: string; suspicious: boolean };
/** Addresses the reader knows: their own, and those of their contacts. */
export type Known = { own: string[]; contacts: string[] };
/** The reader's own addresses, and those of mailboxes shared with them: they work with the people there. */
export const ownAddresses = (address: string, identities: Identity[] | null, folders: Folder[]): string[] =>
  [...new Set([address, ...(identities ?? []).map((one) => one.email), ...folders.flatMap((one) => one.owner ?? [])])];

/** A line longer than this is not looked at; nobody's name and address are. */
const MAX_LINE = 20000;
/** Nor one that is longer than this without what shows nothing: work on a message has an end, and what is not looked at is said. */
const MAX_SHOWN = 2000;

/** Characters that show nothing: directions, joiners, fillers, controls, and the braille blank. */
const invisible = /[\p{Cf}\p{Default_Ignorable_Code_Point}\u2800]|(?!\s)\p{Cc}/gu;
/** What stands for them while a line is looked at: the letters around it belong together, or not. */
const GAP = '\u200b';
/** An address in a sentence: what does not show in it is made to, and cannot turn the sentence around. */
const seen = (text: string) => brief(text.replace(invisible, '\ufffd'), 320);
/** These turn the text after them around, letter by letter: `moc.knab@olleh` reads as an address. No language needs them. */
const reversing = /[\u202d\u202e]/;
/** An address line as it was written, without the marks that would turn it, and the address in it, around. */
export const straight = (line: string) => line.replace(/[\u202d\u202e]/g, '\ufffd');

const blanks = (text: string) => text.replace(/[\s\u200b]{2,}/g, (run) => (/\s/.test(run) ? ' ' : GAP));

/**
 * A line as it looks: full-width and other forms of a letter are that letter,
 * all blanks are one, all dashes a hyphen. Null when it is too long.
 *
 * Every step takes time by the length of the line and no more. Normalizing
 * does not: it sorts the marks on a letter, so of those only a few are kept,
 * and it comes after the limit.
 */
function look(line: string): string | null {
  if (line.length > MAX_LINE) return null;
  const short = blanks(line.replace(/\\(.)/gsu, '$1').replace(invisible, GAP)).replace(/([\p{M}\uff9e\uff9f]{4})[\p{M}\uff9e\uff9f]+/gu, '$1').trim();
  if (short.length > MAX_SHOWN) return null;
  return blanks(short.normalize('NFKC').replace(/。/g, '.').replace(/[\p{Pd}\u02d7\u2043\u2212]/gu, '-')).trim();
}

/** `ceo[at]example(dot)com` as what it stands for. */
const spelled = (text: string) => text.replace(/[[({<][ \u200b]?(?:a\u200b?t|@)[ \u200b]?[\])}>]/gi, '@').replace(/[ \u200b]?[[({][ \u200b]?dot[ \u200b]?[\])}][ \u200b]?/gi, '.');
/** Dots at another height. Between words they are ordinary, so they count only where one of the reader's domains is looked for. */
const middleDots = /[\u00b7\u2022\u2027\u2219\u22c5\u30fb]/g;
/** A name that is a domain and nothing else. */
const bare = /^(?:www\.)?((?:[\p{L}\p{M}\p{N}-]+\.)+([\p{L}\p{M}\p{N}-]{2,}))$/iu;
/** Endings that are not surnames or file types; those of countries can be (`anna.li`). */
const ending = /^(?:com|net|org|info|biz|gov|edu|mil|int|bank|shop|online|xn--.+)$/i;
const country = /^(?!js$)[a-z]{2}$/i;

const domainOf = (address: string) => address.slice(address.lastIndexOf('@') + 1).toLowerCase().replace(/\.$/, '');
/** Without a tag: `jo+news@…` is Jo. */
const mailboxOf = (address: string) => {
  const local = address.slice(0, address.lastIndexOf('@')).toLowerCase();
  const tag = local.indexOf('+');
  return `${tag < 0 ? local : local.slice(0, tag)}@${readable(domainOf(address))}`;
};

/** Whether a text is an address and nothing else. */
export const isAddress = (text: string) => text.length <= 320 && /^(?:"[^"]*"|[^\s<>()",;:@]+)@[^\s<>()",;:@]+$/.test(text);

/**
 * The name and the address of a sender, for what is shown and for what is said
 * about it. A comment after the address (`jo@x.example (Jo Doe)`) is a name
 * like the one before it, and the last address in angle brackets is the
 * address, whatever is in front of it. Of an endless line both ends are taken:
 * the name is at one and the address at the other.
 */
export function splitSender(from: string): { name: string; address: string } {
  const text = (from.length > MAX_LINE ? `${from.slice(0, MAX_SHOWN)} … ${from.slice(-MAX_SHOWN)}` : from).trim();
  const commented = text.endsWith(')') ? /^([^()]*<[^<>]*>|"[^"]*"\s*<[^<>]*>|[^\s()<>@]+@[^\s()<>]+)\s*(\(.*\))$/s.exec(text) : null;
  const line = commented ? commented[1].trim() : text;
  let { name, address } = splitAddress(line);
  const open = line.lastIndexOf('<');
  if (address === line && line.endsWith('>') && line.slice(open, -1).includes('@')) {
    address = line.slice(open + 1, -1);
    name = line.slice(0, open).trim() || address;
  }
  if (name === address) name = address.trim();
  address = address.trim();
  if (!commented) return { name, address };
  return { name: name === address ? commented[2].slice(1, -1).trim() || address : `${name} ${commented[2]}`, address };
}

/**
 * The addresses a line gives as addresses, not in a quoted name or a comment:
 * usually one. Between two commas those in angle brackets are the addresses,
 * and other words are a name.
 */
function addressesIn(line: string): string[] {
  /** The line without quoted names and comments; a quoted mailbox (`"jo doe"@x.example`) is one piece. */
  const pieces: string[] = [];
  const comments: number[] = [];
  // Once a quote has no end, no later one has.
  let quotes = true;
  for (let at = 0; at < line.length; at += 1) {
    const char = line[at];
    if (char === '"' && quotes) {
      let end = at + 1;
      while (end < line.length && line[end] !== '"') end += line[end] === '\\' ? 2 : 1;
      if (end >= line.length) { quotes = false; continue; }
      if (line[end + 1] === '@') pieces.push(line.slice(at, end + 1));
      at = end;
    } else if (char === '(') {
      comments.push(pieces.length);
      pieces.push(' ');
    } else if (char === ')' && comments.length) {
      pieces.length = comments.pop()!;
    } else {
      pieces.push(char);
    }
  }
  const found: string[] = [];
  let angled: string[] = [];
  let words: string[] = [];
  let word: string[] = [];
  let inside = false;
  const endWord = () => {
    const text = word.join('');
    word = [];
    if (isAddress(text)) (inside ? angled : words).push(text);
  };
  const endPart = () => {
    endWord();
    found.push(...(angled.length ? angled : words.slice(0, 1)));
    angled = [];
    words = [];
  };
  for (const piece of pieces) {
    if (piece === '<') { endWord(); inside = true; }
    else if (piece === '>') { endWord(); inside = false; }
    else if (piece === ',' || piece === ';') endPart();
    else if (!/^\s$/.test(piece)) word.push(piece);
    else if (!inside) endWord();
  }
  endPart();
  return found;
}

/** The address that a line is from, if it gives a proper one: the one that is shown, or else the last. */
function realAddress(from: string): string | undefined {
  const { address } = splitSender(from);
  if (isAddress(address)) return address;
  return from.length > MAX_LINE ? undefined : addressesIn(from).at(-1);
}

/** A message's sender for an address book: the address is one, or empty. */
export function senderContact(from: string): { name: string; email: string } {
  const address = realAddress(from) ?? '';
  return { name: brief(splitSender(from).name, 160), email: address.replace(invisible, '') === address ? address : '' };
}

const isBlank = (char: string | undefined) => char === ' ' || char === GAP;
const isLetter = (char: string) => /[\p{L}\p{N}]/u.test(char);
const inLabel = (char: string) => /[\p{L}\p{M}\p{N}_-]/u.test(char);
/** The letter at a place, whole. */
const charAt = (text: string, at: number) => (at < text.length ? String.fromCodePoint(text.codePointAt(at)!) : '');
/** Where the letters of a label that begins here end. */
function labelEnd(text: string, from: number): number {
  let at = from;
  for (let char = charAt(text, at); char && (inLabel(char) || char === GAP); char = charAt(text, at)) at += char.length;
  return at;
}

/** Whether `domain` stands at a place in `text`, with blanks between its letters or not, and ends there. */
function standsAt(text: string, from: number, domain: string): boolean {
  let at = from;
  for (const char of domain) {
    while (at > from && isBlank(text[at])) at += 1;
    if (!text.startsWith(char, at)) return false;
    at += char.length;
  }
  // `example.community`, `example.com.evil.test` and `example.com-shop.test` are others; `example.com-PayPal` is not one.
  if (text[at] === '-' || text[at] === '_') {
    at = labelEnd(text, at);
    return !(text[at] === '.' && isLetter(charAt(text, at + 1)));
  }
  return !isLetter(charAt(text, at)) && !(text[at] === '.' && isLetter(charAt(text, at + 1)));
}

/** Whether one of the `domains`, or a part of it (`help.example.com`), stands after an at sign in a line as it looks, or as it is spelled out. */
const namesDomain = (line: string, domains: string[]) => [line, spelled(line)].some((text) => hasDomain(text.replace(middleDots, '.').toLowerCase(), domains));
function hasDomain(text: string, domains: string[]): boolean {
  const wanted = [...new Set(domains.flatMap((one) => [one, readable(one)]).flatMap((one) => [one, ownDomain(one)]).map((one) => one.normalize('NFKC').toLowerCase()))].filter(Boolean);
  for (let sign = text.indexOf('@'); sign >= 0; sign = text.indexOf('@', sign + 1)) {
    let at = sign + 1;
    while (at < text.length && /[\s\u200b"'“”‘’«»()<>[\]{}*|`]/.test(text[at])) at += 1;
    for (;;) {
      const start = at;
      if (wanted.some((domain) => standsAt(text, start, domain))) return true;
      at = labelEnd(text, start);
      if (at === start) break;
      if (isBlank(text[at])) at += 1;
      if (text[at] !== '.') break;
      at += 1;
      if (isBlank(text[at])) at += 1;
    }
  }
  return false;
}

/** An address the name gives, and how to quote it: as it is there, never put together from parts of it. */
type Claim = { address: string; written: string };

/** The addresses in a name that are not the sender's. */
function claims(name: string, address: string): Claim[] {
  const line = look(name) ?? '';
  const found: Claim[] = [];
  // What does not show can be in a word, or between two.
  for (const text of new Set([line.replaceAll(GAP, ''), line.replaceAll(GAP, ' ')])) {
    const whole = spelled(text);
    for (let sign = whole.indexOf('@'); sign >= 0; sign = whole.indexOf('@', sign + 1)) {
      const end = whole[sign - 1] === ' ' ? sign - 1 : sign;
      let start = end;
      while (start > 0 && !/[\s<>"'(),;:@[\]{}]/.test(whole[start - 1])) start -= 1;
      const first = whole[sign + 1] === ' ' ? sign + 2 : sign + 1;
      let last = first;
      for (let char = charAt(whole, last); char && (char === '.' || (char !== '_' && inLabel(char))); char = charAt(whole, last)) last += char.length;
      const labels = whole.slice(first, last).split('.');
      const empty = labels.indexOf('');
      if (empty >= 0) labels.length = empty;
      // `12.30` is a time.
      while (labels.length > 1 && !(labels[labels.length - 1].length > 1 && /\p{L}/u.test(labels[labels.length - 1]))) labels.pop();
      if (start === end || labels.length < 2) continue;
      const given = `${whole.slice(start, end)}@${labels.join('.')}`;
      found.push({ address: given, written: text.includes(given) ? given : `“${brief(text, 100)}”` });
    }
  }
  return found.filter((one) => mailboxOf(one.address) !== mailboxOf(address));
}

/** Whether the name gives an address that only the reader's contacts can tell more about. */
export function namesOthers(from: string): boolean {
  try {
    const { name, address } = splitSender(from);
    return name !== address && claims(name, address).length > 0;
  } catch {
    return false;
  }
}

/** The mailboxes of an address book, which can be a long one, for as long as it is that one. */
const mailboxes = new WeakMap<string[], Set<string>>();
function mailboxesOf(addresses: string[]): Set<string> {
  const known = mailboxes.get(addresses) ?? new Set(addresses.map(mailboxOf));
  mailboxes.set(addresses, known);
  return known;
}

/** What the name says the address is, when that is not so, and what else the line is odd in. */
function claim(from: string, known: Known): SenderNote | null {
  const { name, address } = splitSender(from);
  const real = realAddress(from);
  // Only ever an address that the line gives as one: anything else there is what the sender wants to be read.
  const but = real ? `the address is ${seen(real)}` : 'the line gives no proper address';
  if (name !== real && reversing.test(name)) return { suspicious: true, text: `The sender’s name has characters in it that turn text around, so that it can be read as something else${real ? `. The address is ${seen(real)}` : ''}.` };
  const line = look(from);
  if (line === null) return { suspicious: true, text: `The sender line is unusually long, so not all of it was checked. Do not trust the name in it${real ? `: ${but}` : ''}.` };

  const domain = real ? domainOf(real) : '';
  const mine = known.own.map(domainOf);
  const own = (one: string) => mine.some((other) => related(one, other));
  const red = (what: string) => ({ suspicious: true, text: `The sender calls itself ${what}, but ${but}.` });
  const said = name === address ? [] : claims(name, real ?? address);
  if (!own(domain)) {
    // What else is there ("via", "on behalf of") the sender wrote as well: it explains nothing.
    if (namesDomain(line, mine)) {
      const claimed = (said.length ? said : claims(from, real ?? '')).find((one) => own(domainOf(one.address)));
      return red(claimed?.written ?? `“${brief((look(name) ?? '').replaceAll(GAP, ''), 100)}”`);
    }
    // Another part of the contact's own organisation is not somebody else; another mailbox next to theirs can be.
    const contacts = mailboxesOf(known.contacts);
    const contact = (one: string) => contacts.has(mailboxOf(one));
    const theirs = contact(real ?? address) ? undefined : said.find((one) => contact(one.address) && (domainOf(one.address) === domain || !related(domainOf(one.address), domain)));
    if (theirs) return red(theirs.written);
    // Made to look like a domain that it is not.
    const lookalike = said.find((one) => mixesScripts(readable(domainOf(one.address))));
    if (lookalike) return red(lookalike.written);
  }
  const all = [...new Map(addressesIn(from).map((one) => [one.toLowerCase(), one])).values()];
  if (all.length > 1) return { suspicious: false, text: `The sender line gives several addresses: ${listed(all)}.` };
  const blue = (what: string) => ({ suspicious: false, text: `The name gives ${what}, but ${real ? `this was sent from ${seen(real)}` : but}.` });
  const other = said.find((one) => !related(domainOf(one.address), domain)) ?? said.find((one) => domainOf(one.address) === domain);
  if (other) return blue(other.written);

  const [, site, last] = (name !== address && bare.exec(spelled((look(name) ?? '').replaceAll(GAP, '')))) || [];
  if (site && !related(site.toLowerCase(), domain)) {
    if (!own(domain) && (own(site.toLowerCase()) || mixesScripts(readable(site)))) return red(brief(site, 100));
    if (site.toLowerCase() !== address.slice(0, address.lastIndexOf('@')).toLowerCase() && (ending.test(last) || country.test(last))) return blue(brief(site, 100));
  }
  return null;
}

/** Some of many. */
const listed = (addresses: string[]) => `${addresses.slice(0, 5).map(seen).join(', ')}${addresses.length > 5 ? ` and ${addresses.length - 5} more` : ''}`;

/** A domain in other letters than a to z. Most are what they seem. */
function international(address: string): SenderNote | null {
  const domain = domainOf(address);
  if (address.replace(invisible, '') !== address) return { suspicious: true, text: `The address ${seen(address)} has characters in it that do not show.` };
  const shown = readable(domain);
  if (!/[^\x00-\x7f]/.test(shown)) return null;
  if (mixesScripts(shown) || look(domain) !== domain.normalize('NFC')) return { suspicious: true, text: `The address ${seen(address)} mixes letters that look alike. Check it before you trust it.` };
  return { suspicious: false, text: `The sender’s domain is ${shown}, which has other letters than a to z${shown === domain ? '' : ` (${domain})`}.` };
}

function examine(message: Pick<MessageDetail, 'from' | 'reply_to'>, known: Known): SenderNote[] {
  const real = realAddress(message.from);
  const notes = [claim(message.from, known), real ? international(real) : null].filter((note) => note !== null);
  // Also another mailbox of the same provider: that is where the answer goes.
  const replies = addressList(message.reply_to.slice(0, MAX_LINE)).map((one) => splitSender(one).address);
  const elsewhere = [...new Set(replies)].filter((one) => one.includes('@') && one.toLowerCase() !== (real ?? splitSender(message.from).address).toLowerCase());
  // Usual for newsletters and lists; with a false name it is not.
  if (elsewhere.length) notes.push({ suspicious: notes.some((note) => note.suspicious), text: `Replies go to ${listed(elsewhere)}.` });
  return notes;
}

/** What there is to say about a message's sender. A line that this cannot cope with does not keep the message from being read. */
export function senderNotes(message: Pick<MessageDetail, 'from' | 'reply_to'>, known: Known): SenderNote[] {
  try {
    return examine(message, known);
  } catch {
    return [{ suspicious: false, text: 'The sender of this message could not be checked.' }];
  }
}
