// Domains as they are and as they look: what `xn--…` stands for, and whether a
// name is put together from letters of different scripts.

/** RFC 3492, for one label without its `xn--`; null when it is none. */
export function decodePunycode(text: string): string | null {
  const limit = 0x7fffffff;
  const output: number[] = [];
  const dash = text.lastIndexOf('-');
  // A label has at most 63 characters.
  if (text.length > 63 || !/^[a-z0-9-]*$/i.test(text)) return null;
  for (let i = 0; i < dash; i += 1) output.push(text.charCodeAt(i));
  let code = 128;
  let index = 0;
  let bias = 72;
  for (let at = dash > 0 ? dash + 1 : 0; at < text.length;) {
    const before = index;
    for (let weight = 1, k = 36; ; k += 36) {
      if (at >= text.length) return null;
      const digit = parseInt(text[at], 36);
      at += 1;
      // a-z are 0 to 25 and 0-9 are 26 to 35: the other way round than in base 36.
      const value = Number.isNaN(digit) ? 36 : digit < 10 ? digit + 26 : digit - 10;
      if (value >= 36 || value > (limit - index) / weight) return null;
      index += value * weight;
      const threshold = Math.min(26, Math.max(1, k - bias));
      if (value < threshold) break;
      weight *= 36 - threshold;
    }
    const length = output.length + 1;
    let delta = Math.floor((index - before) / (before === 0 ? 700 : 2));
    delta += Math.floor(delta / length);
    bias = 0;
    for (; delta > 455; bias += 36) delta = Math.floor(delta / 35);
    bias += Math.floor((36 * delta) / (delta + 38));
    code += Math.floor(index / length);
    index %= length;
    if (code > 0x10ffff || (code >= 0xd800 && code < 0xe000)) return null;
    output.splice(index, 0, code);
    index += 1;
  }
  return String.fromCodePoint(...output);
}

/** `xn--mller-kva.de` as it is read: `müller.de`. A part that cannot be decoded stays as it is. */
export const readable = (domain: string) => domain.toLowerCase().split('.')
  .map((label) => (label.startsWith('xn--') ? decodePunycode(label.slice(4))?.toLowerCase() ?? label : label)).join('.');

const scripts = {
  Latin: /\p{Script=Latin}/u, Greek: /\p{Script=Greek}/u, Cyrillic: /\p{Script=Cyrillic}/u, Armenian: /\p{Script=Armenian}/u,
  Hebrew: /\p{Script=Hebrew}/u, Arabic: /\p{Script=Arabic}/u, Cherokee: /\p{Script=Cherokee}/u,
  Han: /\p{Script=Han}/u, Hiragana: /\p{Script=Hiragana}/u, Katakana: /\p{Script=Katakana}/u, Hangul: /\p{Script=Hangul}/u, Bopomofo: /\p{Script=Bopomofo}/u,
};
/** Written together in Chinese, Japanese and Korean, and with Latin letters. */
const eastAsian = ['Latin', 'Han', 'Hiragana', 'Katakana', 'Hangul', 'Bopomofo'];

/** Whether one part of a domain has letters of scripts that nobody writes in one word (`bаnk` with a Cyrillic а). */
export const mixesScripts = (domain: string) => domain.split('.').some((label) => {
  const used = Object.entries(scripts).filter(([, letters]) => letters.test(label)).map(([name]) => name);
  return used.length > 1 && !used.every((name) => eastAsian.includes(name));
});

/** What one organisation has: `shop.example`, or `shop.co.uk`. Known by its form, not from a list. */
function ownDomain(domain: string): string {
  const labels = domain.split('.');
  const shared = labels.length > 2 && labels[labels.length - 1].length === 2 && /^(?:com?|org?|net?|gov|govt|gob|edu|ac|sch|mil|gv|go|gr|ltd|plc|me|nhs|police)$/.test(labels[labels.length - 2]);
  return labels.slice(shared ? -3 : -2).join('.');
}

/** `mail.shop.example`, `news.shop.example` and `shop.example` belong together. */
export const related = (a: string, b: string) => a === b || ownDomain(readable(a)) === ownDomain(readable(b));

/** The name an organisation has under every ending: `amazon` of `mail.amazon.co.uk`. */
export const brand = (domain: string) => ownDomain(readable(domain)).split('.')[0];
