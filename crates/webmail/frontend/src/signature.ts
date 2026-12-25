// The signature in a message being written, which changes with the sender.
// Texts are put together line by line: `replace` would take `$&` in a
// signature for something else.

import { Identity } from './types';

export const FORWARDED = '---------- Forwarded message ----------';

const block = (signature: string) => (signature ? ['-- ', ...signature.split('\n')] : []);

export const signatureText = (identity?: Identity) => block(identity?.text_signature ?? '').map((line, index) => (index ? `\n${line}` : `\n\n${line}`)).join('');

/** The line that `test` finds, or their number. */
const firstLine = (lines: string[], test: (line: string) => boolean) => {
  const at = lines.findIndex(test);
  return at < 0 ? lines.length : at;
};
const isQuoted = (line: string) => line.startsWith('>');
/** Nothing after this line is the user's own for sure. */
const forwardAt = (lines: string[]) => firstLine(lines, (line) => !isQuoted(line) && line.includes(FORWARDED));

/**
 * The lines before and after the signature, which is one of `known`: a draft
 * does not say whose it has, and may have lost the blanks at the ends of
 * lines. Not when there are two, as it is not certain then which one is meant;
 * nor when one that is there begins like a longer one that is there too, unless
 * the longer one is that of the sender (`last`): the lines that it has more can
 * be the user's own.
 */
export function aroundSignature(text: string, known: string[], last: string | null): { before: string[]; after: string[] } | null {
  const lines = text.split('\n');
  const own = lines.slice(0, forwardAt(lines)).map((line) => line.trimEnd());
  const trimmed = (signature: string) => block(signature).map((line) => line.trimEnd());
  // The longest first, as one can begin like another.
  const blocks = known.map(trimmed).filter((one) => one.length).sort((a, b) => b.length - a.length);
  const found: { at: number; length: number; certain: boolean }[] = [];
  for (let at = own.indexOf('--'), length = 0; at >= 0 && found.length < 2; at = own.indexOf('--', at + (length || 1))) {
    const fits = blocks.filter((one) => one.every((line, index) => own[at + index] === line));
    length = fits[0]?.length ?? 0;
    if (length) found.push({ at, length, certain: fits.at(-1)!.length === length || trimmed(last ?? '').join('\n') === fits[0].join('\n') });
  }
  if (found.length !== 1 || !found[0].certain) return null;
  const [{ at, length }] = found;
  return { before: lines.slice(0, at), after: lines.slice(at + length) };
}

/**
 * `text` with the signature `next`, or none, in place of the one of `known`
 * that it has. What the user wrote and what is quoted is never touched: where
 * it is not certain which text is the signature, all stays as it is. One is
 * added, above what is quoted, only when the sender before had none (`last`,
 * which is null when that is not known): otherwise the user has changed it or
 * taken it out.
 */
export function withSignature(text: string, known: string[], last: string | null, next: string): string {
  const signature = block(next);
  const around = aroundSignature(text, known, last);
  if (around) {
    const { before, after } = around;
    // Without a signature the empty line above it is one too many; and there is a line to write in above one.
    if (!signature.length && before.at(-1) === '') before.pop();
    if (signature.length && !before.length) before.push('', '');
    return [...before, ...signature, ...after].join('\n');
  }
  if (!signature.length || last !== '') return text;
  const lines = text.split('\n');
  const own = lines.slice(0, forwardAt(lines));
  const quote = firstLine(own, isQuoted);
  // One that is written differently, wherever it is; or text below the quote, which may be no quote then.
  if (own.some((line) => line.trimEnd() === '--') || own.slice(quote).some((line) => line.trim() && !isQuoted(line))) return text;
  let at = quote < own.length && own[quote - 1]?.endsWith(':') ? quote - 1 : quote;
  if (at < lines.length && lines[at - 1] === '') at -= 1;
  return [...lines.slice(0, at), '', ...signature, ...lines.slice(at)].join('\n');
}

/** What is in there: the text without blanks, of which some go with the storing, and what is no text. */
const flat = (node: Node) => (node.textContent ?? '').replace(/\s+/g, '');
const media = (node: Node) => (node.nodeType === Node.ELEMENT_NODE ? [node as Element, ...(node as Element).querySelectorAll('*')] : [])
  .filter((one) => one.matches('a[href], img, picture, video, audio, object, svg, input, hr, table'))
  .map((one) => `\n${one.tagName} ${(one as HTMLAnchorElement).href ?? (one as HTMLImageElement).src ?? ''}`).join('');
const parsed = (html: string) => Array.from(new DOMParser().parseFromString(html, 'text/html').body.childNodes);

/**
 * What stands in `one` after the signature it begins with, or null when that is
 * none of `known`, or was edited. As in a text it is not certain which one that
 * is when it begins like a longer one, unless that is the one of the sender.
 */
function afterSignature(one: Element, known: Set<string>, longest: number, last: string): { rest: Node[]; certain: boolean } | null {
  const nodes = Array.from(one.childNodes);
  let found: { rest: Node[]; certain: boolean; key: string } | null = null;
  let [written, more] = ['', ''];
  for (const [index, node] of nodes.entries()) {
    written += flat(node); more += media(node);
    if (written.length > longest) break;
    const key = written + more;
    // The longest, as one can begin like another; an empty line at its end belongs to it.
    if (known.has(key)) found = { rest: nodes.slice(index + 1), certain: key === last || !found || (found.certain && found.key === key), key };
  }
  return found;
}

/**
 * The same for a document. The mark of a signature goes when it is stored as a
 * draft; and what is typed under it is in the marked block too, and stays.
 */
export function changeSignature(doc: Document, known: string[], last: string | null, next: string): void {
  const texts: Text[] = [];
  const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) if (!walker.currentNode.parentElement?.closest('blockquote')) texts.push(walker.currentNode as Text);
  const forward = texts.find((one) => one.data.includes(FORWARDED));
  const isOwn = (one: Node) => !forward || (!one.contains(forward) && Boolean(forward.compareDocumentPosition(one) & Node.DOCUMENT_POSITION_PRECEDING));
  const divs = Array.from(doc.querySelectorAll('div')).filter((one) => !one.closest('blockquote') && isOwn(one));

  const read = (one: Node) => ({ written: flat(one), more: media(one) });
  const signatures = known.flatMap(parsed).map(read).filter((one) => one.written);
  const senders = parsed(last ?? '').map(read).map((one) => one.written + one.more).join('');
  const keys = new Set(signatures.map((one) => one.written + one.more));
  const longest = Math.max(0, ...signatures.map((one) => one.written.length));
  const all = divs.flatMap((one) => { const found = afterSignature(one, keys, longest, senders); return found ? [{ one, ...found }] : []; });
  // A block around it alone begins with it just the same.
  const found = all.filter(({ one }) => !all.some((other) => other.one !== one && one.contains(other.one)));
  if (found.length === 1) {
    if (!found[0].certain) return;
    found[0].one.replaceWith(...parsed(next), ...found[0].rest);
    return;
  }
  if (last !== '' || divs.some((one) => one.hasAttribute('data-rmail-signature')) || texts.some((one) => isOwn(one) && one.data.trim() === '--')) return;

  // Above what is quoted or forwarded, whichever comes first.
  const quote = doc.querySelector('blockquote[type="cite"]');
  if (quote && isOwn(quote)) {
    const intro = quote.previousElementSibling;
    (intro?.textContent?.trim().endsWith(':') ? intro : quote).before(...parsed(next));
  } else if (forward) {
    let line: Text | Element = forward;
    while (line.parentElement && line.parentElement !== doc.body && line.parentElement.textContent?.trim() === forward.data.trim()) line = line.parentElement;
    line.before(...parsed(next));
  } else {
    doc.body.append(...parsed(next));
  }
}
