// The signature in a message being written, which changes with the sender.
// Texts are put together line by line: `replace` would take `$&` in a
// signature for something else.

import { Identity } from './types';

export const FORWARDED = '---------- Forwarded message ----------';

const block = (signature: string) => (signature ? ['-- ', ...signature.split('\n')] : []);

export const signatureText = (identity?: Identity) => block(identity?.text_signature ?? '').map((line, index) => (index ? `\n${line}` : `\n\n${line}`)).join('');

/** The line where the message begins that is answered or forwarded; their number when there is none. */
function quoteAt(lines: string[]): number {
  const at = lines.findIndex((line) => line.startsWith('>') || line === FORWARDED);
  if (at < 0) return lines.length;
  return at > 0 && lines[at].startsWith('>') && lines[at - 1].endsWith(':') ? at - 1 : at;
}

/**
 * The lines before and after the signature, which is one of `known`: a draft
 * does not say whose it has, and may have lost the blanks at the ends of
 * lines. What is quoted is not looked at.
 */
export function aroundSignature(text: string, known: string[]): { before: string[]; after: string[] } | null {
  const lines = text.split('\n');
  const own = lines.slice(0, quoteAt(lines)).map((line) => line.trimEnd());
  // The longest first, as one can begin like another.
  const blocks = known.map((one) => block(one).map((line) => line.trimEnd())).filter((one) => one.length).sort((a, b) => b.length - a.length);
  for (let at = own.indexOf('--'); at >= 0; at = own.indexOf('--', at + 1)) {
    const found = blocks.find((one) => one.every((line, index) => own[at + index] === line));
    if (found) return { before: lines.slice(0, at), after: lines.slice(at + found.length) };
  }
  return null;
}

/**
 * `text` with the signature `next`, or none, in place of the one of `known`
 * that it has; without one, above what is quoted. One that is written
 * differently is the user's own, and stays the only one.
 */
export function withSignature(text: string, known: string[], next: string): string {
  const signature = block(next);
  const around = aroundSignature(text, known);
  if (around) {
    const { before, after } = around;
    // Without a signature the empty line above it is one too many; and there is a line to write in above one.
    if (!signature.length && before.at(-1) === '') before.pop();
    if (signature.length && !before.length) before.push('', '');
    return [...before, ...signature, ...after].join('\n');
  }
  if (!signature.length) return text;
  const lines = text.split('\n');
  const quote = quoteAt(lines);
  if (lines.slice(0, quote).some((line) => line.trimEnd() === '--')) return text;
  const at = quote < lines.length && quote > 0 && lines[quote - 1] === '' ? quote - 1 : quote;
  return [...lines.slice(0, at), '', ...signature, ...lines.slice(at)].join('\n');
}

/** Without blanks, of which some go with the storing. */
const flat = (node: Node | null) => (node?.textContent ?? '').replace(/\s+/g, '');

/**
 * The same for a document. Its signature is marked, but the mark goes when it
 * is stored as a draft: then it is what stands under "-- " as in one of `known`.
 */
export function changeSignature(doc: Document, known: string[], next: string): void {
  const blocks = Array.from(doc.querySelectorAll('div'));
  const quote = doc.querySelector('blockquote[type="cite"]') ?? blocks.find((one) => one.textContent === FORWARDED) ?? null;
  const own = (one: Element) => !quote || (!quote.contains(one) && Boolean(quote.compareDocumentPosition(one) & Node.DOCUMENT_POSITION_PRECEDING));
  const texts = known.map((html) => flat(new DOMParser().parseFromString(html, 'text/html').body)).filter(Boolean);
  const old = doc.querySelector('[data-rmail-signature]')
    ?? blocks.find((one) => own(one) && flat(one.firstElementChild) === '--' && texts.includes(flat(one)));
  const intro = quote?.previousElementSibling;
  if (old) old.outerHTML = next;
  else if (blocks.some((one) => own(one) && flat(one) === '--')) return;
  else if (quote) (quote.tagName === 'BLOCKQUOTE' && intro?.textContent?.trim().endsWith(':') ? intro : quote).insertAdjacentHTML('beforebegin', next);
  else doc.body.insertAdjacentHTML('beforeend', next);
}
