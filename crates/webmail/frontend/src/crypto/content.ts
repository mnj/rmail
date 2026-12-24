// The content of a decrypted message, made harmless: for the reading pane, and
// for the editor when the user goes on writing one of their own.
import DOMPurify from 'dompurify';
import { Shown, bytesToBinary } from './mime';

// No decrypted content may load anything (EFAIL-style exfiltration, read
// receipts): a strict policy in the document, and the attributes and
// elements that would load removed besides.
export const CONTENT_CSP = "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; font-src data:; media-src 'none'; form-action 'none'";
const purifier = DOMPurify(window);
purifier.addHook('uponSanitizeAttribute', (_node, data) => {
  // Nothing decrypted loads from elsewhere (no tracking, nothing leaks).
  if ((data.attrName === 'src' || data.attrName === 'background') && !/^(data:|blob:)/i.test(data.attrValue)) data.keepAttr = false;
  if (data.attrName === 'style' && /url\s*\(/i.test(data.attrValue)) data.keepAttr = false;
});

/** The body of its page, with the images that came with it in their places. */
export function cleanHtml(shown: Shown): string {
  let body = shown.html ?? '';
  for (const attachment of shown.attachments) {
    if (!attachment.contentId) continue;
    const url = `data:${attachment.mimeType};base64,${btoa(bytesToBinary(attachment.content))}`;
    body = body.split(`cid:${attachment.contentId}`).join(url);
  }
  return purifier.sanitize(body, {
    WHOLE_DOCUMENT: false,
    FORBID_TAGS: ['form', 'input', 'button', 'textarea', 'select', 'iframe', 'object', 'embed', 'meta', 'link', 'base', 'script', 'style', 'video', 'audio', 'source', 'picture'],
    FORBID_ATTR: ['srcset', 'poster', 'background', 'ping', 'formaction'],
  });
}

/** The message as it was sent. */
export async function fetchRaw(folder: string, uid: number): Promise<string> {
  const res = await fetch(`/api/folders/${encodeURIComponent(folder)}/messages/${uid}/raw`, { credentials: 'same-origin', headers: { 'X-Rmail-Webmail': '1' } });
  if (!res.ok) throw new Error('The message could not be loaded.');
  return bytesToBinary(new Uint8Array(await res.arrayBuffer()));
}
