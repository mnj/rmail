// MIME pieces for signed and encrypted mail (RFC 1847, RFC 3156 for
// OpenPGP, RFC 8551 for S/MIME): finding the exact signed bytes, and
// wrapping a body the server built into a signed or encrypted one.
//
// Messages are handled as "binary strings" (one char per byte), so the
// bytes a signature covers stay exactly as received.

export function bytesToBinary(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 0x8000) out += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return out;
}

export function binaryToBytes(text: string): Uint8Array {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i) & 0xff;
  return out;
}

/** Text with every line ending CRLF. */
export function crlf(text: string): string {
  return text.replace(/\r?\n/g, '\r\n');
}

type Entity = { headers: Map<string, string>; body: string };

/** Signatures and encryption around one another that are opened. The server takes off as many signatures (`MAX_LAYERS` in signed.rs). */
export const MAX_LAYERS = 4;

/** Split an entity into its (unfolded, lower-cased) headers and body. Of two with the same name the first one counts, as on the server. */
export function parseEntity(text: string): Entity {
  // A part can begin with the empty line, and so have no header.
  const match = /^\r?\n/.exec(text) ?? /\r?\n\r?\n/.exec(text);
  const head = match ? text.slice(0, match.index) : text;
  const body = match ? text.slice(match.index + match[0].length) : '';
  const headers = new Map<string, string>();
  let last: string | null = null;
  head.split(/\r?\n/).forEach((line, index) => {
    if (index && /^[ \t]/.test(line)) {
      if (last) headers.set(last, `${headers.get(last)} ${line.trim()}`);
      return;
    }
    const name = line.slice(0, Math.max(0, line.indexOf(':'))).trim().toLowerCase();
    last = name && !headers.has(name) ? name : null;
    if (last) headers.set(last, line.slice(line.indexOf(':') + 1).trim());
  });
  return { headers, body };
}

/** A parameter of a header value (`boundary`, `protocol`...), read as the server does: of two with the same name the last one counts. */
export function param(value: string | undefined, wanted: string): string | undefined {
  let found: string | undefined;
  if (!value) return found;
  const after = (at: number) => { const next = value.indexOf(';', at); return next < 0 ? value.length : next + 1; };
  for (let at = after(0); at < value.length;) {
    const equals = value.indexOf('=', at);
    if (equals < 0) break;
    const name = value.slice(at, equals).trim().replace(/^;+/, '').trim().toLowerCase();
    at = equals + 1;
    while (/\s/.test(value[at] ?? '')) at += 1;
    let given = '';
    if (value[at] === '"') {
      // What looks like another parameter in the quotes is none.
      for (at += 1; at < value.length && value[at] !== '"'; at += 1) {
        if (value[at] === '\\') at += 1;
        given += value[at] ?? '';
      }
      at = after(at + 1);
    } else {
      const start = at;
      at = after(at);
      given = value.slice(start, value[at - 1] === ';' ? at - 1 : at).trim();
    }
    if (name === wanted) found = given;
  }
  return found;
}

/** The parts of a multipart body, each exactly as it stands between the delimiters. */
export function multipartParts(entity: Entity): string[] {
  const boundary = param(entity.headers.get('content-type'), 'boundary');
  if (!boundary) return [];
  const delimiter = `--${boundary}`;
  const body = entity.body;
  const parts: string[] = [];
  let at = body.startsWith(delimiter) ? 0 : body.indexOf(`\n${delimiter}`);
  if (at < 0) return [];
  if (at > 0) at += 1;
  for (;;) {
    const lineEnd = body.indexOf('\n', at);
    if (lineEnd < 0) break;
    if (body.slice(at + delimiter.length, at + delimiter.length + 2) === '--') break;
    const next = body.indexOf(`\n${delimiter}`, lineEnd);
    if (next < 0) {
      // The last one may have no delimiter after it.
      if (lineEnd + 1 < body.length) parts.push(body.slice(lineEnd + 1));
      break;
    }
    // The line break before a delimiter belongs to the delimiter.
    const end = body[next - 1] === '\r' ? next - 1 : next;
    parts.push(body.slice(lineEnd + 1, Math.max(lineEnd + 1, end)));
    at = next + 1;
  }
  return parts;
}

/** The decoded body of an entity (base64 or as it is), as a binary string. What follows the end of base64 is not part of it. */
export function decodedBody(entity: Entity): string {
  const encoding = (entity.headers.get('content-transfer-encoding') || '').toLowerCase();
  if (encoding === 'base64') {
    const digits = entity.body.split('=', 1)[0].replace(/[^A-Za-z0-9+/]/g, '');
    return atob(digits.length % 4 === 1 ? digits.slice(0, -1) : digits);
  }
  return entity.body;
}

const SIGNATURES = { 'pgp-signed': /^application\/pgp-signature$/, 'smime-signed': /^application\/(x-)?pkcs7-signature$/ };

/**
 * A detached signature's two halves, the signed part and the signature, and
 * the parts after them, which are not signed. Null when it is not built like
 * that: the signature is the second part and says so.
 */
export function splitSigned(raw: string, kind: keyof typeof SIGNATURES): { signed: string; signature: string; beside: string[] } | null {
  const [signed, second, ...beside] = multipartParts(parseEntity(raw));
  if (second === undefined) return null;
  const signature = parseEntity(second);
  if (!SIGNATURES[kind].test(mediaType(signature))) return null;
  return { signed, signature: decodedBody(signature), beside };
}

const mediaType = (entity: Entity) => (entity.headers.get('content-type') || 'text/plain').split(';')[0].trim().toLowerCase();

/** The encrypted payload of a message: the armored PGP/MIME part, or S/MIME's DER. */
export function encryptedPayload(raw: string): string | null {
  const message = parseEntity(raw);
  const type = (message.headers.get('content-type') || '').toLowerCase();
  if (type.startsWith('multipart/encrypted')) {
    const parts = multipartParts(message);
    return parts.length >= 2 ? decodedBody(parseEntity(parts[1])) : null;
  }
  return decodedBody(message);
}

function boundary(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `=_rmail_${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

function base64Lines(binary: string): string {
  return (btoa(binary).match(/.{1,76}/g) || []).join('\r\n') + '\r\n';
}

/**
 * The bytes a detached signature covers for `inner`: the part as it will
 * stand in the multipart/signed body, without the line break before the
 * next boundary (RFC 1847 2.1).
 */
export function signedBytes(inner: string): string {
  return inner.endsWith('\r\n') ? inner.slice(0, -2) : inner;
}

/** `inner` with a detached signature (made over `signedBytes(inner)`) around it. */
export function signedEntity(inner: string, signature: string, kind: 'pgp' | 'smime'): string {
  const b = boundary();
  const head = kind === 'pgp'
    ? `Content-Type: multipart/signed; micalg=pgp-sha256;\r\n protocol="application/pgp-signature"; boundary="${b}"`
    : `Content-Type: multipart/signed; micalg=sha-256;\r\n protocol="application/pkcs7-signature"; boundary="${b}"`;
  const signaturePart = kind === 'pgp'
    ? `Content-Type: application/pgp-signature; name="signature.asc"\r\nContent-Description: OpenPGP digital signature\r\nContent-Disposition: attachment; filename="signature.asc"\r\n\r\n${crlf(signature).replace(/(\r\n)?$/, '\r\n')}`
    : `Content-Type: application/pkcs7-signature; name="smime.p7s"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename="smime.p7s"\r\n\r\n${base64Lines(signature)}`;
  const body = signedBytes(inner);
  return `${head}\r\n\r\nThis is an OpenPGP/MIME or S/MIME signed message.\r\n--${b}\r\n${body}\r\n--${b}\r\n${signaturePart}--${b}--\r\n`;
}

/** An OpenPGP/MIME encrypted entity (RFC 3156 4). */
export function pgpEncryptedEntity(armored: string): string {
  const b = boundary();
  return `Content-Type: multipart/encrypted;\r\n protocol="application/pgp-encrypted"; boundary="${b}"\r\n\r\n`
    + `This is an OpenPGP/MIME encrypted message.\r\n--${b}\r\nContent-Type: application/pgp-encrypted\r\nContent-Description: PGP/MIME version identification\r\n\r\nVersion: 1\r\n\r\n`
    + `--${b}\r\nContent-Type: application/octet-stream; name="encrypted.asc"\r\nContent-Description: OpenPGP encrypted message\r\nContent-Disposition: inline; filename="encrypted.asc"\r\n\r\n${crlf(armored).replace(/(\r\n)?$/, '\r\n')}--${b}--\r\n`;
}

/** An S/MIME enveloped entity from the CMS EnvelopedData (DER, binary string). */
export function smimeEncryptedEntity(der: string): string {
  return `Content-Type: application/pkcs7-mime; smime-type=enveloped-data;\r\n name="smime.p7m"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename="smime.p7m"\r\n\r\n${base64Lines(der)}`;
}

export type Shown = {
  text: string;
  html: string | null;
  attachments: { filename: string; mimeType: string; contentId: string | null; inline: boolean; content: Uint8Array }[];
  /** Header lines that are no fields, up to a limit, and how many characters were cut. */
  unread: { text: string; cut: number } | null;
};

const UNREAD_LIMIT = 1000;
// What postal-mime lets through, which is more than what has a name.
const NAMED = /^[!-9;-~]+[ \t]*:/;
const FIELD = /^(?:From |[!-9;-~]*[ \t]*:)/;
const CONTENT_FIELD = /^(content-[a-z-]+|mime-version)[ \t]*:/i;
const EMPTY = /^[\r\n]*$/;

/** The boundaries of the multiparts around a line, and which delimiters they make. */
class OpenBoundaries {
  private open: string[] = [];
  /** Delimiter lines, with the depth of their multipart. The outermost has precedence. */
  private lines = new Map<string, { depth: number; ends: boolean }>();

  push(boundary: string) {
    const depth = this.open.push(boundary) - 1;
    for (const [line, ends] of [[`--${boundary}`, false], [`--${boundary}--`, true]] as const) {
      if (!this.lines.has(line)) this.lines.set(line, { depth, ends });
    }
  }

  /** What `line` delimits, if anything. White space may follow a delimiter. */
  find(line: string) {
    if (!this.open.length || !line.startsWith('--')) return undefined;
    let end = line.length;
    while (end > 0 && ' \t\r\n'.includes(line[end - 1])) end--;
    return this.lines.get(line.slice(0, end));
  }

  /** Forget the multiparts from `depth` on: an outer one has gone on, or this one has ended. */
  close(depth: number) {
    for (const boundary of this.open.splice(depth)) {
      for (const line of [`--${boundary}`, `--${boundary}--`]) {
        if ((this.lines.get(line)?.depth ?? -1) >= depth) this.lines.delete(line);
      }
    }
  }
}

/** Where the body begins: after an empty line, or before a delimiter or the end. */
function headerEnd(lines: string[], start: number, boundaries: OpenBoundaries): { end: number; closed: boolean } {
  let end = start;
  for (; end < lines.length && !boundaries.find(lines[end]); end++) {
    if (EMPTY.test(lines[end])) return { end, closed: true };
    // White space alone is a fold, unless what follows can only be a body.
    const next = lines[end + 1];
    if (/^[ \t]+[\r\n]*$/.test(lines[end]) && next !== undefined && !EMPTY.test(next) && !/^[ \t]/.test(next) && !FIELD.test(next)) {
      return { end: end + 1, closed: true };
    }
  }
  return { end, closed: false };
}

/**
 * `entity` with headers that postal-mime reads as the server does. Lines that
 * are no fields go: postal-mime takes one for the start of the body and would
 * show the rest of the header, and HTML as its source. White space between
 * the name of a field about the content and its colon goes too. Bodies stay
 * as they are. `dropped` are the lines that went, which a signature may cover.
 */
function withReadableHeaders(entity: string): { readable: string; dropped: string[] } {
  const lines = entity.split(/(?<=\n)/);
  const boundaries = new OpenBoundaries();
  const out: string[] = [];
  const dropped: string[] = [];
  for (let at = 0; at < lines.length;) {
    const { end, closed } = headerEnd(lines, at, boundaries);
    const header = lines.slice(at, end);
    let last = header.length - 1;
    while (last >= 0 && !CONTENT_FIELD.test(header[last])) last--;
    // Text without any such field is no header. Where the empty line is
    // missing, the body may start after the last one.
    const until = closed && last >= 0 ? header.length : last;
    let stray = false;
    let inBody = false;
    let type: string[] | undefined;
    let inType = false;
    header.forEach((line, index) => {
      const indented = /^[ \t]/.test(line);
      if (!indented || index === 0) {
        // Those that postal-mime takes for a field would not show either.
        stray = !inBody && !NAMED.test(line) && (index < until || indented || FIELD.test(line));
        inBody ||= !stray && !NAMED.test(line);
        // The first one counts, for postal-mime as well.
        inType = !type && /^content-type[ \t]*:/i.test(line);
        if (inType) type = [];
      }
      if (stray) {
        dropped.push(line);
        return;
      }
      if (inType) type!.push(line);
      out.push(line.replace(CONTENT_FIELD, '$1:'));
    });
    const value = parseEntity((type ?? []).join('')).headers.get('content-type');
    const boundary = /^multipart\//i.test(value ?? '') && param(value, 'boundary')?.trimEnd();
    if (boundary) boundaries.push(boundary);
    // On to the header of the next part.
    for (at = end; at < lines.length;) {
      const line = lines[at++];
      out.push(line);
      const found = boundaries.find(line);
      if (!found) continue;
      boundaries.close(found.ends ? found.depth : found.depth + 1);
      if (!found.ends) break;
    }
  }
  return { readable: out.join(''), dropped };
}

/** As much of the dropped lines as a notice shows. */
function unreadLines(dropped: string[]): Shown['unread'] {
  const all = new TextDecoder().decode(binaryToBytes(dropped.map((line) => line.trimEnd()).filter(Boolean).join('\n')));
  if (!all) return null;
  // Not through the middle of a character.
  const text = all.slice(0, UNREAD_LIMIT).replace(/[\uD800-\uDBFF]$/, '');
  return { text, cut: all.length - text.length };
}

/** The lines in the headers of an entity that show nowhere. */
export const unreadIn = (entity: string) => unreadLines(withReadableHeaders(entity).dropped);

/** A decrypted entity as the reader shows it. */
export async function readEntity(entity: string): Promise<Shown> {
  const PostalMime = (await import('postal-mime')).default;
  const { readable, dropped } = withReadableHeaders(entity);
  const parsed = await PostalMime.parse(binaryToBytes(readable));
  return {
    text: parsed.text ?? '',
    html: parsed.html ?? null,
    attachments: parsed.attachments.map((attachment, index) => ({
      filename: attachment.filename || `attachment-${index + 1}`,
      mimeType: attachment.mimeType,
      contentId: attachment.contentId ? attachment.contentId.replace(/^<|>$/g, '') : null,
      inline: attachment.disposition === 'inline' || Boolean(attachment.related),
      content: typeof attachment.content === 'string'
        ? new TextEncoder().encode(attachment.content)
        : new Uint8Array(attachment.content as ArrayBuffer),
    })),
    unread: unreadLines(dropped),
  };
}

/** How an entity is protected (the same judgement as the server's). */
export function protectionOf(entity: string): string | null {
  const parsed = parseEntity(entity);
  const value = parsed.headers.get('content-type') || 'text/plain';
  const type = mediaType(parsed);
  const protocol = (param(value, 'protocol') || '').toLowerCase();
  if (type === 'multipart/encrypted' && protocol === 'application/pgp-encrypted') return 'pgp-encrypted';
  if (type === 'multipart/signed' && protocol === 'application/pgp-signature') return 'pgp-signed';
  if (type === 'multipart/signed' && /^application\/(x-)?pkcs7-signature$/.test(protocol)) return 'smime-signed';
  if (/^application\/(x-)?pkcs7-mime$/.test(type)) {
    return (param(value, 'smime-type') || '').toLowerCase() === 'signed-data' ? 'smime-opaque' : 'smime-encrypted';
  }
  return null;
}
