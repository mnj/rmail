// The reading pane's part for signed and encrypted mail: checks signatures
// and decrypts in the browser, then shows what was inside. What it found goes
// into the message's header, apart from the content: a message can draw a
// "valid signature" of its own, but not there.

import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import DOMPurify from 'dompurify';
import { Download, Lock, ShieldAlert, ShieldCheck, ShieldQuestion, Unlock } from 'lucide-react';
import { MessageFrame, TextMessage } from '../mail/frame';
import { blockOf, brief } from '../types';
import { Banner } from '../ui';
import { details } from './details';
import { Crypto } from './hook';
import { keep } from './keep';
import { Kept } from './kept';
import * as keys from './keys';
import { Shown, binaryToBytes, bytesToBinary, crlf, decodedBody, encryptedPayload, parseEntity, protectionOf, readEntity, splitSigned } from './mime';
import * as pgp from './pgp';
import { Verdict as Judged, judge } from './signer';
import * as smime from './smime';
import { UnreadLines } from './unread';

type Verdict = Judged & {
  /** A sender's S/MIME certificate the user may keep for encrypting to them. */
  certificate?: { pem: string; address: string; label: string };
};
type Opened = { shown: Shown | null; verdicts: Verdict[]; decrypted?: boolean };

const ENCRYPTED = new Set(['pgp-encrypted', 'smime-encrypted', 'pgp-inline']);
/** What the server cannot show, as only opening it here gives the content. */
export const CLOSED = new Set([...ENCRYPTED, 'smime-opaque']);

// No decrypted content may load anything (EFAIL-style exfiltration, read
// receipts): a strict policy in the document, and the attributes and
// elements that would load removed besides.
const DOCUMENT_CSP = "default-src 'none'; img-src data: blob:; style-src 'unsafe-inline'; font-src data:; media-src 'none'; form-action 'none'";
const purifier = DOMPurify(window);
purifier.addHook('uponSanitizeAttribute', (_node, data) => {
  // Nothing decrypted loads from elsewhere (no tracking, nothing leaks).
  if ((data.attrName === 'src' || data.attrName === 'background') && !/^(data:|blob:)/i.test(data.attrValue)) data.keepAttr = false;
  if (data.attrName === 'style' && /url\s*\(/i.test(data.attrValue)) data.keepAttr = false;
});

function htmlDocument(html: string, shown: Shown): string {
  let body = html;
  for (const attachment of shown.attachments) {
    if (!attachment.contentId) continue;
    const url = `data:${attachment.mimeType};base64,${btoa(bytesToBinary(attachment.content))}`;
    body = body.split(`cid:${attachment.contentId}`).join(url);
  }
  const clean = purifier.sanitize(body, {
    WHOLE_DOCUMENT: false,
    FORBID_TAGS: ['form', 'input', 'button', 'textarea', 'select', 'iframe', 'object', 'embed', 'meta', 'link', 'base', 'script', 'style', 'video', 'audio', 'source', 'picture'],
    FORBID_ATTR: ['srcset', 'poster', 'background', 'ping', 'formaction'],
  });
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${DOCUMENT_CSP}"><base target="_blank"><style>body{font-family:system-ui,sans-serif;margin:0;padding:0 2px;overflow-wrap:anywhere}img{max-width:100%;height:auto}</style></head><body>${clean}</body></html>`;
}

async function fetchRaw(folder: string, uid: number): Promise<string> {
  const res = await fetch(`/api/folders/${encodeURIComponent(folder)}/messages/${uid}/raw`, { credentials: 'same-origin', headers: { 'X-Rmail-Webmail': '1' } });
  if (!res.ok) throw new Error('The message could not be loaded.');
  return bytesToBinary(new Uint8Array(await res.arrayBuffer()));
}

/** A signed part without the signature. */
const unsigned = (kind: 'pgp' | 'smime', from: string) => judge({ kind, status: 'invalid', signer: null, emails: [], note: 'The signature could not be found.' }, from, []);

/** The OpenPGP keys that signatures are checked with, and what each key and certificate is kept for. One's own is for all its addresses. */
async function signers(state: NonNullable<Crypto['state']>): Promise<{ armored: string[]; kept: Kept[] }> {
  const armored = state.publicKeys.filter((k) => k.kind === 'pgp').map((k) => k.data);
  const kept: Kept[] = [...state.publicKeys];
  for (const own of state.keys.filter((k) => k.kind === 'pgp')) {
    armored.push(await pgp.publicOf(own.data));
    kept.push(...(await pgp.describe(own.data)).emails.map((address) => ({ id: own.id, kind: 'pgp' as const, addresses: [address], used: [address] })));
  }
  return { armored, kept };
}

/** Open an entity: decrypt and check signatures, layer by layer. */
async function open(entity: string, crypto: Crypto, from: string, depth = 0): Promise<Opened> {
  const state = crypto.state!;
  const said = depth > 4 ? null : protectionOf(entity);
  // Without a type of its own it is taken for encrypted, which it need not be.
  const kind = said === 'smime-encrypted' && smime.isSigned(encryptedPayload(entity) ?? '') ? 'smime-opaque' : said;
  const { armored: pgpPublic, kept } = await signers(state);
  if (kind === 'pgp-signed') {
    const parts = splitSigned(entity);
    if (!parts) return { shown: await readEntity(entity), verdicts: [unsigned('pgp', from)] };
    const verdict = await pgp.verifyDetached(parts.signed, parts.signature, pgpPublic);
    const inner = await open(parts.signed, crypto, from, depth + 1);
    return { ...inner, verdicts: [judge({ kind: 'pgp', ...verdict }, from, kept), ...inner.verdicts] };
  }
  if (kind === 'smime-signed' || kind === 'smime-opaque') {
    let signatureDer: string;
    let content: string | null = null;
    if (kind === 'smime-signed') {
      const parts = splitSigned(entity);
      if (!parts) return { shown: await readEntity(entity), verdicts: [unsigned('smime', from)] };
      signatureDer = parts.signature;
      content = parts.signed;
    } else {
      signatureDer = decodedBody(parseEntity(entity));
    }
    const result = await smime.verify(signatureDer, content);
    const issued = result.status === 'valid' && result.issuer ? `The certificate says that “${brief(result.issuer, 100)}” issued it; that was not checked.` : '';
    const verdict: Verdict = judge({ ...result, kind: 'smime', note: [result.note, issued].filter(Boolean).join(' ') }, from, kept);
    // Offer to keep the certificate for the sender, only on the user's word.
    const sender = verdict.sender?.toLowerCase();
    if (sender && result.certificate && !kept.some((k) => k.kind === 'smime' && k.id === result.key && k.addresses.includes(sender))) {
      const { problem } = await details('smime', result.certificate);
      verdict.certificate = { pem: result.certificate, address: sender, label: verdict.tone === 'ok' && !problem ? `Use to encrypt to ${sender}` : `Keep this certificate for ${sender}` };
    }
    const inner = await open(result.content, crypto, from, depth + 1);
    return { ...inner, verdicts: [verdict, ...inner.verdicts] };
  }
  if (kind === 'pgp-encrypted') {
    const armored = encryptedPayload(entity);
    if (!armored) throw new Error('The encrypted part is missing.');
    const ids = await pgp.recipientsOf(armored);
    const candidates = await pgp.matchingKeys(state.keys.filter((k) => k.kind === 'pgp'), ids);
    const own = state.keys.find((k) => candidates.includes(k.id));
    if (!own) throw new Error(`This message was not encrypted to any of your OpenPGP keys (it is for ${ids.join(', ') || 'unknown keys'}).`);
    if (!(await keys.ensureUnlocked(own, crypto.ask))) throw new Error('cancelled');
    const result = await pgp.decrypt(armored, [keys.openedPgp(own.id)!], pgpPublic);
    const inner = await open(crlf(result.data), crypto, from, depth + 1);
    return { shown: inner.shown, decrypted: true, verdicts: [...(result.verdict ? [judge({ kind: 'pgp', ...result.verdict }, from, kept)] : []), ...inner.verdicts] };
  }
  if (kind === 'smime-encrypted') {
    const der = encryptedPayload(entity);
    if (!der) throw new Error('The encrypted part is missing.');
    const own = state.keys.filter((k) => k.kind === 'smime');
    if (!own.length) throw new Error('You have no S/MIME certificate to decrypt this with.');
    for (const key of own) if (!(await keys.ensureUnlocked(key, crypto.ask))) throw new Error('cancelled');
    const inner = await smime.decrypt(der, own.map((k) => keys.openedSmime(k.id)!).filter(Boolean));
    return { ...await open(crlf(inner), crypto, from, depth + 1), decrypted: true };
  }
  return { shown: await readEntity(entity), verdicts: [] };
}

/** An inline OpenPGP block in a plain-text body. */
async function openInline(text: string, crypto: Crypto, from: string): Promise<Opened> {
  const state = crypto.state!;
  const { armored: pgpPublic, kept } = await signers(state);
  const signedBlock = blockOf(text, '-----BEGIN PGP SIGNED MESSAGE-----', '-----END PGP SIGNATURE-----');
  if (signedBlock) {
    const result = await pgp.verifyCleartext(signedBlock, pgpPublic);
    return { shown: { text: result.text, html: null, attachments: [], unread: null }, verdicts: [judge({ kind: 'pgp', ...result.verdict }, from, kept)] };
  }
  const block = blockOf(text, '-----BEGIN PGP MESSAGE-----', '-----END PGP MESSAGE-----');
  if (!block) throw new Error('The encrypted block is missing.');
  const ids = await pgp.recipientsOf(block);
  const candidates = await pgp.matchingKeys(state.keys.filter((k) => k.kind === 'pgp'), ids);
  const own = state.keys.find((k) => candidates.includes(k.id));
  if (!own) throw new Error('This message was not encrypted to any of your OpenPGP keys.');
  if (!(await keys.ensureUnlocked(own, crypto.ask))) throw new Error('cancelled');
  const result = await pgp.decrypt(block, [keys.openedPgp(own.id)!], pgpPublic);
  const decoded = new TextDecoder().decode(binaryToBytes(result.data));
  return { shown: { text: decoded, html: null, attachments: [], unread: null }, decrypted: true, verdicts: result.verdict ? [judge({ kind: 'pgp', ...result.verdict }, from, kept)] : [] };
}

function Badge({ verdict, crypto }: { verdict: Verdict; crypto: Crypto }) {
  const [error, setError] = useState('');
  const box = useRef<HTMLDivElement>(null);
  const kept = useRef(false);
  async function use({ pem, address }: NonNullable<Verdict['certificate']>) {
    setError('');
    try {
      kept.current = await keep(crypto, await details('smime', pem), address);
      if (kept.current) await crypto.reload();
    } catch (err) {
      setError(`It could not be kept: ${(err as Error).message}`);
    }
  }
  // The button goes, and the note says something else: on to that.
  useEffect(() => {
    if (kept.current) box.current?.focus();
    kept.current = false;
  }, [verdict]);
  const Icon = { ok: ShieldCheck, warn: ShieldQuestion, danger: ShieldAlert }[verdict.tone];
  const { certificate } = verdict;
  return (
    <Banner ref={box} tone={verdict.tone} role="status" icon={<Icon size={16} />} actions={certificate && <button type="button" onClick={() => use(certificate)}>{certificate.label}</button>}>
      {verdict.text}{error && <div role="alert">{error}</div>}
    </Banner>
  );
}

function AttachmentLinks({ shown }: { shown: Shown }) {
  const urls = useMemo(() => shown.attachments.filter((a) => !(a.inline && a.contentId)).map((a) => ({ ...a, url: URL.createObjectURL(new Blob([a.content as BlobPart], { type: a.mimeType })) })), [shown]);
  useEffect(() => () => urls.forEach((a) => URL.revokeObjectURL(a.url)), [urls]);
  if (!urls.length) return null;
  return (
    <ul className="crypto-attachments">
      {urls.map((a) => <li key={a.url}><a href={a.url} download={a.filename}><Download size={14} />{a.filename}</a> <small className="muted">{Math.max(1, Math.round(a.content.length / 1024))} KB</small></li>)}
    </ul>
  );
}

/** Cleaned once: the frame loads again when its text changes. */
function DecryptedFrame({ shown }: { shown: Shown }) {
  const html = useMemo(() => htmlDocument(shown.html!, shown), [shown]);
  return <MessageFrame html={html} title="Decrypted message" />;
}

/** Signature verdicts and, once decrypted, the content of a protected message; `children` puts them in their places. */
export function ProtectedMessage({ crypto, folder, uid, protection, from, textBody, children }: {
  crypto: Crypto; folder: string; uid: number; protection: string; from: string; textBody: string;
  children: (notes: ReactNode, content: ReactNode) => ReactNode;
}) {
  const encrypted = ENCRYPTED.has(protection);
  const closed = CLOSED.has(protection);
  const [opened, setOpened] = useState<Opened | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  // Results for a message no longer shown are dropped.
  const current = useRef(0);
  /** The keys that the signatures were last checked with. */
  const judged = useRef<keys.PublicKeyEntry[]>(undefined);

  /** Open it, or with `again` see what to say about it now. */
  async function run(again = false) {
    if (!crypto.state) return;
    const token = ++current.current;
    judged.current = crypto.state.publicKeys;
    setBusy(true);
    setError('');
    try {
      const result = protection === 'pgp-inline' || protection === 'pgp-inline-signed'
        ? await openInline(textBody, crypto, from)
        : await open(await fetchRaw(folder, uid), crypto, from);
      // What is shown stays as it is, wherever the reader is in it.
      if (token === current.current) setOpened((before) => (again && before ? { ...before, verdicts: result.verdicts } : result));
    } catch (err) {
      const message = (err as Error).message;
      if (token === current.current && message !== 'cancelled') setError(message || 'The message could not be opened.');
    } finally {
      if (token === current.current) setBusy(false);
    }
  }

  // Signatures are checked at once; decrypting waits for the user.
  useEffect(() => {
    current.current++;
    setOpened(null);
    setError('');
    setBusy(false);
    if (!encrypted && crypto.state) run();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [folder, uid, protection, crypto.state === null]);
  // Another key or certificate can make a signature somebody's.
  const publicKeys = crypto.state?.publicKeys;
  useEffect(() => {
    if (opened && judged.current !== publicKeys) run(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opened, publicKeys]);

  const shown = opened?.shown;
  const notes = (
    <div className="crypto-panel">
      {encrypted && !opened && (
        <div className="crypto-locked">
          <Lock size={20} />
          <div><strong>This message is encrypted.</strong><p className="muted small">It is decrypted in your browser with your {protection.startsWith('smime') ? 'S/MIME certificate' : 'OpenPGP key'}; nothing decrypted is sent to the server.</p></div>
          <button type="button" className="primary" disabled={busy || !crypto.state} onClick={() => run()}><Unlock size={14} />{busy ? 'Decrypting…' : 'Decrypt'}</button>
        </div>
      )}
      {!encrypted && busy && !opened && <p className="muted small">Checking the signature…</p>}
      {opened?.decrypted && <Banner tone="info" icon={<Lock size={16} />}>Encrypted; decrypted here in your browser.{opened.verdicts.length === 0 && ' It was not signed.'}</Banner>}
      {opened?.verdicts.map((verdict, index) => <Badge key={index} verdict={verdict} crypto={crypto} />)}
      {error && <Banner tone="danger" role="alert" icon={<ShieldAlert size={16} />}>{error}</Banner>}
      {shown?.unread && <UnreadLines unread={shown.unread} />}
    </div>
  );
  return children(notes, closed && shown && <>
    {shown.html ? <DecryptedFrame shown={shown} /> : <TextMessage text={shown.text} />}
    <AttachmentLinks shown={shown} />
  </>);
}
