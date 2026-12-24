// The reading pane's part for signed and encrypted mail: checks signatures
// and decrypts in the browser, then shows what was inside. What it found goes
// into the message's header, apart from the content: a message can draw a
// "valid signature" of its own, but not there.

import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import DOMPurify from 'dompurify';
import { Download, Info, Lock, ShieldAlert, ShieldCheck, ShieldQuestion, Unlock } from 'lucide-react';
import { MessageFrame, TextMessage } from '../mail/frame';
import { MessageDetail, formatSize } from '../types';
import { Banner } from '../ui';
import { details } from './details';
import { Crypto } from './hook';
import { keep } from './keep';
import * as keys from './keys';
import { MAX_LAYERS, Shown, bytesToBinary } from './mime';
import { Layer, Opened, open } from './open';
import { UnreadLines } from './unread';

const ENCRYPTED = new Set(['pgp-encrypted', 'smime-encrypted', 'pgp-inline']);
/** Content inside its signature takes as long to read as it is large: from here on only when asked. */
const LARGE = 5 * 1024 * 1024;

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

/** The layers with the name of each, where there are several of a kind to tell apart. */
function named(layers: Layer[], waits: boolean): { layer: Layer; name: string }[] {
  const total = { signature: 0, encryption: waits ? 1 : 0 };
  for (const { type } of layers) total[type] += 1;
  const seen = { signature: 0, encryption: 0 };
  return layers.map((layer, index) => {
    const { type } = layer;
    const at = (seen[type] += 1);
    const many = total[type];
    if (many > 1) return { layer, name: at === 1 ? `Outer ${type}` : at === many ? `Inner ${type}` : `${type === 'signature' ? 'Signature' : 'Encryption'} ${at} of ${many}` };
    // It says who sent the closed message, not who wrote what is in it.
    const around = type === 'signature' && (waits || layers.slice(index).some((one) => one.type === 'encryption'));
    return { layer, name: around ? 'Signature around the encryption' : '' };
  });
}

function Badge({ layer, name, crypto }: { layer: Layer & { type: 'signature' }; name: string; crypto: Crypto }) {
  const [error, setError] = useState('');
  const box = useRef<HTMLDivElement>(null);
  const kept = useRef(false);
  async function use({ pem, address }: NonNullable<typeof layer.certificate>) {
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
  }, [layer]);
  const { certificate, verdict } = layer;
  const Icon = { ok: ShieldCheck, warn: ShieldQuestion, danger: ShieldAlert }[verdict.tone];
  return (
    <Banner ref={box} tone={verdict.tone} role="status" icon={<Icon size={16} />} actions={certificate && <button type="button" onClick={() => use(certificate)}>Keep this certificate for {certificate.address}</button>}>
      {name && <strong>{name}: </strong>}{verdict.text}{error && <div role="alert">{error}</div>}
    </Banner>
  );
}

/** What came with a protected message without being part of what is signed or encrypted, under the message and apart from it. */
function Beside({ of, texts, children }: { of: 'signed' | 'encrypted'; texts: string[]; children?: ReactNode }) {
  const title = `Not part of the ${of} message`;
  return (
    <section className="beside" aria-label={title}>
      <h2>{title}</h2>
      <p className="muted small">Anybody can have added this on the way.</p>
      {texts.map((text, index) => text && <TextMessage key={index} text={text} />)}
      {children}
    </section>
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

/** What there is to say about how a message is protected and, once decrypted, its content; `children` puts them in their places. With `closed` what the server has of the message is not its content. `files` are those that the server found beside it. */
export function ProtectedMessage({ crypto, message, files, children }: {
  crypto: Crypto; message: MessageDetail & { folder: string }; files: ReactNode;
  children: (notes: ReactNode, content: ReactNode, beside: ReactNode, closed: boolean) => ReactNode;
}) {
  const { folder, uid, protection = '' } = message;
  const encrypted = ENCRYPTED.has(protection);
  const large = protection === 'smime-opaque' && message.size > LARGE;
  const [opened, setOpened] = useState<Opened | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  // Results for a message no longer shown are dropped.
  const current = useRef(0);
  /** The keys that the signatures were last checked with. */
  const judged = useRef<keys.PublicKeyEntry[]>(undefined);

  /** Check and, with `decrypt`, open it; or with `again` see what to say about it now. */
  async function run(decrypt: boolean, again = false) {
    const { state, ask } = crypto;
    if (!state) return;
    const token = ++current.current;
    judged.current = state.publicKeys;
    setBusy(true);
    setError('');
    try {
      const result = await open(message, () => fetchRaw(folder, uid), { state, ask }, decrypt);
      // What is shown stays as it is, wherever the reader is in it.
      if (token === current.current) setOpened((before) => (again && before ? { ...before, layers: result.layers } : result));
    } catch (err) {
      const why = (err as Error).message;
      if (token === current.current && why !== 'cancelled') setError(why || 'The message could not be opened.');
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
    crypto.renew();
    if (!encrypted && !large && crypto.state) run(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [folder, uid, protection, crypto.state === null]);
  // Another key or certificate can make a signature somebody's.
  const publicKeys = crypto.state?.publicKeys;
  useEffect(() => {
    if (opened && judged.current !== publicKeys) run(opened.shown !== null, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opened, publicKeys]);

  const waits = opened ? opened.waits : encrypted ? (protection.startsWith('smime') ? 'smime' : 'pgp') : null;
  const layers = opened?.layers ?? [];
  const shown = opened?.shown;
  const notes = (
    <div className="crypto-panel">
      {large && !opened && (
        <Banner icon={<Info size={16} />} actions={<button type="button" disabled={busy || !crypto.state} onClick={() => run(false)}>{busy ? 'Checking…' : 'Check the signature'}</button>}>
          This is signed (S/MIME), and nobody has checked it yet: with {formatSize(message.size)} that can take a while.
        </Banner>
      )}
      {!encrypted && !large && busy && !opened && <p className="muted small" role="status">Checking the signature…</p>}
      {named(layers, waits !== null).map(({ layer, name }, index) => (layer.type === 'signature'
        ? <Badge key={index} layer={layer} name={name} crypto={crypto} />
        : <Banner key={index} tone="info" icon={<Lock size={16} />}>{name && <strong>{name}: </strong>}Encrypted; decrypted here in your browser.{!layers.some((one) => one.type === 'signature') && ' It was not signed.'}</Banner>))}
      {waits && (
        <div className="crypto-locked">
          <Lock size={20} />
          <div><strong>This message is encrypted.</strong><p className="muted small">It is decrypted in your browser with your {waits === 'smime' ? 'S/MIME certificate' : 'OpenPGP key'}; nothing decrypted is sent to the server.</p></div>
          <button type="button" className="primary" disabled={busy || !crypto.state} onClick={() => run(true)}><Unlock size={14} />{busy ? 'Decrypting…' : 'Decrypt'}</button>
        </div>
      )}
      {opened?.deeper && <Banner tone="warn" icon={<ShieldQuestion size={16} />}>There are more signatures or encryption inside than the {MAX_LAYERS} that are opened here.</Banner>}
      {error && <Banner tone="danger" role="alert" icon={<ShieldAlert size={16} />}>{error}</Banner>}
      {opened?.unread && <UnreadLines unread={opened.unread} />}
    </div>
  );
  // Under one heading, wherever in the message it was: what the server found, and what was in the encryption.
  const beside = (['signed', 'encrypted'] as const).map((of) => {
    const outside = of === 'signed' ? message.beside : null;
    const inside = shown && opened.besideOf === of ? opened.beside : [];
    return (outside || inside.length > 0) && (
      <Beside key={of} of={of} texts={[...(outside ? [outside.text] : []), ...inside.map((one) => one.text || (one.html ? 'A page that is not shown.' : ''))]}>
        {outside && files}
        {inside.map((one, index) => <AttachmentLinks key={index} shown={one} />)}
      </Beside>
    );
  });
  return children(notes, shown && <>
    {shown.html ? <DecryptedFrame shown={shown} /> : <TextMessage text={shown.text} />}
    <AttachmentLinks shown={shown} />
  </>, beside, waits !== null || Boolean(shown));
}
