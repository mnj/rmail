// The reading pane's part for signed and encrypted mail: checks signatures
// and decrypts in the browser, then shows what was inside. What it found goes
// into the message's header, apart from the content: a message can draw a
// "valid signature" of its own, but not there.

import { ReactNode, useEffect, useMemo, useRef, useState } from 'react';
import { Download, Info, Lock, ShieldAlert, ShieldCheck, ShieldQuestion, Unlock } from 'lucide-react';
import { MessageFrame, TextMessage } from '../mail/frame';
import { MessageDetail, formatFullDate, formatSize } from '../types';
import { Banner } from '../ui';
import { CONTENT_CSP, cleanHtml, fetchRaw } from './content';
import { details } from './details';
import { Crypto } from './hook';
import { keep } from './keep';
import * as keys from './keys';
import { MAX_LAYERS, Shown } from './mime';
import { Layer, Opened, open } from './open';
import { UnreadLines } from './unread';

/** What is thought of a signature. */
export type Tone = (Layer & { type: 'signature' })['verdict']['tone'];

const ENCRYPTED = new Set(['pgp-encrypted', 'smime-encrypted', 'pgp-inline']);
/** Content inside its signature takes as long to read as it is large: from here on only when asked. */
const LARGE = 5 * 1024 * 1024;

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
  // Whose it is goes by the keys that are kept: nothing is good by some that may have changed since.
  const { is, at } = verdict.sender ? crypto.renewal : { is: 'done', at: 0 };
  const tone = is === 'failed' && verdict.tone === 'ok' ? 'warn' : verdict.tone;
  const Icon = { ok: ShieldCheck, warn: ShieldQuestion, danger: ShieldAlert }[tone];
  return (
    <Banner ref={box} tone={tone} role="status" icon={<Icon size={16} />} actions={(certificate || is === 'failed') && <>
      {is === 'failed' && <button type="button" onClick={() => { box.current?.focus(); crypto.renew(); }}>Try again</button>}
      {certificate && <button type="button" onClick={() => use(certificate)}>Keep this certificate for {certificate.address}</button>}
    </>}>
      {name && <strong>{name}: </strong>}{verdict.text}
      {is === 'loading' && <span className="part-loading"> Checking the keys again…</span>}
      {is === 'failed' && ` Your keys could not be loaded again, so this goes by those of ${formatFullDate(at / 1000)}.`}
      {error && <div role="alert">{error}</div>}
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

const htmlDocument = (shown: Shown) => `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="${CONTENT_CSP}"><base target="_blank"><style>body{font-family:system-ui,sans-serif;margin:0;padding:0 2px;overflow-wrap:anywhere}img{max-width:100%;height:auto}</style></head><body>${cleanHtml(shown)}</body></html>`;

/** Cleaned once: the frame loads again when its text changes. */
function DecryptedFrame({ shown }: { shown: Shown }) {
  const html = useMemo(() => htmlDocument(shown), [shown]);
  return <MessageFrame html={html} title="Decrypted message" />;
}

/** What there is to say about how a message is protected and, once decrypted, its content; `children` puts them in their places. With `closed` what the server has of the message is not its content. `files` are those that the server found beside it. */
export function ProtectedMessage({ crypto, message, files, onVerdict, children }: {
  crypto: Crypto; message: MessageDetail & { folder: string }; files: ReactNode;
  /** Is told the worst about the signatures that were checked, for places where they are not shown. */
  onVerdict?: (tone: Tone) => void;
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
  const panel = useRef<HTMLDivElement>(null);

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

  const tones = opened?.layers.flatMap((layer) => (layer.type === 'signature' ? [layer.verdict.tone] : []));
  const worst = tones && ((['danger', 'warn'] as const).find((tone) => tones.includes(tone)) ?? 'ok');
  useEffect(() => {
    if (worst) onVerdict?.(worst);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [worst]);

  const waits = opened ? opened.waits : encrypted ? (protection.startsWith('smime') ? 'smime' : 'pgp') : null;
  const layers = opened?.layers ?? [];
  const shown = opened?.shown;
  const notes = (
    <div ref={panel} tabIndex={-1} className="crypto-panel">
      {!crypto.state && crypto.renewal.is === 'failed' && (
        <Banner tone="warn" role="status" icon={<ShieldQuestion size={16} />} actions={<button type="button" onClick={() => { panel.current?.focus(); crypto.renew(); }}>Try again</button>}>Your keys could not be loaded, so nothing has been checked or decrypted yet.</Banner>
      )}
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
