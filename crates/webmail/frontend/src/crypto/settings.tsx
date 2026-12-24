// Encryption settings: where the user's keys live, their own OpenPGP keys
// and S/MIME certificates, and other people's public keys.

import { useEffect, useRef, useState } from 'react';
import { Download, Plus, ShieldQuestion, Trash2, Upload } from 'lucide-react';
import { confirmed } from '../ask';
import { Section } from '../settings/section';
import { formatFullDate } from '../types';
import { Banner, IconButton } from '../ui';
import { details } from './details';
import { Crypto } from './hook';
import { keep } from './keep';
import { undecided } from './kept';
import * as keys from './keys';
import * as pgp from './pgp';
import * as smime from './smime';

type Form = null | 'generate' | 'import-pgp' | 'import-p12' | 'public';

function readFile(file: File, binary: boolean): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (!binary) return resolve(String(reader.result));
      const bytes = new Uint8Array(reader.result as ArrayBuffer);
      let text = '';
      for (const b of bytes) text += String.fromCharCode(b);
      resolve(btoa(text));
    };
    reader.onerror = () => reject(reader.error);
    if (binary) reader.readAsArrayBuffer(file); else reader.readAsText(file);
  });
}

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

const short = (id: string) => id.length > 16 ? `${id.slice(0, 4)} … ${id.slice(-16).replace(/(.{4})/g, '$1 ').trim()}` : id;

/** Which of the addresses in somebody's key it is used for; for each of the others that can be changed. */
function Uses({ entry, disabled, onUse }: { entry: keys.PublicKeyEntry; disabled: boolean; onUse: (address: string) => void }) {
  const [given, setGiven] = useState<string[]>([]);
  useEffect(() => {
    let live = true;
    details(entry.kind, entry.data).then(({ emails }) => { if (live) setGiven(emails); }, () => undefined);
    return () => { live = false; };
  }, [entry]);
  const not = given.filter((one) => !entry.used.includes(one));
  return <>
    {(!!entry.used.length || !not.length) && <small>{entry.used.length ? `In use for ${entry.used.join(', ')}` : 'Not in use'}</small>}
    {not.slice(0, 20).map((one) => (
      <small key={one} className="not-used">Not used for {one} <button type="button" className="link" disabled={disabled} onClick={() => onUse(one)}>Use it for {one}</button></small>
    ))}
  </>;
}

/** Said at once when the key in use is removed: which of the others is used, only the user can say. */
function Undecided({ ref, keys: all, disabled, onUse }: { ref: React.Ref<HTMLDivElement>; keys: keys.PublicKeyEntry[]; disabled: boolean; onUse: (key: keys.PublicKeyEntry, address: string) => void }) {
  const open = undecided(all);
  return <>
    {open.slice(0, 5).map(({ kind, address, keys: left }, index) => (
      <Banner key={`${kind} ${address}`} ref={index ? undefined : ref} tone="warn" role="status" className="undecided" icon={<ShieldQuestion size={16} />}>
        None of the {kind === 'pgp' ? 'OpenPGP keys' : 'S/MIME certificates'} for <strong>{address}</strong> is in use. Until you choose one, mail to them cannot be encrypted, and no signature counts as theirs.
        {left.slice(0, 5).map((key) => <div key={key.id}>{key.label} · {short(key.id)} <button type="button" className="link" disabled={disabled} onClick={() => onUse(key, address)}>Use it for {address}</button></div>)}
      </Banner>
    ))}
    {open.length > 5 && <p className="hint">The same goes for {open.length - 5} more addresses in the list.</p>}
  </>;
}

export function EncryptionSettings({ crypto }: { crypto: Crypto }) {
  const { api, address, state, reload } = crypto;
  const [form, setForm] = useState<Form>(null);
  const [name, setName] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [again, setAgain] = useState('');
  const [password, setPassword] = useState('');
  const [text, setText] = useState('');
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const reset = () => { setForm(null); setName(''); setPassphrase(''); setAgain(''); setPassword(''); setText(''); setFile(null); setError(''); };
  /** Do it and close the form, unless that comes back with false. */
  const run = async (work: () => Promise<void | boolean>) => {
    setBusy(true);
    setError('');
    try {
      const done = await work();
      await reload();
      if (done !== false) reset();
    } catch (err) { setError((err as Error).message); } finally { setBusy(false); }
  };
  // The button that adds a key is off while there is a question about it, or gone with the form.
  const addButton = useRef<HTMLButtonElement>(null);
  const asked = useRef(false);
  const list = useRef<HTMLUListElement>(null);
  const undecidedNote = useRef<HTMLDivElement>(null);
  const removed = useRef(false);
  useEffect(() => {
    if (busy) return;
    // The button went with the key: on to what there is to decide now, or to the others.
    if (removed.current) (undecidedNote.current ?? list.current ?? addButton.current)?.focus();
    removed.current = false;
    if (!asked.current) return;
    asked.current = false;
    addButton.current?.focus();
  }, [busy]);
  /** The button goes: on to the heading. */
  const tryAgain = (event: React.MouseEvent) => {
    event.currentTarget.closest('.section')?.querySelector<HTMLElement>('h2')?.focus();
    crypto.renew();
  };
  const old = crypto.renewal.is === 'failed' && (
    <Banner tone="warn" role="status" icon={<ShieldQuestion size={16} />} actions={<button type="button" onClick={tryAgain}>Try again</button>}>Your keys could not be loaded{state && ` again: what is here is of ${formatFullDate(crypto.renewal.at / 1000)}`}.</Banner>
  );
  if (!state) return <Section title="Encryption">{old || <p className="muted">Loading…</p>}{error && <p className="error small" role="alert">{error}</p>}</Section>;
  const storage = state.storage;
  const passphraseOk = passphrase.length >= 8 && passphrase === again;

  const addOwn = (key: keys.OwnKey) => keys.saveKey(api, address, storage, key);

  async function generate() {
    const made = await pgp.generate(name.trim(), address, passphrase);
    await addOwn({ id: made.info.fingerprint, kind: 'pgp', label: made.info.label, data: made.armored, created: made.info.created });
  }
  async function importPgp() {
    const armored = file ? await readFile(file, false) : text;
    const made = await pgp.importPrivate(armored, passphrase);
    await addOwn({ id: made.info.fingerprint, kind: 'pgp', label: made.info.label, data: made.armored, created: made.info.created });
  }
  async function importP12() {
    if (!file) throw new Error('Choose the .p12 or .pfx file.');
    const made = await smime.importP12(await readFile(file, true), password, passphrase || password);
    await addOwn({ id: made.info.id, kind: 'smime', label: made.info.label, data: made.data, created: Math.floor(Date.now() / 1000) });
  }
  /** False when the user would rather not keep one of them. */
  async function addPublic() {
    asked.current = true;
    const data = file ? await readFile(file, false) : text;
    if (data.includes('-----BEGIN CERTIFICATE-----')) return keep(crypto, await details('smime', data));
    if (!data.includes('-----BEGIN PGP')) throw new Error('Paste an OpenPGP public key block or a PEM certificate.');
    let all = true;
    for (const key of await pgp.readPublicKeys(data)) if (!(await keep(crypto, await details('pgp', key.armored)))) all = false;
    return all;
  }
  /** The focus goes to the list, as the button goes when it is used. */
  async function use(key: keys.PublicKeyEntry, one: string) {
    await run(async () => keep(crypto, await details(key.kind, key.data), one));
    list.current?.focus();
  }
  async function exportPublic(key: keys.OwnKey) {
    if (key.kind === 'pgp') download(`${address}.asc`, await pgp.publicOf(key.data), 'application/pgp-keys');
  }
  async function remove(key: keys.OwnKey) {
    if (!(await confirmed({ title: `Delete ${key.label}?`, note: 'Mail encrypted to it can no longer be read here unless you import it again.', confirm: 'Delete key', danger: true }))) return;
    await run(() => keys.removeKey(api, address, storage, key.id));
  }
  async function move(to: keys.Storage) {
    await run(async () => {
      try {
        await keys.moveKeys(api, address, state!, to);
      } catch (err) {
        // It may have got half-way: show where they are, not where they were.
        await reload();
        throw err;
      }
    });
  }

  const passphraseFields = (label = 'Passphrase to lock it') => (
    <div className="field-grid">
      <label className="field"><span>{label}</span><input type="password" autoComplete="new-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></label>
      <label className="field"><span>Again</span><input type="password" autoComplete="new-password" value={again} onChange={(e) => setAgain(e.target.value)} /></label>
    </div>
  );

  return (
    <Section title="Encryption" intro="Sign and encrypt mail with OpenPGP or S/MIME. All signing, encrypting and decrypting happens in your browser; your keys are always locked with your passphrase.">
      {old}
      <h3>Where your keys are kept</h3>
      <div className="radio-list" role="radiogroup" aria-label="Where your keys are kept">
        <label><input type="radio" checked={storage === 'browser'} disabled={busy} onChange={() => move('browser')} />
          <span><strong>In this browser only</strong><small className="muted">The server never has them. Other devices need the key imported too.</small></span></label>
        <label><input type="radio" checked={storage === 'server'} disabled={busy} onChange={() => move('server')} />
          <span><strong>On the server, locked</strong><small className="muted">Available wherever you sign in to webmail; the server keeps them locked with your passphrase.</small></span></label>
      </div>

      <h3>Your keys</h3>
      {state.keys.length === 0 && <p className="muted small">No keys yet.</p>}
      <ul className="item-list">
        {state.keys.map((key) => (
          <li key={key.id}>
            <span className="kind">{key.kind === 'pgp' ? 'OpenPGP' : 'S/MIME'}</span>
            <span><strong>{key.label}</strong><small className="muted">{short(key.id)} · added {formatFullDate(key.created)}</small></span>
            {key.kind === 'pgp' && <IconButton label="Download public key" onClick={() => exportPublic(key)}><Download size={16} /></IconButton>}
            <IconButton label={`Delete ${key.label}`} onClick={() => remove(key)}><Trash2 size={16} /></IconButton>
          </li>
        ))}
      </ul>
      {form === null && (
        <div className="buttons">
          <button type="button" className="secondary" onClick={() => { reset(); setForm('generate'); }}><Plus size={14} />New OpenPGP key</button>
          <button type="button" className="secondary" onClick={() => { reset(); setForm('import-pgp'); }}><Upload size={14} />Import OpenPGP key</button>
          <button type="button" className="secondary" onClick={() => { reset(); setForm('import-p12'); }}><Upload size={14} />Import S/MIME certificate</button>
        </div>
      )}
      {form === 'generate' && (
        <div className="step">
          <label className="field"><span>Your name (shown with the key)</span><input value={name} onChange={(e) => setName(e.target.value)} placeholder={address} /></label>
          {passphraseFields()}
          <p className="hint">At least 8 characters. Without it the key cannot be used, and it cannot be recovered.</p>
          <div className="buttons"><button type="button" className="secondary" onClick={reset}>Cancel</button><span className="spacer" />
            <button type="button" className="primary" disabled={busy || !passphraseOk} onClick={() => run(generate)}>{busy ? 'Creating…' : 'Create key'}</button></div>
        </div>
      )}
      {form === 'import-pgp' && (
        <div className="step">
          <label className="field"><span>Private key (.asc)</span><input type="file" accept=".asc,.gpg,.key,.txt" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
          {!file && <label className="field"><span>Or paste it</span><textarea rows={4} value={text} onChange={(e) => setText(e.target.value)} placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----" /></label>}
          <label className="field"><span>Its passphrase (or a new one, if it has none)</span><input type="password" autoComplete="current-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></label>
          <div className="buttons"><button type="button" className="secondary" onClick={reset}>Cancel</button><span className="spacer" />
            <button type="button" className="primary" disabled={busy || !passphrase || (!file && !text.trim())} onClick={() => run(importPgp)}>{busy ? 'Importing…' : 'Import'}</button></div>
        </div>
      )}
      {form === 'import-p12' && (
        <div className="step">
          <label className="field"><span>Certificate with its private key (.p12, .pfx)</span><input type="file" accept=".p12,.pfx" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
          <label className="field"><span>The file's password</span><input type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
          <label className="field"><span>Passphrase to lock it here (leave empty to use the file's password)</span><input type="password" autoComplete="new-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></label>
          <div className="buttons"><button type="button" className="secondary" onClick={reset}>Cancel</button><span className="spacer" />
            <button type="button" className="primary" disabled={busy || !file || !(passphrase || password)} onClick={() => run(importP12)}>{busy ? 'Importing…' : 'Import'}</button></div>
        </div>
      )}

      <h3>Other people's keys</h3>
      <p className="hint">Needed to encrypt to someone. A certificate from S/MIME-signed mail can be added from the message. Each address has one that is used for it: the one that you kept or chose last.</p>
      <Undecided ref={undecidedNote} keys={state.publicKeys} disabled={busy} onUse={use} />
      {state.publicKeys.length > 0 && (
        <ul className="item-list" ref={list} tabIndex={-1} aria-label="Other people’s keys">
          {state.publicKeys.map((key) => (
            <li key={key.id}>
              <span className="kind">{key.kind === 'pgp' ? 'OpenPGP' : 'S/MIME'}</span>
              <span><strong>{key.addresses[0] || key.label}</strong><small className="muted">{key.label} · {short(key.id)}</small><Uses entry={key} disabled={busy} onUse={(one) => use(key, one)} /></span>
              <IconButton label={`Remove the key for ${key.addresses[0]}`} onClick={() => { removed.current = true; run(() => keys.removePublicKey(api, key.id)); }}><Trash2 size={16} /></IconButton>
            </li>
          ))}
        </ul>
      )}
      {form === 'public' ? (
        <div className="step">
          <label className="field"><span>Public key or certificate file</span><input type="file" accept=".asc,.gpg,.pem,.crt,.cer" onChange={(e) => setFile(e.target.files?.[0] ?? null)} /></label>
          {!file && <label className="field"><span>Or paste it</span><textarea rows={4} value={text} onChange={(e) => setText(e.target.value)} placeholder="-----BEGIN PGP PUBLIC KEY BLOCK----- or -----BEGIN CERTIFICATE-----" /></label>}
          <div className="buttons"><button type="button" className="secondary" onClick={reset}>Cancel</button><span className="spacer" />
            <button type="button" ref={addButton} className="primary" disabled={busy || (!file && !text.trim())} onClick={() => run(addPublic)}>Add</button></div>
        </div>
      ) : form === null && <div className="buttons"><button type="button" ref={addButton} className="secondary" onClick={() => { reset(); setForm('public'); }}><Plus size={14} />Add a public key</button></div>}
      {error && <p className="error small" role="alert">{error}</p>}
    </Section>
  );
}
