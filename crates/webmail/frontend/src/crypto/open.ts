// Opens signed and encrypted mail in the browser, one layer after the other,
// and says what it found. Of a signed message the server shows the content;
// what is found here about the signature holds for that only when it is byte
// for byte the content that was checked here.
import { MessageDetail, blockOf, brief } from '../types';
import { withGiven } from './details';
import { Crypto } from './hook';
import { Kept } from './kept';
import * as keys from './keys';
import { MAX_LAYERS, Shown, binaryToBytes, crlf, decodedBody, encryptedPayload, parseEntity, protectionOf, readEntity, splitSigned, unreadIn } from './mime';
import * as pgp from './pgp';
import { Checked, Verdict, judgeAll } from './signer';
import * as smime from './smime';

type Kind = 'pgp' | 'smime';
/** What was around the content: a signature, or encryption that has been taken off. */
export type Layer = { type: 'encryption' } | { type: 'signature'; verdict: Verdict; /** The sender's, which the user may keep. */ certificate?: { pem: string; address: string } };
export type Opened = {
  layers: Layer[];
  /** More of them than are opened. */
  deeper: boolean;
  /** Encrypted with this, and still closed. */
  waits: Kind | null;
  /** What was in the encryption, which the server never sees. */
  shown: Shown | null;
  /** What stands beside signed or encrypted content where the server does not see it, and which of the two that is. */
  beside: Shown[]; besideOf: 'signed' | 'encrypted';
  unread: Shown['unread'];
};
/** What is needed of a message to open it. */
export type Closed = Pick<MessageDetail, 'from' | 'protection' | 'text_body' | 'signed_digest' | 'signed_block'>;
type State = Pick<Crypto, 'ask'> & { state: Pick<keys.CryptoState, 'keys' | 'publicKeys'> };

const plain = (text: string): Shown => ({ text, html: null, attachments: [], unread: null });
const read = (entity: string) => readEntity(entity).catch(() => { throw new Error('What is in this message cannot be read.'); });
const unchecked = (kind: Kind, reason: string): Checked[] => [{ kind, status: 'unchecked', signer: null, emails: [], reason }];

/** The OpenPGP keys that signatures are checked with, and what each key and certificate is used for. One's own is for all its addresses. */
async function signers({ keys: own, publicKeys }: State['state']): Promise<{ armored: string[]; kept: (kind: Kind) => Promise<Kept[]> }> {
  const armored = publicKeys.filter((k) => k.kind === 'pgp').map((k) => k.data);
  const mine: Kept[] = [];
  for (const key of own.filter((k) => k.kind === 'pgp')) {
    armored.push(await pgp.publicOf(key.data));
    mine.push(...(await pgp.describe(key.data)).emails.map((address) => ({ id: key.id, kind: 'pgp' as const, addresses: [address], used: [address] })));
  }
  // Only the kind that is asked for, as each is read with a library of its own.
  return { armored, kept: async (kind) => [...await withGiven(publicKeys.filter((k) => k.kind === kind)), ...mine] };
}

/** Decrypt an OpenPGP message with the user's key. */
async function decryptPgp(armored: string, { state, ask }: State, publicKeys: string[]) {
  const ids = await pgp.recipientsOf(armored);
  const candidates = await pgp.matchingKeys(state.keys.filter((k) => k.kind === 'pgp'), ids);
  const own = state.keys.find((k) => candidates.includes(k.id));
  if (!own) throw new Error(`This message was not encrypted to any of your OpenPGP keys (it is for ${ids.slice(0, 5).join(', ') || 'unknown keys'}).`);
  if (!(await keys.ensureUnlocked(own, ask))) throw new Error('cancelled');
  return pgp.decrypt(armored, [keys.openedPgp(own.id)!], publicKeys);
}

/** Decrypt an S/MIME message with whichever certificate of the user it is for. */
async function decryptSmime(der: string, { state, ask }: State) {
  const own = state.keys.filter((k) => k.kind === 'smime');
  if (!own.length) throw new Error('You have no S/MIME certificate to decrypt this with.');
  for (const key of own) if (!(await keys.ensureUnlocked(key, ask))) throw new Error('cancelled');
  return smime.decrypt(der, own.map((k) => keys.openedSmime(k.id)!).filter(Boolean));
}

/**
 * Open a message: `raw` loads it as it was sent. What is encrypted stays
 * closed unless `decrypt` is set, as that can take a passphrase.
 */
export async function open(message: Closed, raw: () => Promise<string>, crypto: State, decrypt: boolean): Promise<Opened> {
  const { from, protection } = message;
  const { armored, kept: all } = await signers(crypto.state);
  const opened: Opened = { layers: [], deeper: false, waits: null, shown: null, beside: [], besideOf: 'signed', unread: null };
  const signature = async (found: Checked[]) => {
    const kept = await all(found[0].kind);
    const { of, ...verdict } = judgeAll(found, from, kept);
    const sender = verdict.sender?.toLowerCase();
    const certificate = (of as Checked & { certificate?: string | null }).certificate;
    // To keep it for the sender is only offered: that is on the user's word.
    const offered = sender && certificate && !kept.some((one) => one.kind === of.kind && one.id === of.key && one.addresses.includes(sender));
    opened.layers.push({ type: 'signature', verdict, ...(offered ? { certificate: { pem: certificate, address: sender } } : {}) });
  };
  const pgpSignature = (all: pgp.Verdict[]) => signature(all.map((one) => ({ kind: 'pgp', ...one })));
  /** What the server shows is not what was checked, so nothing is known about it. */
  const elsewhere = async (kind: Kind) => {
    opened.layers = [];
    await signature(unchecked(kind, 'it is not clear which part of the message is signed'));
  };

  if (protection === 'pgp-inline-signed') {
    const { text, signatures } = message.signed_block ? await pgp.verifyCleartext(message.signed_block, armored) : { text: null, signatures: [{ status: 'unchecked' as const, signer: null, emails: [], reason: 'it is not built as it should be' }] };
    await pgpSignature(signatures);
    if (text !== null && text.trim() !== message.text_body.trim()) await elsewhere('pgp');
    return opened;
  }
  if (protection === 'pgp-inline') {
    if (!decrypt) return { ...opened, waits: 'pgp' };
    const block = blockOf(message.text_body, '-----BEGIN PGP MESSAGE-----', '-----END PGP MESSAGE-----');
    if (!block) throw new Error('The encrypted part of this message is not complete.');
    const { data, signatures } = await decryptPgp(block, crypto, armored);
    opened.layers.push({ type: 'encryption' });
    if (signatures.length) await pgpSignature(signatures);
    const around = message.text_body.split(block);
    return { ...opened, shown: plain(new TextDecoder().decode(binaryToBytes(data))), besideOf: 'encrypted', beside: [around[0], around.slice(1).join(block)].filter((one) => one.trim()).map((one) => plain(one.trim())) };
  }

  const whole = await raw();
  let entity = whole;
  let decrypted = false;
  const beside: string[] = [];
  for (let depth = 0; ; depth += 1) {
    const said = protectionOf(entity);
    // Without a type of its own it is taken for encrypted, which it need not be.
    const kind = said === 'smime-encrypted' && smime.isSigned(encryptedPayload(entity) ?? '') ? 'smime-opaque' : said;
    if (!kind) break;
    if (depth === MAX_LAYERS) {
      opened.deeper = true;
      break;
    }
    if (kind === 'pgp-signed' || kind === 'smime-signed') {
      const found = splitSigned(entity, kind);
      if (!found) {
        await signature(unchecked(kind === 'pgp-signed' ? 'pgp' : 'smime', 'the signature is not where it should be'));
        break;
      }
      if (kind === 'pgp-signed') await pgpSignature(await pgp.verifyDetached(found.signed, found.signature, armored));
      else await signature((await smime.verify(found.signature, found.signed)).signatures.map(certified));
      entity = found.signed;
      // Beside the outer ones the server shows it.
      if (decrypted) beside.push(...found.beside);
    } else if (kind === 'smime-opaque') {
      const { content, signatures } = await smime.verify(decodedBody(parseEntity(entity)), null);
      await signature(signatures.map(certified));
      if (content === null) break;
      entity = content;
    } else {
      const payload = encryptedPayload(entity);
      if (!decrypt) return { ...opened, waits: kind === 'pgp-encrypted' ? 'pgp' : 'smime' };
      if (!payload) throw new Error('The encrypted part of this message is missing.');
      opened.layers.push({ type: 'encryption' });
      if (kind === 'pgp-encrypted') {
        const { data, signatures } = await decryptPgp(payload, crypto, armored);
        if (signatures.length) await pgpSignature(signatures);
        entity = crlf(data);
      } else {
        entity = crlf(await decryptSmime(payload, crypto));
      }
      decrypted = true;
    }
  }
  if (decrypted) {
    const shown = await read(entity);
    return { ...opened, shown, beside: await Promise.all(beside.map(read)), unread: shown.unread };
  }
  if (entity !== whole && await smime.sha256(entity) !== message.signed_digest) await elsewhere(protection?.startsWith('pgp') ? 'pgp' : 'smime');
  return { ...opened, unread: unreadIn(entity) };
}

/** A signature with a certificate: who issued that is said as well, as nobody has checked it. */
function certified(one: smime.Verdict): Checked & { certificate: string | null } {
  const issued = one.status === 'valid' && one.issuer ? `The certificate says that “${brief(one.issuer, 100)}” issued it; that was not checked.` : '';
  return { ...one, kind: 'smime', note: [one.note, issued].filter(Boolean).join(' ') || undefined };
}
