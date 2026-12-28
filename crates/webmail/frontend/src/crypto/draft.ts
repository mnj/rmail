// How a draft is to be protected, as it is opened: what was chosen for it, and
// the content of one that is encrypted already, as a message is that was taken
// back before it was sent.
import type { Upload } from '../draftfiles';
import { MessageDetail } from '../types';
import { Chosen, Technology } from './compose';
import type { Crypto } from './hook';
import { Shown, bytesToBinary } from './mime';
import { open } from './open';

export type Protection = { security: Chosen; technology: Technology | null };
type Draft = Pick<MessageDetail, 'draft_protection' | 'protection'>;

/** Encrypted as a whole. A text with an encrypted block in it is one like any other: the block can be quoted. */
export const isSealed = ({ protection }: Draft) => protection === 'pgp-encrypted' || protection === 'smime-encrypted';

const chosen: Chosen[] = ['none', 'sign', 'encrypt', 'sign-encrypt'];
const kinds: (Technology | null)[] = ['pgp', 'smime', null];

/** What was chosen, or else what the draft is; whatever is not understood is asked, never taken for “not”. */
export function protectionOf(draft: Draft, signedInside = false): Protection {
  const { draft_protection: said, protection } = draft;
  const sealed = isSealed(draft);
  // One that is encrypted was meant to be, whatever is said.
  if (said && !(said.security === 'none' && sealed)) {
    const known = chosen.includes(said.security) && kinds.includes(said.technology ?? null);
    return known ? { security: said.security, technology: said.technology ?? null } : { security: 'ask', technology: null };
  }
  if (!protection || protection.startsWith('pgp-inline')) return { security: 'none', technology: null };
  const security = !sealed ? 'sign' : signedInside ? 'sign-encrypt' : 'encrypt';
  return { security, technology: protection.startsWith('smime') ? 'smime' : 'pgp' };
}

/**
 * How an answer starts. What came encrypted is answered signed and encrypted,
 * the same way, by a user who has a key for that; `have` is null while that is
 * not known, and then it is not left open without a word. All else is up to
 * the user, as there is no setting for it.
 */
export function protectionOfAnswer({ protection }: Pick<MessageDetail, 'protection'>, have: Technology[] | null): Protection & { assumed?: boolean } {
  const technology: Technology | null = protection === 'smime-encrypted' ? 'smime' : protection === 'pgp-encrypted' || protection === 'pgp-inline' ? 'pgp' : null;
  const answers = technology !== null && (have === null || have.includes(technology));
  return answers ? { security: 'sign-encrypt', technology, ...(have === null && { assumed: true }) } : { security: 'none', technology: null };
}

/** What is left of an `assumed` one when the user's keys are known. */
export const onceKnown = (assumed: Protection, have: Technology[]): Protection =>
  (assumed.technology && have.includes(assumed.technology) ? assumed : { security: 'none', technology: null });

const words: Record<Chosen, string> = { none: 'not to be signed', sign: 'to be signed', encrypt: 'to be encrypted', 'sign-encrypt': 'to be signed and encrypted', ask: '' };

/** What to say when another program changed the draft: it does not take over what was chosen. */
export function changedNote({ draft_protection: said }: Draft): string | undefined {
  if (!said?.changed_elsewhere) return undefined;
  const was = words[said.security];
  return was
    ? `Another program changed this draft. It was ${was}: see whether that still holds.`
    : 'This draft comes from another program, and may be one that was to be signed or encrypted. Choose how to protect it before you send it.';
}

/** The same when this window's draft is not the last one, or gone: by its likeness to another. What was chosen there is chosen here from then on. */
export function changedInWindow({ security }: Protection): string {
  const was = words[security];
  return was
    ? `This draft was changed, sent or deleted elsewhere. It, or one like it, was ${was}, and that is chosen now: change it if you do not want that.`
    : 'This draft was changed, sent or deleted elsewhere, and may be to be signed or encrypted. Choose how to protect it before you send it.';
}

/** The files of a decrypted message as those of one being written; images that are in its text stay there. */
export function uploadsOf(shown: Shown): Upload[] {
  return shown.attachments
    .filter((one) => !(one.contentId && shown.html?.includes(`cid:${one.contentId}`)))
    .map((one) => ({ filename: one.filename, content_type: one.mimeType, data: btoa(bytesToBinary(one.content)), size: one.content.length }));
}

/** Open an encrypted draft with the user's key. It stays where it is, whatever comes of it. */
export async function openDraft(crypto: Crypto, message: MessageDetail, raw: () => Promise<string>): Promise<{ shown: Shown; signed: boolean }> {
  const failed = (why: string) => new Error(`The draft is encrypted and could not be opened: ${why} It is still in Drafts.`);
  const state = crypto.state ?? await crypto.latest().catch(() => { throw failed('your keys could not be loaded.'); });
  try {
    const { shown, layers, beside, deeper } = await open(message, raw, { state, ask: crypto.ask }, true);
    // It would be lost with the next saving.
    if (!shown || beside.length || deeper) throw new Error('it is not one that was written here.');
    return { shown, signed: layers.some((layer) => layer.type === 'signature') };
  } catch (err) {
    const why = (err as Error).message;
    throw failed(why === 'cancelled' ? 'it needs your passphrase.' : why || 'it cannot be read.');
  }
}
