// What the user has to know about a message that went out, when the mailbox
// did not follow.
import { ApiError, SendResult } from './types';

/** Nobody knows whether it went out. */
export const UNANSWERED = 'No answer came from the server, so the message may have been sent. Look in Sent before you send it again.';

/**
 * Why `/api/send` failed. Without an answer, or with one that only a proxy
 * gave, the message may be out: whoever sends it again must know.
 */
export function notSent(err: unknown): string {
  const text = (err as Error).message;
  // The server gives a reason of its own; a proxy a page, or just the name of the status.
  const page = /^\s*(?:<|$)|^(?:bad gateway|service (?:temporarily )?unavailable|gateway time-?out)$/i.test(text);
  const answered = err instanceof ApiError && err.status !== 0 && err.status !== 504 && !(page && err.status >= 502);
  return answered ? text : UNANSWERED;
}

/** What is not as it should be in Sent and Drafts, if anything. The message itself is out, or waits to be sent. */
export function leftBehind({ scheduled, saved_copy, draft_left, tidied_later }: SendResult, encrypted: boolean): string | undefined {
  if (saved_copy && !draft_left) return undefined;
  const out = scheduled ? 'The message is waiting to be sent' : 'The message was sent';
  const draft = encrypted ? 'its unencrypted draft is' : 'its draft is';
  if (tidied_later) {
    const open = [!saved_copy && 'it is not in Sent yet', draft_left && `${draft} still in Drafts`].filter(Boolean).join(', and ');
    return `${out}, but the mailbox is busy: ${open}. That is tried again for half an hour; do not send it twice.`;
  }
  const left = [!saved_copy && 'no copy could be kept in Sent', draft_left && `${draft} still in Drafts`].filter(Boolean).join(', and ');
  return `${out}, but ${left}.${draft_left ? (encrypted ? ' Delete the draft yourself.' : ' That is all there is of it now.') : ''}`;
}
