import { expect, test } from 'bun:test';
import { leftBehind, notSent } from './sent';
import { ApiError, type SendResult } from './types';

test('what did not follow a message that went out is said', () => {
  const result = (saved_copy: boolean, draft_left: boolean, tidied_later: boolean, waiting = false) => ({
    message_id: '<a@b.test>', saved_copy, draft_left, tidied_later, scheduled: waiting ? { id: '1' } : null,
  }) as SendResult;
  expect(leftBehind(result(true, false, false), true)).toBeUndefined();
  const busy = leftBehind(result(false, true, true), true);
  expect(busy).toContain('The message was sent, but the mailbox is busy: it is not in Sent yet, and its unencrypted draft is still in Drafts.');
  expect(busy).toContain('do not send it twice');
  expect(leftBehind(result(true, true, true), true)).toContain('busy: its unencrypted draft is still in Drafts.');
  expect(leftBehind(result(false, true, true, true), true)).toStartWith('The message is waiting to be sent, but');
  expect(leftBehind(result(false, false, false), true)).toBe('The message was sent, but no copy could be kept in Sent.');
  expect(leftBehind(result(false, true, false), true)).toEndWith('its unencrypted draft is still in Drafts. Delete the draft yourself.');
  // Of any other message the draft is as good as a copy.
  expect(leftBehind(result(false, true, false), false)).not.toMatch(/unencrypted|Delete/);
});

test('without an answer of the server the message may be out', () => {
  const page = '<html><head><title>502 Bad Gateway</title></head></html>';
  for (const err of [new ApiError('The server can\u2019t be reached.', 0), new ApiError(page, 502), new ApiError('Bad Gateway', 502), new ApiError('', 503), new ApiError('stream timeout', 504), new TypeError('network error'), new DOMException('aborted', 'AbortError'), new SyntaxError('JSON')]) {
    expect(notSent(err)).toContain('may have been sent. Look in Sent before');
  }
  for (const err of [new ApiError('The mailbox is busy. Try again in a moment.', 503), new ApiError('message refused: 554 no', 422), new ApiError('connection refused', 502), new ApiError('', 500)]) {
    expect(notSent(err)).toBe(err.message);
  }
});
