// The keys of the mail view, as they are shown and as they work.
import { useEffect } from 'react';
import { keyTargets } from '../maillist';
import { hasFlag } from '../types';
import { overlayOpen } from '../ui';
import { Mail, allowed } from './state';

export const SHORTCUTS: [keys: string[], does: string, sending?: boolean][] = [
  [['j'], 'Next message'], [['k'], 'Previous message'],
  [['e'], 'Archive'], [['#', 'Delete'], 'Delete'], [['!'], 'Move to Junk'],
  [['s'], 'Star or unstar'], [['u'], 'Mark unread'], [['x'], 'Select'],
  [['c'], 'New message, in every view', true], [['r'], 'Reply', true], [['a'], 'Reply all', true], [['f'], 'Forward', true],
  [['/'], 'Search'], [['Esc'], 'Close the message'], [['Shift', 'click'], 'Select a range'], [['?'], 'Show these shortcuts'],
];

/** What is said about them besides. */
export const SHORTCUT_NOTE = 'With messages selected, the keys to archive, delete, junk, star and mark unread act on those, not on the open message, and the keys to answer wait until no other message is selected.';

/** Whether a key pressed here is one of the app's: not text, and nothing is open on top. */
export function isShortcut(event: KeyboardEvent): boolean {
  if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey || overlayOpen()) return false;
  // Compose may have closed on this very key: then only the target tells.
  return !(event.target as HTMLElement).closest('input:not([type="checkbox"]), textarea, select, [contenteditable], .compose');
}

/** `c` writes a new message, from every view; not while (`off`) one is being written. */
export function useComposeKey(off: boolean, compose: (() => void) | undefined) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (off || !compose || event.repeat || event.key !== 'c' || !isShortcut(event)) return;
      event.preventDefault();
      compose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });
}

/**
 * They act on the messages on screen, so not while (`off`) another view or the
 * compose window is in front, or a dialog or menu is open.
 */
export function useShortcuts(mail: Mail, off: boolean, { answer, search, help }: {
  answer?: (kind: 'reply' | 'all' | 'forward') => void; search: () => void; help: () => void;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (off || !isShortcut(event)) return;
      const target = event.target as HTMLElement;
      const { messages, open, openTarget, openListed, openFlags, openFolder, current, answering, checkedRows, checkedTargets } = mail;
      const move = (delta: number) => {
        const index = openListed ? messages.indexOf(openListed) + delta : delta > 0 ? 0 : messages.length - 1;
        if (messages[index]) mail.openRow(messages[index], true);
      };
      const { targets, answers } = keyTargets(checkedTargets, openTarget);
      // Holding a key down is not asking for the next message to go too.
      if (event.repeat && event.key !== 'j' && event.key !== 'k') return;
      const write = (kind: 'reply' | 'all' | 'forward') => { if (answer && answers && answering) { event.preventDefault(); answer(kind); } };
      switch (event.key) {
        case 'j': move(1); break;
        case 'k': move(-1); break;
        case 'e': mail.actOn('archive', targets); break;
        case '#': case 'Delete': mail.actOn('delete', targets); break;
        case '!': mail.actOn('junk', targets); break;
        case 's': {
          const starred = checkedRows.length ? checkedRows.every((row) => hasFlag(row.flags, '\\Flagged')) : hasFlag(openFlags, '\\Flagged');
          mail.actOn(starred ? 'unflag' : 'flag', targets);
          break;
        }
        case 'u':
          if (!allowed(checkedRows.length ? current : openFolder, 'mark_unread')) break;
          if (checkedRows.length) mail.actOn('mark_unread', targets);
          else if (openTarget) mail.markUnread();
          break;
        case 'x': {
          // The row with the focus, or the one that is open.
          const key = target.closest<HTMLElement>('[data-ref]')?.dataset.ref;
          const row = (key && messages.find((m) => mail.keyOf(m) === key)) || openListed;
          if (row) mail.tick(row, !mail.checkedKeys.has(mail.keyOf(row)));
          break;
        }
        case 'r': write('reply'); break;
        case 'a': write('all'); break;
        case 'f': write('forward'); break;
        case '/': event.preventDefault(); search(); break;
        case '?': event.preventDefault(); help(); break;
        case 'Escape': if (open) mail.closeMessage(); else if (checkedRows.length) mail.tickAll(false); break;
        default:
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });
}
