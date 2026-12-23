// The keys of the mail view, as they are shown and as they work.
import { useEffect } from 'react';
import { hasFlag } from '../types';
import { overlayOpen } from '../ui';
import { Mail, allowed } from './state';

export const SHORTCUTS: [keys: string[], does: string, sending?: boolean][] = [
  [['j'], 'Next message'], [['k'], 'Previous message'],
  [['e'], 'Archive'], [['#', 'Delete'], 'Delete'], [['!'], 'Move to Junk'],
  [['s'], 'Star'], [['u'], 'Mark unread'], [['x'], 'Select'],
  [['c'], 'New message', true], [['r'], 'Reply', true], [['a'], 'Reply all', true], [['f'], 'Forward', true],
  [['/'], 'Search'], [['Esc'], 'Close the message'], [['Shift', 'click'], 'Select a range'], [['?'], 'Show these shortcuts'],
];

/**
 * They act on the message on screen, so not while (`off`) another view or the
 * compose window is in front, or a dialog or menu is open.
 */
export function useShortcuts(mail: Mail, off: boolean, { compose, answer, search, help }: {
  compose?: () => void; answer?: (kind: 'reply' | 'all' | 'forward') => void; search: () => void; help: () => void;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement;
      if (event.defaultPrevented || event.metaKey || event.ctrlKey || event.altKey) return;
      // Compose may have closed on this very key: then only the target tells.
      if (off || overlayOpen() || target.closest('input:not([type="checkbox"]), textarea, select, [contenteditable], .compose')) return;
      const { messages, open, openRef, openListed, openFlags, openFolder, selected, checkedRows } = mail;
      const move = (delta: number) => {
        const index = openListed ? messages.indexOf(openListed) + delta : delta > 0 ? 0 : messages.length - 1;
        if (messages[index]) mail.openRow(messages[index], true);
      };
      const refs = openRef ? [openRef] : open ? [] : checkedRows;
      // Holding a key down is not asking for the next message to go too.
      if (event.repeat && event.key !== 'j' && event.key !== 'k') return;
      const write = (kind: 'reply' | 'all' | 'forward') => { if (answer && selected) { event.preventDefault(); answer(kind); } };
      switch (event.key) {
        case 'j': move(1); break;
        case 'k': move(-1); break;
        case 'e': mail.act('archive', refs); break;
        case '#': case 'Delete': mail.act('delete', refs); break;
        case '!': mail.act('junk', refs); break;
        case 's': if (openRef) mail.act(hasFlag(openFlags, '\\Flagged') ? 'unflag' : 'flag', [openRef]); break;
        case 'u': if (openRef && allowed(openFolder, 'mark_unread')) mail.markUnread(openRef); break;
        case 'x': {
          // The row with the focus, or the one that is open.
          const key = target.closest<HTMLElement>('[data-ref]')?.dataset.ref;
          const row = (key && messages.find((m) => mail.keyOf(m) === key)) || openListed;
          if (row) mail.tick(row, !mail.checked.includes(mail.keyOf(row)));
          break;
        }
        case 'c': if (compose) { event.preventDefault(); compose(); } break;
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
