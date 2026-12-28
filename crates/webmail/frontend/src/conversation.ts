// An open conversation as data: its messages in all folders, which of them
// are unfolded, and what is said about who writes in it.
import { MessageRef, OpenMessage, Row, refKey } from './maillist';
import { splitSender } from './mail/sender';
import { Message, hasFlag } from './types';

/** A message of a conversation, as its folded line shows it. */
export type Line = Omit<Message, 'suggestion' | 'labels' | 'conversation'> & MessageRef;
/** An unfolded message: `detail` follows. With `remote`, its pictures from other servers are shown. */
export type Letter = { detail: OpenMessage | null; error: string; remote: boolean };

export const isDraft = (line: Pick<Line, 'folder' | 'flags'>) => line.folder === 'Drafts' || hasFlag(line.flags, '\\Draft');

/** Most messages that are unfolded, and so read, without being asked for. */
export const MOST_OPEN = 10;

/** What is unfolded at first: the message that was chosen, which is the newest in the folder, and what is unread. */
export function firstOpen(lines: Line[], chosen: string): string[] {
  const unread = lines.filter((line) => refKey(line) !== chosen && !isDraft(line) && !hasFlag(line.flags, '\\Seen'));
  const keys = new Set([chosen, ...unread.slice(-(MOST_OPEN - 1)).map(refKey)]);
  return lines.map(refKey).filter((key) => keys.has(key));
}

/** What an answer is to: the newest message that is unfolded and here, not a draft. */
export function answered(lines: Line[], shown: string[], letter: (key: string) => Letter | undefined): Letter & { detail: OpenMessage } | null {
  for (const line of [...lines].reverse()) {
    const key = refKey(line);
    const found = shown.includes(key) && !isDraft(line) ? letter(key) : undefined;
    if (found?.detail) return { ...found, detail: found.detail };
  }
  return null;
}

/**
 * What is worth knowing about a sender who was not in the conversation before.
 * Whoever knows a message can answer it, under any name: this says that
 * somebody came in, and when they go by the name of somebody who is there.
 */
export function newcomers(lines: Line[], own: string[]): Map<string, string> {
  const notes = new Map<string, string>();
  const known = new Set(own.map((one) => one.toLowerCase()));
  const names = new Map<string, string>();
  lines.forEach((line, index) => {
    const { name, address } = splitSender(line.from);
    const who = address?.toLowerCase() ?? '';
    if (isDraft(line) || known.has(who)) return;
    known.add(who);
    const plain = name.trim().toLowerCase();
    const before = names.get(plain);
    names.set(plain, address ?? 'no address');
    if (index === 0) return;
    notes.set(refKey(line), before ? `Same name as before, other address (was ${before})` : 'New in this conversation');
  });
  return notes;
}

/** Folded lines in a row from this many on are put away, all but the first and the last. */
const LONG_RUN = 6;

/** The lines to draw; `hidden` stands for those of a long run between two that are drawn. */
export type Piece = { line: Line } | { hidden: Line[] };
export function pieces(lines: Line[], shown: string[], all: boolean): Piece[] {
  const open = new Set(shown);
  const found: Piece[] = [];
  let run: Line[] = [];
  const end = () => {
    if (all || run.length < LONG_RUN) found.push(...run.map((line) => ({ line })));
    else found.push({ line: run[0] }, { hidden: run.slice(1, -1) }, { line: run[run.length - 1] });
    run = [];
  };
  for (const line of lines) {
    if (open.has(refKey(line))) {
      end();
      found.push({ line });
    } else {
      run.push(line);
    }
  }
  end();
  return found;
}

/** Whether opening the row shows more than one message. */
export const isLong = (row: Row | undefined) => (row?.conversation?.count ?? 1) > 1;
