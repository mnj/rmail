// The conversation in the reader: its messages, and what is loaded of those
// that are unfolded, besides the one that was chosen (state.ts has that).
import { useRef, useState } from 'react';
import { folderPath } from '../api';
import { Letter, Line, firstOpen } from '../conversation';
import { Latest, MessageRef, refKey } from '../maillist';
import { Api, ApiError, Label, MessageDetail } from '../types';

export type Thread = {
  /** Where it was opened. */
  folder: string;
  /** The key of the message that was chosen. */
  chosen: string;
  /** Oldest first; null until they are known. */
  lines: Line[] | null;
  /** The keys of those that are unfolded. */
  shown: string[];
  /** The keys of those that were there when it was opened. */
  known: ReadonlySet<string>;
  letters: Record<string, Letter>;
  /** The others could not be listed: only the chosen one is shown. */
  failed: boolean;
};

const nothing: Letter = { detail: null, error: '', remote: false };

export function useThread(api: Api) {
  const [thread, setThread] = useState<Thread | null>(null);
  const now = useRef(thread);
  const [requests] = useState(() => new Latest());
  const [again] = useState(() => new Latest());
  const signal = useRef<AbortSignal>(undefined);
  /** What was changed here since the conversation was opened: an answer that was on its way does not know of it. */
  const changes = useRef<((lines: Line[]) => Line[])[]>([]);

  const set = (next: Thread | null) => {
    now.current = next;
    setThread(next);
  };
  const setLetter = (key: string, letter: Letter) => {
    if (now.current) set({ ...now.current, letters: { ...now.current.letters, [key]: letter } });
  };
  const change = (how: (lines: Line[]) => Line[]) => {
    if (!now.current) return;
    changes.current.push(how);
    if (now.current.lines) set({ ...now.current, lines: how(now.current.lines) });
  };
  const fetchLines = async (ref: { folder: string; uid: number }, abort: AbortSignal) => {
    const before = changes.current.length;
    const { messages } = await api<{ messages: Line[] }>(`${folderPath(ref.folder)}/messages/${ref.uid}/conversation`, { signal: abort });
    return changes.current.slice(before).reduce((lines, how) => how(lines), messages);
  };

  /** Show the conversation of a message that is being opened. */
  async function begin(ref: { folder: string; uid: number }) {
    again.cancel();
    const ticket = requests.begin();
    // Kept until another one is shown: everything unfolded belongs to it.
    signal.current = ticket.signal;
    changes.current = [];
    set({ folder: ref.folder, chosen: '', lines: null, shown: [], known: new Set(), letters: {}, failed: false });
    let lines: Line[];
    try {
      lines = await fetchLines(ref, ticket.signal);
    } catch {
      if (ticket.current() && now.current) set({ ...now.current, failed: true });
      return;
    }
    if (!ticket.current() || !now.current) return;
    const chosen = lines.find((line) => line.folder === ref.folder && line.uid === ref.uid);
    if (!chosen) {
      set({ ...now.current, failed: true });
      return;
    }
    const key = refKey(chosen);
    const shown = firstOpen(lines, key);
    set({ ...now.current, chosen: key, lines, shown, known: new Set(lines.map(refKey)) });
    lines.filter((line) => refKey(line) !== key && shown.includes(refKey(line))).forEach((line) => { load(line); });
  }

  function end() {
    requests.cancel();
    again.cancel();
    if (now.current) set(null);
  }

  async function load(ref: MessageRef, remote = false) {
    const key = refKey(ref);
    const belongs = signal.current;
    const before = now.current?.letters[key];
    if (!remote) setLetter(key, nothing);
    try {
      const detail = await api<MessageDetail>(`${folderPath(ref.folder)}/messages/${ref.uid}${remote ? '?remote_content=1' : ''}`, { signal: belongs });
      if (belongs !== signal.current || belongs?.aborted) return;
      if (detail.uidvalidity !== ref.uidvalidity) throw new ApiError('', 404);
      setLetter(key, { detail: { ...detail, folder: ref.folder, ...(remote ? { has_remote_content: false } : {}) }, error: '', remote });
    } catch (err) {
      if (belongs !== signal.current || belongs?.aborted) return;
      const missing = err instanceof ApiError && err.status === 404;
      setLetter(key, { ...(before ?? nothing), error: missing ? 'This message is no longer in its folder.' : (err as Error).message });
    }
  }

  /** Unfold a message, or fold it up. */
  function toggle(line: Line) {
    if (!now.current) return;
    const key = refKey(line);
    const { shown, letters, chosen } = now.current;
    if (shown.includes(key)) {
      set({ ...now.current, shown: shown.filter((one) => one !== key) });
      return;
    }
    set({ ...now.current, shown: [...shown, key] });
    if (key !== chosen && !letters[key]?.detail) load(line);
  }

  /** Look for messages that came or went, and leave what is unfolded as it is. */
  async function reload() {
    const before = now.current;
    if (!before?.lines) return;
    // The one that was chosen may have left the folder: then any other one here will do.
    const here = before.lines.filter((line) => line.folder === before.folder).reverse();
    const from = [...here.filter((line) => refKey(line) === before.chosen), ...here.filter((line) => refKey(line) !== before.chosen)].slice(0, 3);
    const ticket = again.begin();
    try {
      for (const line of from) {
        try {
          const lines = await fetchLines(line, ticket.signal);
          if (ticket.current() && now.current?.lines && now.current.chosen === before.chosen) set({ ...now.current, lines });
          return;
        } catch (err) {
          // What is shown stays; whoever asked has said what is wrong with the server.
          if (!(err instanceof ApiError && err.status === 404)) return;
        }
      }
    } finally {
      ticket.end();
    }
  }

  /** Flags or labels of messages changed. */
  function mark(refs: MessageRef[], flags: (flags: string[]) => string[], labels?: Label[]) {
    if (!now.current) return;
    const keys = new Set(refs.map(refKey));
    const letters = { ...now.current.letters };
    for (const key of Object.keys(letters)) {
      const { detail } = letters[key];
      if (detail && keys.has(key)) letters[key] = { ...letters[key], detail: { ...detail, flags: flags(detail.flags), labels: labels ?? detail.labels } };
    }
    set({ ...now.current, letters });
    change((lines) => lines.map((line) => (keys.has(refKey(line)) ? { ...line, flags: flags(line.flags) } : line)));
  }

  /** Messages left their folder. */
  function drop(refs: MessageRef[]) {
    const keys = new Set(refs.map(refKey));
    change((lines) => lines.filter((line) => !keys.has(refKey(line))));
  }

  /** Messages came back that were there before, by their new keys. */
  function know(keys: string[]) {
    if (now.current) set({ ...now.current, known: new Set([...now.current.known, ...keys]) });
  }

  return { thread, now, begin, end, load, toggle, reload, mark, drop, know };
}
