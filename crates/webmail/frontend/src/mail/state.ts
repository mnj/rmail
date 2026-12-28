// The mail on screen: folders, the list, the open message, and everything
// that can be done to them. The views (folders.tsx, list.tsx, reader.tsx)
// only draw what is here.
//
// What is shown follows the address (navigation.ts): choosing a folder or a
// message goes there, and `follow` does the rest, the same for a click, for
// Back and for a link opened in a new tab.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { folderPath, isShownElsewhere } from '../api';
import { prompt } from '../ask';
import { retryDelay, useBusyTurn } from '../connection';
import {
  Latest, MailList, MessageRef, OpenMessage, Row, Target, Ticks, View, appendPage, elsewhere, emptyList, fetchShown, holds, markRows, messagesFor, refKey, refreshList, refsOf, removeRows, rowAfter, rowKey, targetOf, tickRows, ticksFor, updateRows, withFlag,
} from '../maillist';
import { Letter, Line, answered, isLong } from '../conversation';
import { nav } from '../navigation';
import { Notices } from '../notices';
import { INBOX, MailRoute } from '../routes';
import { Api, ApiError, BulkMoved, Folder, Label, MessageDetail, MessagePage, can, hasFlag, isTrash, isUserFolder, sharedFolderName, sortFolders, standardFolders } from '../types';
import { overlayOpen } from '../ui';
import { useThread } from './thread';

export const PAGE = 50;
/** Most messages the server changes in one request. */
const MAX_BULK = 1000;

/** The message in the reader, from the moment it is chosen: its row says which, `detail` follows. */
export type Open = {
  folder: string; uid: number; uidvalidity?: number; subject: string; flags: string[]; detail: OpenMessage | null; error: string;
  /** It is not there any more: nothing can be done to it. */
  gone?: boolean;
};

export const messageCount = (n: number) => `${n} message${n === 1 ? '' : 's'}`;
export const folderLabel = (folder: Folder) => (folder.owner ? sharedFolderName(folder) : folder.name === 'INBOX' ? 'Inbox' : folder.name);

/** Whether a bulk action is possible in `folder`: always in the user's own folders, by the rights in a shared one. */
export function allowed(folder: Folder | undefined, action: string) {
  if (!folder?.owner) return true;
  switch (action) {
    case 'mark_read': case 'mark_unread': return can(folder, 's');
    case 'flag': case 'unflag': return can(folder, 'w');
    case 'delete': return can(folder, 't') && can(folder, 'e');
    default: return false;
  }
}

/** Everything the mail views need. Lives as long as the user is signed in, so that mail is as it was left on return from the calendar. */
export function useMail({ api, offline, conversations, notices: { flash, fail, dismiss } }: {
  api: Api; offline: boolean; notices: Notices;
  /** Whether lists show conversations. A search finds messages either way. */
  conversations: boolean;
}) {
  const [folders, setFolders] = useState(standardFolders);
  /** Until the server has listed the folders: how often it failed to, and whether the user asked again. */
  const [foldersWait, setFoldersWait] = useState<{ failures: number; asked?: boolean } | null>({ failures: 0 });
  const [list, setList] = useState<MailList>(() => emptyList({ folder: 'INBOX', query: '', meaning: false }));
  /** Why a list with nothing in it yet could not be loaded, and how often in a row. */
  const [listFailed, setListFailed] = useState<{ error: Error; failures: number } | null>(null);
  /** Why the last refresh in the background failed, other than being offline. */
  const [syncError, setSyncError] = useState('');
  const [loading, setLoading] = useState(false);
  const [open, setOpenState] = useState<Open | null>(null);
  const [checked, setChecked] = useState<Ticks>(new Map());
  /** The row ticked last, where a range with Shift starts. */
  const tickedLast = useRef<string | null>(null);
  const [query, setQuery] = useState('');
  /** Search by meaning (the user's index) rather than by words. */
  const [byMeaning, setByMeaning] = useState(false);
  const [remoteLoaded, setRemoteLoaded] = useState(false);
  const listEl = useRef<HTMLDivElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);

  // What is on screen now, for code that continues after a response: by then
  // the state it closed over may be of another folder or message.
  const listNow = useRef(list);
  const openNow = useRef(open);
  const foldersNow = useRef(folders);
  /** Whether anything has been asked for yet. */
  const started = useRef(false);
  /** Where mail is, also while another view is in front. */
  const [place, setPlace] = useState<MailRoute>(INBOX);
  const [requests] = useState(() => ({ list: new Latest(), open: new Latest(), folders: new Latest() }));
  const [gone] = useState(() => new Set<string>());
  /** Messages a move or delete is under way for. */
  const [moving] = useState(() => new Set<string>());
  /** Which row a message was opened from, by the keys of both: another one may stand for its conversation when it is opened again. */
  const [openedFrom] = useState(() => new Map<string, string>());
  /** Counts changes applied to the list, so a refresh from before one is not used. */
  const changes = useRef(0);

  const { thread, now: threadNow, ...reader } = useThread(api);
  const grouped = useRef(conversations);

  /** Track work nobody asked for: its failure shows above the list until some later work succeeds. */
  const background = (work: Promise<unknown>) => work.then(() => setSyncError(''), (err) => { if (!isShownElsewhere(err)) setSyncError((err as Error).message); });

  // -- The list --------------------------------------------------------------

  const rowElement = (key: string) => listEl.current?.querySelector<HTMLElement>(`[data-ref="${CSS.escape(key)}"]`);

  /** Where the visible rows are, to put them back there after the list changes around them. */
  const held = useRef<{ key: string; top: number }[]>([]);
  const updateList = (change: (list: MailList) => MailList) => {
    const box = listEl.current;
    // At the very top, new mail should push the rest down instead.
    held.current = [];
    if (box && box.scrollTop > 0) {
      const edge = box.getBoundingClientRect().top;
      for (const row of box.querySelectorAll<HTMLElement>('[data-ref]')) {
        const { top, bottom } = row.getBoundingClientRect();
        if (bottom > edge) held.current.push({ key: row.dataset.ref!, top });
        if (held.current.length === 30) break;
      }
    }
    listNow.current = change(listNow.current);
    setList(listNow.current);
  };
  useLayoutEffect(() => {
    for (const { key, top } of held.current) {
      const row = rowElement(key);
      if (!row) continue;
      listEl.current!.scrollTop += row.getBoundingClientRect().top - top;
      break;
    }
    held.current = [];
  }, [list.rows]);

  /** Whether the server has listed them, now. */
  const loadFolders = async (): Promise<boolean> => {
    const ticket = requests.folders.begin();
    const waiting = () => foldersNow.current === standardFolders;
    try {
      const next = sortFolders(await api<Folder[]>('/api/folders'));
      // The first answer counts even when they were asked for again since: those of a slow server would never be shown.
      if (!ticket.current() && !waiting()) return false;
      const first = waiting();
      foldersNow.current = next;
      setFolders(next);
      setFoldersWait(null);
      // What kept the folders away probably kept the list away too.
      if (first && !listNow.current.loaded && !requests.list.pending) background(syncList());
      return true;
    } catch (err) {
      if (!waiting()) throw err;
      // Said where the folders would be. After having been offline they are asked for anyway.
      if (ticket.current()) setFoldersWait((wait) => ({ failures: isShownElsewhere(err) ? 0 : (wait?.failures ?? 0) + 1 }));
      return false;
    } finally {
      ticket.end();
    }
  };
  const retryFolders = () => {
    setFoldersWait((wait) => wait && { ...wait, asked: true });
    loadFolders();
  };
  useEffect(() => {
    if (offline || !foldersWait?.failures || foldersWait.asked) return;
    const id = window.setTimeout(loadFolders, retryDelay(foldersWait.failures));
    return () => window.clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [foldersWait, offline]);

  const fetchPage = (shown: View, limit: number, offset: number, signal: AbortSignal) => {
    const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
    if (shown.query) params.set('q', shown.query);
    if (shown.query && shown.meaning) params.set('semantic', '1');
    if (!shown.query && grouped.current) params.set('conversations', '1');
    return api<MessagePage>(`${folderPath(shown.folder)}/messages?${params}`, { signal });
  };

  /** Bring the list up to date with the server, keeping what is loaded, ticked and in view. */
  async function syncList(): Promise<void> {
    const ticket = requests.list.begin();
    setLoading(true);
    const shown = listNow.current;
    try {
      let page: MessagePage;
      let seen: number;
      do {
        seen = changes.current;
        page = await fetchShown(listNow.current, PAGE, (limit, offset) => fetchPage(shown, limit, offset, ticket.signal));
        if (!ticket.current()) return;
      } while (seen !== changes.current);
      updateList((current) => refreshList(current, page, gone));
      setListFailed(null);
    } catch (err) {
      if (!ticket.current()) return;
      if (err instanceof ApiError && err.status === 404 && shown.folder !== 'INBOX') {
        // Gone, or just failing? Only a list of the folders without it says so.
        const was = folderNamed(shown.folder);
        const listed = await loadFolders().catch(() => false);
        if (ticket.current() && listed && !folderNamed(shown.folder)) {
          leaveFolder(shown.folder, was);
          return;
        }
      }
      if (!ticket.current()) return;
      if (shown.loaded) throw err;
      setListFailed((failed) => ({ error: err as Error, failures: (failed?.failures ?? 0) + 1 }));
    } finally {
      if (ticket.end()) setLoading(false);
    }
  }

  function retryList() {
    // The button goes while it is tried.
    listEl.current?.focus({ preventScroll: true });
    setListFailed(null);
    background(syncList());
  }
  useEffect(() => {
    // Asking again does not change a refusal. Not found is asked again as long as the folder is listed.
    const { error } = listFailed ?? {};
    if (offline || !listFailed || (error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 404)) return;
    const id = window.setTimeout(() => { if (!requests.list.pending) background(syncList()); }, retryDelay(listFailed.failures));
    return () => window.clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [listFailed, offline]);

  /** Go to the Inbox from a folder that was deleted or renamed elsewhere, or is not shared any more. */
  function leaveFolder(name: string, was?: Folder) {
    if (openNow.current?.folder === name) leaveMessage();
    // A name that was never among the folders comes from a link, and can say anything.
    flash(`${was ? `The folder ${folderLabel(was)} is no longer there.` : 'There is no such folder.'} This is your Inbox.`, undefined, 10);
    focusRow({ folder: name, uid: 0 });
    goMail({ folder: 'INBOX' }, true);
  }

  /** Show another folder or search. The rows go at once, so nothing can be done to the ones before. */
  function show(next: View): Promise<void> {
    updateList(() => emptyList(next));
    setListFailed(null);
    setChecked(new Map());
    tickedLast.current = null;
    return syncList().catch(fail);
  }

  async function loadMore() {
    const ticket = requests.list.begin();
    setLoading(true);
    const seen = changes.current;
    let complete = true;
    try {
      const page = await fetchPage(listNow.current, PAGE, listNow.current.rows.length, ticket.signal);
      if (!ticket.current()) return;
      const more = appendPage(listNow.current, page, gone);
      updateList(() => more.list);
      complete = more.complete && seen === changes.current;
    } catch (err) {
      if (ticket.current()) fail(err, 'Could not load more');
    } finally {
      if (ticket.end()) setLoading(false);
    }
    if (!complete) background(syncList());
  }

  const refresh = () => {
    reader.reload();
    return background(Promise.all([loadFolders(), syncList()]));
  };

  // The server is back: catch up with what was missed.
  const wasOffline = useRef(false);
  useEffect(() => {
    if (offline) {
      wasOffline.current = true;
    } else if (wasOffline.current) {
      wasOffline.current = false;
      refresh();
      if (openNow.current?.error) retryOpen();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [offline]);

  // New mail without a manual refresh.
  const poll = useRef(() => {});
  poll.current = () => {
    if (document.visibilityState !== 'visible' || offline || listNow.current.query) return;
    reader.reload();
    // A page the user asked for is on its way: it is fresh enough.
    background(requests.list.pending ? loadFolders() : Promise.all([loadFolders(), syncList()]));
  };
  useEffect(() => {
    const id = window.setInterval(() => poll.current(), 60000);
    return () => window.clearInterval(id);
  }, []);

  // The rest of a large account comes in bit by bit: not a minute later.
  useEffect(() => {
    if (!list.sorting || offline) return;
    const id = window.setTimeout(() => { if (!requests.list.pending) background(syncList()); }, 5000);
    return () => window.clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [list, offline]);

  // Switched in the settings: the list follows at once. The open message is opened again when mail is in front, by its
  // address: loaded behind the settings, the rest of its conversation would count as read, unseen.
  useEffect(() => {
    if (grouped.current === conversations) return;
    grouped.current = conversations;
    if (!started.current) return;
    const { folder: name, query: text, meaning } = listNow.current;
    show({ folder: name, query: text, meaning });
    if (openNow.current) leaveMessage();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conversations]);

  // The same after the mailbox was busy. What was never loaded is tried again where that is said.
  const turn = useBusyTurn();
  useEffect(() => {
    if (!turn) return;
    if (listNow.current.loaded && foldersNow.current !== standardFolders) poll.current();
    if (openNow.current?.error && !openNow.current.gone) retryOpen();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [turn]);

  const folder = list.folder;
  const messages = list.rows;
  const total = list.total;
  const folderNamed = (name: string) => foldersNow.current.find((f) => f.name === name);
  const current = useMemo(() => folders.find((f) => f.name === folder), [folders, folder]);
  const userFolders = useMemo(() => folders.filter(isUserFolder), [folders]);
  /** The ticked rows, and what is acted on: the messages they had then. */
  const ticked = useMemo(() => messages.flatMap((row) => {
    const refs = checked.get(rowKey(row));
    const target = refs && targetOf(row, refs);
    return target?.refs.length ? [{ row, target }] : [];
  }), [messages, checked]);
  const checkedRows = useMemo(() => ticked.map(({ row }) => row), [ticked]);
  const checkedTargets = useMemo(() => ticked.map(({ target }) => target), [ticked]);
  const checkedKeys = useMemo(() => new Set(checkedRows.map(rowKey)), [checkedRows]);
  /** Sent and Drafts list who a message is for; the sender is always the user. */
  const outgoing = current?.special_use === '\\Sent' || current?.special_use === '\\Drafts';

  const selected = open?.detail ?? null;
  const openIs = (row: Row) => open !== null && holds(row, open) && (open.uidvalidity ?? row.uidvalidity) === row.uidvalidity;
  /** The open message, for acting on it (a related message's UIDVALIDITY comes with it). */
  const openRef: MessageRef | null = open && !open.gone && open.uidvalidity !== undefined ? { folder: open.folder, uid: open.uid, uidvalidity: open.uidvalidity } : null;
  const openFolder = open ? folders.find((f) => f.name === open.folder) : undefined;
  /** The open message's row, while it is listed. */
  const openListed = messages.find(openIs);
  /** The messages of the open conversation, oldest first; null while a message is shown by itself. */
  const lines: Line[] | null = thread?.lines && thread.lines.length > 1 ? thread.lines : null;
  /** It is not known yet what else belongs to the open message. */
  const linesWait = Boolean(thread && !thread.lines && !thread.failed && !open?.error && (!openListed || isLong(openListed)));
  const here = lines?.filter((line) => line.folder === open?.folder && line.uidvalidity === open.uidvalidity);
  /** What the keys and buttons act on: the open message, or those of its conversation that were in this folder when it was opened. */
  const openTarget = ((): Target | null => {
    if (!openRef) return null;
    if (!here?.length) return openListed?.conversation && linesWait ? targetOf(openListed) : { refs: [openRef], late: [], newest: openRef, starred: [], single: true };
    const all = here.map(({ folder: name, uidvalidity, uid }) => ({ folder: name, uidvalidity, uid })).reverse();
    const isStarred = new Set(here.filter((line) => hasFlag(line.flags, '\\Flagged')).map(refKey));
    const chosenThen = (ref: MessageRef) => thread!.known.has(refKey(ref));
    // The list can know of one that the conversation does not have yet.
    const listed = openListed ? refsOf(openListed).filter((ref) => !chosenThen(ref)) : [];
    const late = [...new Map([...all.filter((ref) => !chosenThen(ref)), ...listed].map((ref) => [refKey(ref), ref])).values()];
    const refs = all.filter(chosenThen);
    return { refs, late, newest: all[0], starred: all.filter((ref) => isStarred.has(refKey(ref))), single: false };
  })();
  const openFlags = here?.length
    ? [...(here.every((line) => hasFlag(line.flags, '\\Seen')) ? ['\\Seen'] : []), ...(here.some((line) => hasFlag(line.flags, '\\Flagged')) ? ['\\Flagged'] : [])]
    : selected?.flags ?? open?.flags ?? [];
  const chosen: Letter = { detail: selected, error: open?.error ?? '', remote: remoteLoaded };
  /** What is there of an unfolded message. */
  const letterOf = (key: string): Letter | undefined => (key === thread?.chosen ? chosen : thread?.letters[key]);
  /** The message an answer is to. */
  const answering = lines ? answered(lines, thread!.shown, letterOf) : selected && { ...chosen, detail: selected };

  // -- Reading ---------------------------------------------------------------

  const setOpen = (next: Open | null) => {
    openNow.current = next;
    setOpenState(next);
  };

  async function openMessage(target: { folder: string; uid: number; uidvalidity?: number; subject?: string; flags?: string[] }) {
    const ticket = requests.open.begin();
    const { folder: name, uid, uidvalidity } = target;
    const next: Open = { folder: name, uid, uidvalidity, subject: target.subject ?? '', flags: target.flags ?? [], detail: null, error: '' };
    // Chosen from here on: what the keys and buttons act on is what is marked in the list.
    setOpen(next);
    setRemoteLoaded(false);
    if (grouped.current && !listNow.current.query && folderNamed(name)?.special_use !== '\\Drafts') reader.begin(next);
    else reader.end();
    const from = uidvalidity !== undefined && listNow.current.rows.find((row) => row.uidvalidity === uidvalidity && holds(row, target));
    if (from && from.conversation) openedFrom.set(refKey({ folder: name, uid, uidvalidity }), rowKey(from));
    let detail: MessageDetail;
    try {
      detail = await api<MessageDetail>(`${folderPath(name)}/messages/${uid}`, { signal: ticket.signal });
      if (!ticket.current()) return;
      if (uidvalidity !== undefined && detail.uidvalidity !== uidvalidity) throw new ApiError('', 404);
    } catch (err) {
      if (!ticket.current()) return;
      const missing = err instanceof ApiError && err.status === 404;
      setOpen({ ...next, gone: missing, error: missing ? 'This message is no longer in this folder.' : (err as Error).message });
      if (!missing) return;
      // Not into `gone`: the refresh brings it back if it is there after all.
      if (uidvalidity !== undefined) {
        changes.current += 1;
        updateList((now) => removeRows(now, [{ folder: name, uid, uidvalidity }]));
        // What is left of its conversation is there to be read.
        const left = presentRow({ folder: name, uid, uidvalidity });
        if (left && left.uid !== uid && nav().route.view === 'mail') goMail({ folder: name, message: left }, true);
      }
      refresh();
      return;
    } finally {
      ticket.end();
    }
    const ref = { folder: name, uid, uidvalidity: detail.uidvalidity };
    // The address as it can be kept: a UID alone may be another message one day.
    if (uidvalidity === undefined) goMail({ folder: name, message: ref }, true);
    setOpen({ ...next, uidvalidity: detail.uidvalidity, detail: { ...detail, folder: name } });
    if (!threadNow.current) await read({ ...detail, folder: name });
  }

  /** The row that stands now for the conversation a message was opened from. */
  function presentRow(ref: MessageRef): Row | undefined {
    const key = openedFrom.get(refKey(ref));
    return key === undefined ? undefined : listNow.current.rows.find((row) => rowKey(row) === key);
  }

  // It may be one of several: each of those is read when it is on screen (conversation.tsx).
  const alone = thread && selected && !linesWait && !lines ? refKey(selected) : '';
  useEffect(() => {
    if (alone && selected) read(selected);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alone]);

  /** The message is on screen: it is read. */
  async function read({ folder: name, uid, uidvalidity, flags: before }: MessageRef & { flags: string[] }) {
    if (hasFlag(before, '\\Seen') || !can(folderNamed(name), 's')) return;
    try {
      await api(`${folderPath(name)}/messages/${uid}`, { method: 'PATCH', body: JSON.stringify({ seen: true, uidvalidity }) });
    } catch {
      return; // It stays unread, as the list shows.
    }
    changed([{ folder: name, uid, uidvalidity }], (flags) => withFlag(flags, '\\Seen', true));
    background(loadFolders());
  }

  function retryOpen() {
    if (openNow.current) openMessage(openNow.current);
  }

  // -- Going places ----------------------------------------------------------

  /** Go to a folder, a search in it or a message. What is not given stays as it is in the same folder. */
  function goMail(to: Partial<MailRoute> & { folder: string }, replace = false) {
    const now = listNow.current;
    const here = to.folder === now.folder ? { query: now.query, meaning: now.meaning } : { query: '', meaning: false };
    const { query: text, meaning } = { ...here, ...to };
    const message = to.message && { uid: to.message.uid, uidvalidity: to.message.uidvalidity };
    const route: MailRoute = { view: 'mail', folder: to.folder, query: text, meaning, ...(message ? { message } : {}) };
    // The end of something begun here does not take the user back from the calendar.
    if (nav().route.view === 'mail') nav().go(route, { replace });
    else follow(route);
  }

  /** Show what the address says, changing only what is not so already. */
  function follow(route: MailRoute) {
    setPlace(route);
    const now = listNow.current;
    const { folder: name, message } = route;
    if (!started.current || now.folder !== name || now.query !== route.query || now.meaning !== route.meaning) {
      started.current = true;
      setQuery(route.query);
      if (route.query) setByMeaning(route.meaning);
      show({ folder: name, query: route.query, meaning: route.meaning });
    }
    const was = openNow.current;
    if (!message) {
      if (!was) return;
      leaveMessage();
      focusRow(was);
    } else if (!was || was.folder !== name || was.uid !== message.uid || (message.uidvalidity !== undefined && was.uidvalidity !== undefined && message.uidvalidity !== was.uidvalidity)) {
      const row = listNow.current.rows.find((r) => holds(r, { folder: name, uid: message.uid }) && (message.uidvalidity ?? r.uidvalidity) === r.uidvalidity);
      openMessage({ folder: name, uid: message.uid, uidvalidity: message.uidvalidity ?? row?.uidvalidity, subject: row?.subject, flags: row?.flags });
    }
  }
  const following = useRef(follow);
  following.current = follow;
  useEffect(() => {
    const look = () => {
      const { route } = nav();
      const there = route.view === 'mail' && route.message;
      // Back to a message that was moved away while another view was in front.
      const ref = there && there.uidvalidity && { folder: route.folder, uid: there.uid, uidvalidity: there.uidvalidity };
      if (ref && gone.has(refKey(ref))) {
        const left = presentRow(ref);
        nav().go({ ...route, message: left && { uid: left.uid, uidvalidity: left.uidvalidity } }, { replace: true });
      } else if (route.view === 'mail') following.current(route);
      else if (!started.current) following.current(INBOX);
    };
    look();
    background(loadFolders());
    return nav().subscribe(look);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** Choose a message of the list. One after another (`next`) counts as one step of Back. */
  function openRow(row: MessageRef, next = false) {
    goMail({ folder: row.folder, message: row }, next && openNow.current !== null);
  }

  /** Open a related message, in its own folder. */
  function openRelated(target: string, uid: number) {
    goMail({ folder: target, message: { uid } });
  }

  function leaveMessage() {
    requests.open.cancel();
    reader.end();
    setOpen(null);
  }

  function closeMessage() {
    goMail({ folder: listNow.current.folder }, true);
  }

  /** `replace` when the folder on screen is gone: Back would only find that out. */
  function chooseFolder(name: string, replace = false) {
    const now = listNow.current;
    if (now.folder === name && !now.query && now.loaded) {
      setChecked(new Map());
      if (listEl.current) listEl.current.scrollTop = 0;
      refresh();
    }
    goMail({ folder: name, query: '', meaning: false, message: undefined }, replace);
  }

  /** Search the folder on screen; without a text, back to all of it. */
  function search(text: string, meaning: boolean) {
    const now = listNow.current;
    const next = { folder: now.folder, query: text.trim(), meaning: meaning && Boolean(text.trim()) };
    if (next.query === now.query && next.meaning === now.meaning) refresh();
    goMail({ ...next, message: undefined });
  }

  /** Tick a row, or with Shift all rows to it from the one ticked last, or else from the open one. */
  function tick(row: Row, on: boolean, range = false) {
    const key = rowKey(row);
    const reading = listNow.current.rows.find(openIs);
    const from = range ? tickedLast.current ?? (reading ? rowKey(reading) : null) : null;
    setChecked((now) => ticksFor(listNow.current.rows, now, tickRows(listNow.current.rows, [...now.keys()], key, on, from)));
    tickedLast.current = key;
  }

  const tickAll = (on: boolean) => {
    tickedLast.current = null;
    setChecked(ticksFor(listNow.current.rows, new Map(), on ? listNow.current.rows.map(rowKey) : []));
  };

  /** Focus the row of `ref`, or the list when it is gone, unless the user has gone elsewhere. */
  function focusRow(ref: { folder: string; uid: number }) {
    requestAnimationFrame(() => {
      const active = document.activeElement;
      if (overlayOpen() || (active && active !== document.body && active !== listEl.current && !active.closest('.reader'))) return;
      const row = listNow.current.rows.find((r) => holds(r, ref));
      const target = row && rowElement(rowKey(row))?.querySelector<HTMLElement>('.row-main');
      (target ?? listEl.current)?.focus();
    });
  }

  /** The focus goes to what is being read, or else to the list. */
  function takeFocus() {
    const heading = openNow.current && headingRef.current;
    if (heading) heading.focus({ preventScroll: true });
    else if (openNow.current) focusRow(openNow.current);
    else listEl.current?.focus({ preventScroll: true });
  }

  // The bar of the selection goes with the selection, and the row that had the
  // focus with an action: on from the row after those.
  const focusNext = useRef<Row | undefined>(undefined);
  const ticking = checkedRows.length > 0;
  const wasTicking = useRef(false);
  useEffect(() => {
    const active = document.activeElement;
    // Only when a selection ends: a page just opened starts at its first button.
    const ended = wasTicking.current && !ticking;
    wasTicking.current = ticking;
    if (ended && nav().route.view === 'mail' && !overlayOpen() && (!active || active === document.body)) {
      const row = focusNext.current && rowElement(rowKey(focusNext.current))?.querySelector<HTMLElement>('.row-main');
      if (row) row.focus();
      else takeFocus();
    }
    focusNext.current = undefined;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ticking]);

  // A message that has been opened from the list takes the focus, for the
  // keyboard and screen readers; other places keep it.
  const readKey = selected && !linesWait ? refKey(selected) : '';
  useEffect(() => {
    const active = document.activeElement;
    if (!readKey || overlayOpen()) return;
    if (!active || active === document.body || active.closest('.message-list, .reader-scroll')) headingRef.current?.focus({ preventScroll: true });
  }, [readKey]);
  const openRowKey = openListed ? rowKey(openListed) : '';
  useEffect(() => { if (openRowKey) rowElement(openRowKey)?.scrollIntoView({ block: 'nearest' }); }, [openRowKey]);

  /** Show the pictures of a message; without one, of the one that was chosen. */
  async function loadRemoteContent(ref?: MessageRef) {
    const now = openNow.current;
    if (ref && threadNow.current && refKey(ref) !== threadNow.current.chosen) return reader.load(ref, true);
    if (!now?.detail) return;
    const ticket = requests.open.begin();
    try {
      const detail = await api<MessageDetail>(`${folderPath(now.folder)}/messages/${now.uid}?remote_content=1`, { signal: ticket.signal });
      if (!ticket.current()) return;
      setOpen({ ...now, detail: { ...detail, folder: now.folder, has_remote_content: false } });
      setRemoteLoaded(true);
    } catch (err) {
      if (ticket.current()) fail(err, 'The images could not be loaded');
    } finally {
      ticket.end();
    }
  }

  // -- Acting on messages ----------------------------------------------------

  /** Apply a change of flags or labels the server has made, wherever the messages show. */
  function changed(refs: MessageRef[], flags: (flags: string[]) => string[], labels?: Label[]) {
    changes.current += 1;
    updateList((now) => markRows(now, refs, flags, labels));
    reader.mark(refs, flags, labels);
    const now = openNow.current;
    if (!now || !refs.some((ref) => ref.uid === now.uid && ref.folder === now.folder && ref.uidvalidity === now.uidvalidity)) return;
    setOpen({ ...now, flags: flags(now.flags), detail: now.detail && { ...now.detail, flags: flags(now.detail.flags), labels: labels ?? now.detail.labels } });
  }

  /** Take messages that left their folder off the screen; the reader goes on to the next one. */
  function removed(refs: MessageRef[]) {
    changes.current += 1;
    refs.forEach((ref) => gone.add(refKey(ref)));
    const now = openNow.current;
    const acted = new Set(refs.map(refKey));
    // All of an open conversation that is here, also when the message it was opened from had left before.
    const talk = threadNow.current?.lines?.filter((line) => line.folder === now?.folder && threadNow.current!.known.has(refKey(line))) ?? [];
    const wasOpen = now && (refs.find((ref) => ref.uid === now.uid && ref.folder === now.folder && ref.uidvalidity === now.uidvalidity)
      ?? (talk.every((line) => acted.has(refKey(line))) ? talk[0] : undefined));
    const next = wasOpen ? rowAfter(listNow.current.rows, refs, wasOpen) : undefined;
    /** The row shows the newest message: another one has to be fetched when that left. */
    const partly = listNow.current.rows.some((row) => refsOf(row).some((ref) => acted.has(refKey(ref))) && refsOf(row).some((ref) => !acted.has(refKey(ref))));
    updateList((rows) => removeRows(rows, refs));
    reader.drop(refs);
    if (partly || (!listNow.current.rows.length && listNow.current.total)) background(syncList());
    if (!wasOpen) return;
    // Not behind the calendar: a message nobody sees is not read.
    if (next && nav().route.view === 'mail') openRow(next, true);
    else closeMessage();
  }

  /** Act on rows, or on the open message with what belongs to it. */
  function actOn(action: string, targets: Target[], target?: string) {
    const refs = messagesFor(action, targets);
    act(action, refs, target, targets.flatMap(({ late }) => late), action === 'unflag' && targets.some(({ single, newest, starred }) => !single && starred.some((ref) => ref !== newest)));
  }

  /**
   * Apply a bulk action to messages of one folder: the one they are listed
   * under, which need not be the one on screen by the time this runs. `late`
   * are those that belong to them and are left where they are, which is said.
   * With `undoable`, so can be a change of stars.
   */
  function act(action: string, refs: MessageRef[], target?: string, late: MessageRef[] = [], undoable = false) {
    if (!refs.length) return;
    const name = refs[0].folder;
    const from = folderNamed(name);
    if (!allowed(from, action)) {
      flash('Not possible in this shared folder');
    } else if (action === 'delete' && isTrash(from)) {
      prompt({
        title: refs.length === 1 ? 'Delete this message for good?' : `Delete ${messageCount(refs.length)} for good?`,
        note: 'Messages deleted from Trash cannot be brought back.',
        confirm: 'Delete for good', danger: true, onSubmit: () => { carryOut(action, refs, undefined, late); },
      });
    } else {
      carryOut(action, refs, target, late, undoable);
    }
  }

  /**
   * As many requests as it takes; what they did is one thing, to undo in one
   * go. When messages were moved and then a request fails, `rest` are those
   * that were not, and why.
   */
  async function bulk(name: string, what: { action: string; uids: number[]; uidvalidity: number; target?: string }): Promise<(BulkMoved & { rest?: { uids: number[]; error: Error } }) | undefined> {
    let all: BulkMoved | undefined;
    for (let start = 0; start < what.uids.length; start += MAX_BULK) {
      const uids = what.uids.slice(start, start + MAX_BULK);
      let part: BulkMoved | undefined;
      try {
        part = await api<BulkMoved | undefined>(`${folderPath(name)}/messages/bulk`, { method: 'POST', body: JSON.stringify({ ...what, uids }) });
      } catch (err) {
        if (!all) throw err;
        return { ...all, rest: { uids: what.uids.slice(start), error: err as Error } };
      }
      if (!part || !all) all = part;
      else all = { done: [...all.done, ...part.done], moved_to: all.moved_to && part.moved_to && { ...part.moved_to, uids: [...all.moved_to.uids, ...part.moved_to.uids] } };
    }
    return all;
  }

  async function carryOut(action: string, wanted: MessageRef[], target?: string, late: MessageRef[] = [], undoable = false) {
    // A second press while the first is under way.
    let refs = wanted.filter((ref) => !moving.has(refKey(ref)));
    if (!refs.length) return;
    const { folder: name, uidvalidity } = refs[0];
    const removes = ['archive', 'delete', 'junk', 'move'].includes(action);
    if (removes) refs.forEach((ref) => moving.add(refKey(ref)));
    let result: Awaited<ReturnType<typeof bulk>>;
    try {
      result = await bulk(name, { action, uids: refs.map((ref) => ref.uid), uidvalidity, ...(target ? { target } : {}) });
    } catch (err) {
      const failed: Record<string, string> = { archive: 'Not archived', delete: 'Not deleted', junk: 'Not moved to Junk', move: 'Not moved' };
      fail(err, failed[action] ?? 'Not changed');
      // The folder may no longer be what the list says.
      if (!isShownElsewhere(err)) refresh();
      return;
    } finally {
      refs.forEach((ref) => moving.delete(refKey(ref)));
    }
    if (!removes || !result) {
      const flag = action.endsWith('flag') ? '\\Flagged' : '\\Seen';
      const present = action === 'flag' || action === 'mark_read';
      changed(refs, (flags) => withFlag(flags, flag, present));
      if (undoable) flash(`Star removed: ${messageCount(refs.length)}`, { label: 'Undo', run: () => { dismiss(); carryOut('flag', refs); } }, 10);
      background(loadFolders());
      return;
    }
    const { done, moved_to: movedTo, rest } = result;
    if (rest) refs = refs.filter((ref) => !rest.uids.includes(ref.uid));
    if (movedTo?.folder === name) {
      flash(`Already in ${name}`);
      return;
    }
    // Open while it goes: Undo opens it again.
    const reading = openNow.current;
    const at = reading?.folder === name && reading.uidvalidity === uidvalidity ? done.indexOf(reading.uid) : -1;
    focusNext.current = rowAfter(listNow.current.rows, refs, refs[refs.length - 1]);
    const acted = new Set(refs.map(refKey));
    const left = new Set(late.map(refKey));
    const whole = listNow.current.rows.filter((row) => refsOf(row).some((ref) => acted.has(refKey(ref))) && refsOf(row).every((ref) => acted.has(refKey(ref)) || left.has(refKey(ref))));
    const others = elsewhere(whole);
    // Those not in `done` had left the folder before.
    removed(refs);
    // Only these: others may have been ticked since.
    const over = new Set(whole.map(rowKey));
    setChecked((now) => new Map([...now].filter(([key]) => !over.has(key))));
    const verb = action === 'archive' ? 'Archived' : action === 'junk' ? 'Moved to Junk' : action === 'move' ? `Moved to ${target === 'INBOX' ? 'Inbox' : target}` : movedTo || folderNamed(name)?.owner ? 'Deleted' : 'Deleted for good';
    const missed = refs.length - done.length;
    const text = !done.length ? `${missed === 1 ? 'That message is' : 'Those messages are'} no longer in this folder`
      : `${verb}: ${missed ? `${done.length} of ${messageCount(refs.length)}; the rest were no longer here` : messageCount(done.length)}${late.length ? `. ${late.length} that came later ${late.length === 1 ? 'stays' : 'stay'} here` : ''}${others ? `. ${others} in other folders ${others === 1 ? 'stays' : 'stay'} there` : ''}${rest ? `. ${messageCount(rest.uids.length)} could not be moved: ${rest.error.message}` : ''}`;
    if (movedTo && done.length) flash(text, { label: 'Undo', run: (keyboard) => { undoMove(movedTo, name, keyboard, movedTo.uids[at]); } }, 10);
    else flash(text);
    background(loadFolders());
  }

  /** Move messages back to where a bulk action took them from. `read` is the one that was open then. */
  async function undoMove(from: NonNullable<BulkMoved['moved_to']>, to: string, keyboard: boolean, read?: number) {
    dismiss();
    // Where the focus goes when the button is gone; it is left alone if the user has moved it since.
    let place: Element | null = null;
    requestAnimationFrame(() => { place = document.activeElement; });
    let back: NonNullable<Awaited<ReturnType<typeof bulk>>>;
    try {
      back = (await bulk(from.folder, { action: 'move', uids: from.uids, uidvalidity: from.uidvalidity, target: to }))!;
    } catch (err) {
      fail(err, 'Could not undo', (again) => { undoMove(from, to, again, read); });
      return;
    }
    removed(from.uids.filter((uid) => !back.rest?.uids.includes(uid)).map((uid) => ({ folder: from.folder, uidvalidity: from.uidvalidity, uid })));
    const missed = from.uids.length - back.done.length;
    const { rest } = back;
    if (rest) fail(rest.error, `${back.done.length} of ${messageCount(from.uids.length)} moved back`, (again) => { undoMove({ ...from, uids: rest.uids }, to, again); });
    else if (missed) fail(new Error(`${back.done.length} of ${messageCount(from.uids.length)} moved back; the rest are no longer in ${from.folder}`));
    else flash(`Moved back: ${messageCount(back.done.length)}`);
    // They have other UIDs now, and belong to what they were chosen with.
    const returned = (back.moved_to?.uids ?? []).map((uid) => refKey({ folder: to, uid, uidvalidity: back.moved_to!.uidvalidity }));
    reader.know(returned);
    setChecked((now) => new Map([...now].map(([key, refs]) => [key, new Set([...refs, ...returned])])));
    await refresh();
    // On with the row that came back. With a mouse the list stays as it is.
    const uids = back.moved_to?.uids ?? [];
    const was = read === undefined ? -1 : back.done.indexOf(read);
    const row = keyboard && nav().route.view === 'mail' && listNow.current.rows.find((one) => holds(one, { folder: to, uid: uids[Math.max(was, 0)] }));
    // The next key is meant for it, not for the message that took its place. Opening takes the focus along.
    if (row && was >= 0) {
      openRow(row, true);
      return;
    }
    // Another one is being read: the keys are for that one, so the focus is there as well.
    if (row && openNow.current) {
      await new Promise(requestAnimationFrame);
      const active = document.activeElement;
      if (!overlayOpen() && (!active || active === document.body || active === place)) takeFocus();
      return;
    }
    // It is drawn a moment after it is known, on a busy machine a longer one.
    for (let frame = 0; row && frame < 60; frame += 1) {
      await new Promise(requestAnimationFrame);
      const active = document.activeElement;
      if (overlayOpen() || (active && active !== document.body && active !== place)) return;
      const target = rowElement(rowKey(row))?.querySelector<HTMLElement>('.row-main');
      if (!target) continue;
      target.focus();
      // The list is behind the message where there is no room for both.
      if (document.activeElement !== target) takeFocus();
      return;
    }
  }

  async function resolveSuggestion(row: Row, action: 'accept' | 'dismiss') {
    try {
      await api(`/api/suggestions/${row.uid}/${action}`, { method: 'POST' });
    } catch (err) {
      fail(err);
      refresh();
      return;
    }
    if (action === 'accept') {
      removed([row]);
      flash(`Moved to ${row.suggestion?.folder ?? 'its folder'}`);
    } else {
      changes.current += 1;
      updateList((now) => updateRows(now, [row], (r) => ({ ...r, suggestion: undefined })));
    }
    refresh();
  }

  async function acceptAll() {
    try {
      const { moved } = await api<{ moved: number }>('/api/suggestions/accept-all', { method: 'POST' });
      flash(`Moved: ${messageCount(moved)}`);
    } catch (err) {
      fail(err);
    }
    changes.current += 1;
    closeMessage();
    refresh();
  }

  /** Refresh one message's labels and flags in the list and the reader. */
  async function reloadMessage(ref: MessageRef) {
    const detail = await api<MessageDetail>(`${folderPath(ref.folder)}/messages/${ref.uid}`).catch(() => null);
    if (detail && detail.uidvalidity === ref.uidvalidity) changed([ref], () => detail.flags, detail.labels);
  }

  async function removeLabel(ref: MessageRef, label: Label) {
    try {
      await api(`${folderPath(ref.folder)}/messages/${ref.uid}`, { method: 'PATCH', body: JSON.stringify({ keywords: { [label.keyword]: false }, uidvalidity: ref.uidvalidity }) });
    } catch (err) {
      fail(err, 'The label was not removed');
    }
    await reloadMessage(ref);
  }

  // -- Folders ---------------------------------------------------------------

  function newFolder() {
    prompt({
      title: 'New folder', label: 'Name', placeholder: 'e.g. Projects or Projects/2026', confirm: 'Create',
      onSubmit: async (name) => { await api('/api/folders', { method: 'POST', body: JSON.stringify({ name }) }); background(loadFolders()); },
    });
  }

  function renameFolder(name: string) {
    prompt({
      title: `Rename ${name}`, label: 'New name', initial: name, confirm: 'Rename',
      onSubmit: async (next) => {
        await api(folderPath(name), { method: 'PATCH', body: JSON.stringify({ name: next }) });
        background(loadFolders());
        if (listNow.current.folder === name) chooseFolder(next, true);
      },
    });
  }

  function deleteFolder(name: string) {
    prompt({
      title: `Delete ${name}?`, note: 'The messages in it are deleted with it.', confirm: 'Delete folder', danger: true,
      onSubmit: async () => {
        await api(folderPath(name), { method: 'DELETE' });
        background(loadFolders());
        if (listNow.current.folder === name) chooseFolder('INBOX', true);
      },
    });
  }

  /** Sending, saving and discarding change Sent and Drafts. */
  function mailWritten() {
    background(loadFolders());
    reader.reload();
    const special = folderNamed(listNow.current.folder)?.special_use;
    if (special === '\\Drafts' || special === '\\Sent') background(syncList());
  }

  /** The draft `uid` was sent, or saved again as another: it is not there any more to be read. */
  function draftGone(uid: number | undefined) {
    const shown = openNow.current;
    if (!shown || shown.uid !== uid || folderNamed(shown.folder)?.special_use !== '\\Drafts') return;
    if (shown.uidvalidity !== undefined) gone.add(refKey({ ...shown, uidvalidity: shown.uidvalidity }));
    closeMessage();
  }

  function markUnread() {
    if (openTarget) actOn('mark_unread', [openTarget]);
    closeMessage();
  }

  return {
    place, keyOf: rowKey, nameOf: folderLabel,
    folders, foldersWait, retryFolders, folder, current, userFolders, list, messages, total, loading, listError: listFailed && (listFailed.error.message || 'The messages could not be loaded.'), syncError, checkedRows, checkedTargets, checkedKeys,
    query, setQuery, byMeaning, setByMeaning, outgoing,
    open, selected, openRef, openTarget, openFolder, openListed, openFlags,
    lines, linesWait, shown: thread?.shown ?? [], letterOf, answering, toggleLine: reader.toggle, loadLetter: reader.load, read,
    listEl, headingRef, takeFocus,
    refresh, retryList, syncList, loadFolders, loadMore, background, folderNamed,
    openRow, openRelated, openIs, retryOpen, closeMessage, chooseFolder, search, tick, tickAll, loadRemoteContent,
    act, actOn, markUnread, resolveSuggestion, acceptAll, reloadMessage, removeLabel, newFolder, renameFolder, deleteFolder,
    mailWritten, draftGone,
  };
}
export type Mail = ReturnType<typeof useMail>;
