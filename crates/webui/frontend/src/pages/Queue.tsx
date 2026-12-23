import { useEffect, useRef, useState } from 'react';
import { ArrowUpToLine, ChevronLeft, ChevronRight, RotateCcw, Trash2, X } from 'lucide-react';
import { api, errorMessage, QueueItem, QueueOutcome, QueuePage, QueueSelection, QueueSummary, Spool } from '../api';
import { AppLink, Empty, ErrorBanner, formatDate, formatRelative, IconButton, invalidate, numberFmt, Panel, plural, SkeletonRows, useFeedback, useResource } from '../ui';
import { messagePath } from './Messages';

const spools: { id: Spool; label: string; help: string }[] = [
  { id: 'queue', label: 'Queued', help: 'Waiting for the next delivery attempt' },
  { id: 'inflight', label: 'In flight', help: 'Being delivered right now; these cannot be changed' },
  { id: 'failed', label: 'Failed', help: 'Given up on; try again or dismiss them' },
  { id: 'sent', label: 'Sent', help: 'Copies of delivered messages' },
];

/** What the server does; what it is called depends on the spool. */
type Action = 'retry' | 'promote' | 'delete';

const retryLabel: Record<Spool, string> = { queue: 'Retry now', inflight: '', failed: 'Try again', sent: 'Send again' };

/** The server changes at most this many messages per request. */
const BATCH = 1000;

type Filter = { sender: string; recipient: string; domain: string };
const noFilter: Filter = { sender: '', recipient: '', domain: '' };

/** The messages a link to this page asks for. */
function linked(): { spool: Spool; filter: Filter } {
  const params = new URLSearchParams(window.location.search);
  const recipient = params.get('recipient');
  return {
    spool: spools.find((item) => item.id === params.get('spool'))?.id ?? 'queue',
    filter: recipient ? { ...noFilter, recipient } : noFilter,
  };
}

function query(spool: Spool, filter: Filter, before?: string): string {
  const params = new URLSearchParams({ spool });
  for (const [key, value] of Object.entries(filter)) if (value.trim()) params.set(key, value.trim());
  if (before) params.set('before', before);
  return params.toString();
}

/** What the admin is asked before `count` messages are changed. */
function question(action: Action, spool: Spool, count: number): { title: string; message: string; confirmLabel: string } {
  const messages = plural(count, 'message');
  const they = count === 1 ? 'It' : 'They';
  if (action === 'promote') {
    return { title: `Deliver ${messages} first?`, message: `${they} will be attempted before other queued mail.`, confirmLabel: `Deliver ${messages} first` };
  }
  if (action === 'retry') {
    if (spool === 'sent') {
      return { title: 'Send this message again?', message: 'It was already delivered. The recipient gets a second copy.', confirmLabel: 'Send again' };
    }
    if (spool === 'failed') {
      return { title: `Try ${messages} again?`, message: `${they} ${count === 1 ? 'goes' : 'go'} back to the queue and ${count === 1 ? 'is' : 'are'} tried for the full time again.`, confirmLabel: `Try ${messages} again` };
    }
    return { title: `Retry ${messages} now?`, message: `${they} will be attempted right away, and the time until delivery is given up starts over.`, confirmLabel: `Retry ${messages}` };
  }
  const consequence = {
    queue: `${they} will not be delivered, and the ${count === 1 ? 'sender is' : 'senders are'} not told.`,
    failed: `${they} will be removed from this server and can no longer be tried again.`,
    sent: `This removes this server's ${count === 1 ? 'copy' : 'copies'}; what was delivered stays delivered.`,
    inflight: '',
  }[spool];
  return { title: `Permanently delete ${messages}?`, message: `${consequence} This cannot be undone.`, confirmLabel: `Delete ${messages}` };
}

const done: Record<Action, (spool: Spool) => string> = {
  retry: (spool) => (spool === 'sent' ? 'Queued to send again' : 'Queued for delivery'),
  promote: () => 'Moved to the front',
  delete: () => 'Deleted',
};

function Problem({ item }: { item: QueueItem }) {
  if (!item.problem) return <span className="muted">—</span>;
  return (
    <>
      {item.problem}
      {item.control?.last_error && (
        <details className="rawError">
          <summary>Details</summary>
          <code>{item.control.last_error}</code>
        </details>
      )}
    </>
  );
}

export function QueuePanel() {
  const { confirm, notify } = useFeedback();
  const [start] = useState(linked);
  const [spool, setSpool] = useState<Spool>(start.spool);
  const [draft, setDraft] = useState<Filter>(start.filter);
  const [filter, setFilter] = useState<Filter>(start.filter);
  // The `before` of each page after the first, up to the one shown.
  const [cursors, setCursors] = useState<string[]>([]);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  // Counts changes to the tab, the filter and the selection, so that a slow
  // answer to "select all that match" is dropped when it no longer fits.
  const view = useRef(0);
  // What is typed has not been applied yet: the rows, and the buttons for
  // all of them, still answer the filter before it.
  const typing = draft !== filter;
  const url = `/api/queue?${query(spool, filter, cursors[cursors.length - 1])}`;
  const summary = useResource(() => api<QueueSummary>('/api/queue/summary'), [], 15000, 'queue');
  // Which request the shown rows answer, so another tab's rows never appear
  // under this tab's buttons while its own are loading.
  const listing = useResource(async () => ({ url, page: await api<QueuePage>(url) }), [url], 15000);
  const page = listing.data?.url === url ? listing.data.page : null;
  const entries = page?.entries || [];
  const filtered = Object.values(filter).some((value) => value.trim() !== '');
  const editable = spool !== 'inflight';
  const counts: Record<Spool, number | undefined> = { queue: summary.data?.queued, inflight: summary.data?.inflight, failed: summary.data?.failed, sent: summary.data?.sent };

  // Apply what is typed once the typing pauses.
  useEffect(() => {
    if (draft === filter) return;
    const id = window.setTimeout(() => {
      setFilter(draft);
      setCursors([]);
      setSelected(new Set());
    }, 350);
    return () => window.clearTimeout(id);
  }, [draft, filter]);

  // Go back a page when an action or a refresh emptied the last one. One that
  // was empty from the start is where a search ended, and says so.
  const filled = useRef('');
  useEffect(() => {
    if (!page || cursors.length === 0) return;
    if (page.entries.length > 0) filled.current = url;
    else if (!page.next && filled.current === url) setCursors((current) => current.slice(0, -1));
  }, [page, url, cursors.length]);

  function type(next: Filter) {
    view.current += 1;
    setDraft(next);
  }

  function open(next: Spool) {
    view.current += 1;
    setSpool(next);
    setCursors([]);
    setSelected(new Set());
  }

  function refresh() {
    listing.reload();
    invalidate('queue');
  }

  function toggle(names: string[], on: boolean) {
    view.current += 1;
    setSelected((current) => {
      const next = new Set(current);
      for (const name of names) if (on) next.add(name); else next.delete(name);
      return next;
    });
  }

  /** Change exactly `names`, in as many requests as that takes, and say what happened. */
  async function act(action: Action, names: string[]) {
    setBusy(true);
    let affected = 0;
    let tried = 0;
    const skipped: QueueOutcome['skipped'] = [];
    let failure = '';
    try {
      for (let at = 0; at < names.length; at += BATCH) {
        const result = await api<QueueOutcome>('/api/queue/action', 'POST', { action, spool, names: names.slice(at, at + BATCH), priority: action === 'promote' ? 10 : undefined });
        affected += result.affected;
        skipped.push(...result.skipped);
        tried = at + BATCH;
      }
    } catch (err) {
      failure = errorMessage(err);
    }
    if (affected > 0) notify('success', `${done[action](spool)}: ${plural(affected, 'message')}`);
    if (skipped.length > 0) notify('info', `${plural(skipped.length, 'message')} not changed: ${skipped[0].reason}`);
    if (failure) notify('error', failure);
    setBusy(false);
    toggle(names.slice(0, tried), false);
    // Most pages are gone after an action on more than this one.
    if (affected > 0 && action !== 'promote' && names.some((name) => !pageNames.includes(name))) setCursors([]);
    refresh();
  }

  async function ask(action: Action, names: string[]) {
    if (await confirm({ ...question(action, spool, names.length), danger: action === 'delete' })) await act(action, names);
  }

  /**
   * All messages in the tab that match the filter, by name; null when that
   * failed or the tab, filter or selection changed meanwhile. A large spool takes
   * several requests, and part of it is never taken for all.
   */
  async function matching(): Promise<string[] | null> {
    const asked = view.current;
    const names: string[] = [];
    let unreadable = 0;
    let before: string | undefined;
    setBusy(true);
    try {
      do {
        const part: QueueSelection = await api<QueueSelection>(`/api/queue/names?${query(spool, filter, before)}`);
        if (asked !== view.current) return null;
        names.push(...part.names);
        unreadable += part.unreadable;
        before = part.next ?? undefined;
      } while (before);
    } catch (err) {
      if (asked === view.current) notify('error', errorMessage(err));
      return null;
    } finally {
      setBusy(false);
    }
    if (unreadable > 0) notify('error', `${plural(unreadable, 'message')} could not be opened and ${unreadable === 1 ? 'is' : 'are'} left out.`);
    return names;
  }

  async function selectAll() {
    const all = await matching();
    if (all) setSelected(new Set(all));
  }

  async function dismissAll() {
    const all = await matching();
    if (all?.length) await ask('delete', all);
  }

  const pageNames = entries.map((item) => item.name);
  const pageSelected = pageNames.filter((name) => selected.has(name)).length;
  const pageBox = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (pageBox.current) pageBox.current.indeterminate = pageSelected > 0 && pageSelected < pageNames.length;
  });
  const more = cursors.length > 0 || Boolean(page?.next);
  const names = [...selected];
  const columns = 4 + Number(editable) * 2 + Number(spool === 'queue');

  return (
    <Panel
      title="Outbound queue"
      subtitle={spools.find((item) => item.id === spool)?.help}
      actions={<div className="tabs">{spools.map((item) => <button key={item.id} className={spool === item.id ? 'active' : ''} aria-pressed={spool === item.id} onClick={() => open(item.id)}>{item.label}<small>{counts[item.id] === undefined ? '' : numberFmt.format(counts[item.id]!)}</small></button>)}</div>}
    >
      <ErrorBanner error={listing.error || summary.error} />
      <div className="queueFilter" role="search" aria-label="Filter messages">
        <input value={draft.sender} onChange={(event) => type({ ...draft, sender: event.target.value })} placeholder="Sender" aria-label="Sender contains" />
        <input value={draft.recipient} onChange={(event) => type({ ...draft, recipient: event.target.value })} placeholder="Recipient" aria-label="Recipient contains" />
        <input value={draft.domain} onChange={(event) => type({ ...draft, domain: event.target.value })} placeholder="Recipient domain" aria-label="Recipient domain is" />
        {Object.values(draft).some(Boolean) && <button type="button" className="button" onClick={() => type(noFilter)}><X size={16} />Clear</button>}
        {spool === 'failed' && !filtered && Boolean(page?.total) && <button type="button" className="button danger" disabled={busy || typing} onClick={dismissAll}><Trash2 size={16} />Dismiss all failed</button>}
      </div>

      {editable && selected.size > 0 && (
        <div className="selectionBar" role="region" aria-label="Selected messages">
          <strong>{plural(selected.size, 'message')} selected</strong>
          {more && pageSelected === pageNames.length && <button className="linkButton" disabled={busy || typing} onClick={selectAll}>{filtered ? 'Select all that match' : `Select all in ${spools.find((item) => item.id === spool)?.label}`}</button>}
          <button className="linkButton" onClick={() => { view.current += 1; setSelected(new Set()); }}>Clear selection</button>
          <span className="selectionActions">
            {/* What was delivered is only sent again one message at a time. */}
            {spool !== 'sent' && <button className="button" disabled={busy} onClick={() => ask('retry', names)}><RotateCcw size={16} />{retryLabel[spool]}</button>}
            {spool === 'queue' && <button className="button" disabled={busy} onClick={() => ask('promote', names)}><ArrowUpToLine size={16} />Deliver first</button>}
            <button className="button danger" disabled={busy} onClick={() => ask('delete', names)}><Trash2 size={16} />Delete</button>
          </span>
        </div>
      )}

      <div className="tableScroll">
        <table className={`queueTable cardTable ${editable ? 'selectable' : ''}`}>
          <thead><tr>
            {editable && <th className="selectCell"><input ref={pageBox} type="checkbox" aria-label="Select this page" disabled={!entries.length} checked={entries.length > 0 && pageSelected === entries.length} onChange={(event) => toggle(pageNames, event.target.checked)} /></th>}
            <th>Message</th><th>Queued</th><th className="num">Attempts</th>{spool === 'queue' && <th>Next attempt</th>}<th>Last problem</th>
            {editable && <th><span className="visuallyHidden">Actions</span></th>}
          </tr></thead>
          <tbody>
            {!page && !listing.error && <SkeletonRows cols={columns} />}
            {entries.map((item) => {
              const title = item.subject || '(no subject)';
              return (
                <tr key={item.name} className={selected.has(item.name) ? 'selected' : ''}>
                  {editable && <td className="selectCell"><input type="checkbox" aria-label={`Select ${title} to ${item.recipient || 'unknown'}`} checked={selected.has(item.name)} onChange={(event) => toggle([item.name], event.target.checked)} /></td>}
                  <td className="cardTitle queueMessage" title={item.name}>
                    <strong>{title}</strong>
                    <small>{item.sender || 'Mail system'} → {item.recipient || 'unknown recipient'}</small>
                    {item.control?.tracking_id && <AppLink className="linkButton" href={messagePath(item.control.tracking_id)} aria-label={`History of ${title} to ${item.recipient || 'unknown'}`}>History</AppLink>}
                  </td>
                  <td className="nowrap" data-label="Queued" title={item.queued_at ? formatDate(item.queued_at) : undefined}>{formatRelative(item.queued_at)}</td>
                  <td className="num" data-label="Attempts">{item.control?.attempts ?? 0}</td>
                  {spool === 'queue' && <td className="nowrap" data-label="Next attempt" title={item.control?.next_try ? formatDate(item.control.next_try) : undefined}>{item.control?.next_try && item.control.next_try * 1000 > Date.now() ? formatRelative(item.control.next_try) : 'As soon as possible'}{item.gives_up_at && <small title={formatDate(item.gives_up_at)}>gives up {formatRelative(item.gives_up_at)}</small>}</td>}
                  <td className="queueProblem" data-label="Last problem"><Problem item={item} /></td>
                  {editable && <td className="rowActions">
                    <IconButton label={retryLabel[spool]} disabled={busy} onClick={() => (spool === 'sent' ? ask('retry', [item.name]) : act('retry', [item.name]))}><RotateCcw size={15} /></IconButton>
                    {spool === 'queue' && <IconButton label="Deliver first" disabled={busy} onClick={() => act('promote', [item.name])}><ArrowUpToLine size={15} /></IconButton>}
                    <IconButton danger label="Delete" disabled={busy} onClick={() => ask('delete', [item.name])}><Trash2 size={15} /></IconButton>
                  </td>}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {page && entries.length === 0 && <Empty>{page.next ? 'Nothing on this page matches. Older messages have not been searched yet.' : cursors.length > 0 ? `No older messages ${filtered ? 'match the filter' : 'here'}.` : filtered ? 'No messages match the filter.' : 'No messages here.'}</Empty>}
      {more && (
        <div className="pager">
          <span className="muted">Page {cursors.length + 1}{page && !filtered ? ` of ${numberFmt.format(Math.max(cursors.length + 1, Math.ceil(page.total / 50)))}` : ''}</span>
          <button className="button" disabled={cursors.length === 0} onClick={() => setCursors(cursors.slice(0, -1))}><ChevronLeft size={16} />Newer</button>
          <button className="button" disabled={!page?.next} onClick={() => page?.next && setCursors([...cursors, page.next])}>Older<ChevronRight size={16} /></button>
        </div>
      )}
    </Panel>
  );
}
