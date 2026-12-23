import { useEffect, useRef, useState } from 'react';
import { ArrowLeft, ChevronRight, ChevronsLeft, Search, X } from 'lucide-react';
import { ApiError } from '../api';
import { CountedRefusals, findMessages, History, Kept, messageHistory, MessageSearch, MessageSummary, Outcome, Recipient, Role, Step } from '../api/messages';
import { AppLink, CopyButton, Empty, ErrorBanner, formatDate, formatRelative, numberFmt, openPath, Panel, plural, SkeletonRows, useResource } from '../ui';

const outcomes: Record<Outcome, { label: string; tone: 'ok' | 'warn' | 'error' | '' }> = {
  delivered: { label: 'Delivered', tone: 'ok' },
  junk: { label: 'In Junk', tone: 'warn' },
  waiting: { label: 'Waiting', tone: 'warn' },
  refused: { label: 'Refused', tone: 'error' },
  deferred: { label: 'Turned away for now', tone: 'warn' },
  bounced: { label: 'Given up', tone: 'error' },
  held: { label: 'Scheduled', tone: '' },
  discarded: { label: 'Discarded by a rule', tone: 'warn' },
  forwarded: { label: 'Passed on', tone: '' },
  cancelled: { label: 'Cancelled', tone: 'warn' },
  unfinished: { label: 'Never sent', tone: 'warn' },
  unknown: { label: 'Not known', tone: '' },
};

const times: { id: string; label: string }[] = [
  { id: '', label: 'Any time' },
  { id: '1h', label: 'Last hour' },
  { id: '1d', label: 'Last 24 hours' },
  { id: '7d', label: 'Last 7 days' },
  { id: 'custom', label: 'Between…' },
];

const nothing: MessageSearch = { q: '', role: 'any', outcome: '', when: '', from: '', to: '', after: '' };

function searchFrom(params: URLSearchParams): MessageSearch {
  const role = params.get('role') as Role | null;
  const outcome = params.get('outcome') as Outcome | null;
  const when = params.get('when') || '';
  return {
    q: params.get('q') || '',
    role: role === 'sender' || role === 'recipient' ? role : 'any',
    outcome: outcome && Object.hasOwn(outcomes, outcome) ? outcome : '',
    when: times.some((time) => time.id === when) ? when : '',
    from: params.get('from') || '',
    to: params.get('to') || '',
    after: params.get('after') || '',
  };
}

function pathOf(search: MessageSearch): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(search)) {
    const custom = key === 'from' || key === 'to';
    if (value && value !== 'any' && (!custom || search.when === 'custom')) params.set(key, value);
  }
  return `/messages${params.size ? `?${params}` : ''}`;
}

/** The address bar's query; it changes with links and with the back button. */
function useQuery(): string {
  const [query, setQuery] = useState(window.location.search);
  useEffect(() => {
    const update = () => { if (window.location.pathname === '/messages') setQuery(window.location.search); };
    window.addEventListener('popstate', update);
    return () => window.removeEventListener('popstate', update);
  }, []);
  return query;
}

export function messagePath(id: string): string {
  return `/messages?${new URLSearchParams({ id })}`;
}

const seconds = (ms: number) => ms / 1000;

function senderText(message: MessageSummary): string {
  if (message.sender === null) return 'Unknown sender';
  return message.sender || 'Report (no sender)';
}

function OutcomePill({ outcome }: { outcome: Outcome }) {
  return <span className={`pill ${outcomes[outcome].tone}`}>{outcomes[outcome].label}</span>;
}

function Due({ recipient }: { recipient: Recipient }) {
  if (!recipient.due_at) return null;
  const at = `${formatDate(recipient.due_at)} (${formatRelative(recipient.due_at)})`;
  if (recipient.outcome === 'held') return <> Planned for {at}.</>;
  return <> {recipient.due_at * 1000 > Date.now() ? `Next try ${at}.` : 'The next try is due now.'}</>;
}

/** What is recorded, and for how long. */
function KeptNote({ kept }: { kept: Kept }) {
  const limits = [
    kept.days ? `for ${plural(kept.days, 'day')}` : '',
    kept.events ? `up to ${numberFmt.format(kept.events)} steps` : '',
    kept.refused_events ? `and ${numberFmt.format(kept.refused_events)} more of refused mail` : '',
  ].filter(Boolean).join(', ');
  const gap = kept.oldest_ms !== null && (kept.searchable_since_ms === null || kept.oldest_ms < kept.searchable_since_ms);
  return (
    <>
      {gap && (
        <p className="panelNote">
          {kept.searchable_since_ms === null
            ? 'The mail service has not been restarted since the update. Until then, new messages are not listed here.'
            : `Messages from before ${formatDate(seconds(kept.searchable_since_ms))} were recorded by an earlier version and can only be found by their tracking ID.`}
        </p>
      )}
      <p className="panelNote">
        Kept {limits || 'without a limit'}: senders, recipients, Message-IDs, and what the servers and filters said and did. Subjects and the content of messages are never recorded. <AppLink href="/settings">Change this in the settings</AppLink>, under Message tracking.
      </p>
    </>
  );
}

/** An address that is refused all the time has only its first refusals in the list. */
function CountedNote({ counted }: { counted: CountedRefusals[] }) {
  if (counted.length === 0) return null;
  return (
    <div className="panelNote">
      <p>Senders that were refused again and again have only the first refusals of each hour in the list. The others were counted:</p>
      <ul>
        {counted.map((one) => (
          <li key={`${one.from_ms} ${one.address}`}><code>{one.address || 'many addresses'}</code>: {numberFmt.format(one.attempts)} more, {formatDate(seconds(one.from_ms))} to {new Date(one.last_ms).toLocaleTimeString()}</li>
        ))}
      </ul>
    </div>
  );
}

/** `asked` counts the searches, so that the same one can be repeated. */
function Results({ search, asked }: { search: MessageSearch; asked: number }) {
  const path = pathOf(search);
  const found = useResource(async () => ({ path, page: await findMessages(search) }), [path, asked]);
  const page = found.data?.path === path ? found.data.page : null;
  const messages = page?.messages || [];
  const narrowed = path !== '/messages';
  return (
    <>
      <ErrorBanner error={found.error} />
      <div className="tableScroll" aria-busy={found.loading}>
        <table className="messageTable cardTable">
          <thead><tr><th>From</th><th>What became of it</th><th>Arrived</th></tr></thead>
          <tbody>
            {!page && !found.error && <SkeletonRows cols={3} />}
            {messages.map((message) => (
              <tr key={message.id}>
                <td className="cardTitle messageFrom"><AppLink href={messagePath(message.id)}>{senderText(message)}</AppLink></td>
                <td>
                  <ul className="recipientList">
                    {message.recipients.map((recipient) => (
                      <li key={recipient.address}>
                        <OutcomePill outcome={recipient.outcome} />
                        <span>{recipient.address || 'No recipient named'}{recipient.reason && <small>{recipient.reason}</small>}</span>
                      </li>
                    ))}
                    {message.recipient_count > message.recipients.length && <li className="muted">and {numberFmt.format(message.recipient_count - message.recipients.length)} more</li>}
                  </ul>
                </td>
                <td className="nowrap" data-label="Arrived" title={formatRelative(seconds(message.at_ms))}>{formatDate(seconds(message.at_ms))}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div role="status">
        {page && messages.length === 0 && <Empty>{page.next ? 'None found so far. “Older” looks further back.' : search.after ? 'No older messages match.' : narrowed ? 'No messages match. Check the spelling, or look at a longer time.' : 'No messages have been recorded yet.'}</Empty>}
        {page?.too_many_addresses && <p className="panelNote">Many addresses start with “{search.q}”, and only some of them are shown. Type more of the one you mean.</p>}
      </div>
      {page && <CountedNote counted={page.counted} />}
      {(search.after || page?.next) && (
        <nav className="pager" aria-label="Pages">
          <button type="button" className="button" disabled={!search.after} onClick={() => openPath(pathOf({ ...search, after: '' }))}><ChevronsLeft size={16} />Newest</button>
          <button type="button" className="button" disabled={!page?.next} onClick={() => page?.next && openPath(pathOf({ ...search, after: page.next }))}>Older<ChevronRight size={16} /></button>
        </nav>
      )}
      {page && <KeptNote kept={page.kept} />}
    </>
  );
}

function SearchPanel({ search }: { search: MessageSearch }) {
  // What is typed; a choice from a list is searched for at once.
  const [draft, setDraft] = useState(search);
  const [asked, setAsked] = useState(0);
  const path = pathOf(search);
  useEffect(() => setDraft(search), [path]); // eslint-disable-line react-hooks/exhaustive-deps
  const go = (next: MessageSearch) => {
    setDraft(next);
    const to = pathOf({ ...next, q: next.q.trim(), after: '' });
    if (to !== path) openPath(to);
    else setAsked((count) => count + 1);
  };
  return (
    <Panel title="Find a message" subtitle="By an address or how it starts, a domain, a Message-ID or a tracking ID">
      <form className="queueFilter messageFilter" role="search" aria-label="Messages" onSubmit={(event) => { event.preventDefault(); go(draft); }}>
        <div className="searchBox">
          <Search size={16} aria-hidden="true" />
          <input type="search" value={draft.q} maxLength={1000} onChange={(event) => setDraft({ ...draft, q: event.target.value })} placeholder="name@example.com" aria-label="Address, domain or ID" autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        </div>
        <select aria-label="Whose address or domain" value={draft.role} onChange={(event) => go({ ...draft, role: event.target.value as Role })}>
          <option value="any">Sender or recipient</option>
          <option value="sender">Sender</option>
          <option value="recipient">Recipient</option>
        </select>
        <select aria-label="What became of it" value={draft.outcome} onChange={(event) => go({ ...draft, outcome: event.target.value as Outcome | '' })}>
          <option value="">Any outcome</option>
          {Object.entries(outcomes).map(([id, { label }]) => <option key={id} value={id}>{label}</option>)}
        </select>
        <select aria-label="When it arrived" value={draft.when} onChange={(event) => (event.target.value === 'custom' ? setDraft({ ...draft, when: 'custom' }) : go({ ...draft, when: event.target.value }))}>
          {times.map((time) => <option key={time.id} value={time.id}>{time.label}</option>)}
        </select>
        {draft.when === 'custom' && (
          <>
            <label className="timeLabel">From <input type="datetime-local" value={draft.from} onChange={(event) => setDraft({ ...draft, from: event.target.value })} /></label>
            <label className="timeLabel">To <input type="datetime-local" value={draft.to} onChange={(event) => setDraft({ ...draft, to: event.target.value })} /></label>
          </>
        )}
        <button className="button primary"><Search size={16} />Search</button>
        {pathOf(draft) !== '/messages' && <button type="button" className="button" onClick={() => go(nothing)}><X size={16} />Clear</button>}
      </form>
      <Results search={search} asked={asked} />
    </Panel>
  );
}

const levels: Record<Step['level'], string> = { info: '', good: '', warning: 'Attention: ', bad: 'Problem: ' };

function Timeline({ history }: { history: History }) {
  return (
    <Panel title="What happened" subtitle="Oldest first">
      {history.steps.length === 0 && <Empty>Nothing but the commands below was recorded.</Empty>}
      <ol className="timeline">
        {history.steps.map((step, index) => (
          <li key={index} className={step.level}>
            <time dateTime={new Date(step.at_ms).toISOString()}>{formatDate(seconds(step.at_ms))}</time>
            <div>
              <span className="visuallyHidden">{levels[step.level]}</span>{step.text}
              {step.detail && <code>{step.detail}</code>}
              {step.due_at && <small>{step.level === 'warning' ? 'Next try' : 'Planned for'} {formatDate(step.due_at)}</small>}
              {step.message && <small><AppLink href={messagePath(step.message)}>Show that message</AppLink></small>}
            </div>
          </li>
        ))}
      </ol>
      {history.omitted_events > 0 && <p className="panelNote">{plural(history.omitted_events, 'step')} in the middle of this long history {history.omitted_events === 1 ? 'is' : 'are'} not shown.</p>}
      <details className="technical">
        <summary>SMTP commands and replies ({numberFmt.format(history.events.length)})</summary>
        <div className="tableScroll" tabIndex={0} role="region" aria-label="SMTP commands and replies">
          <table>
            <thead><tr><th>Time</th><th>Service</th><th>Step</th><th>Text</th></tr></thead>
            <tbody>
              {history.events.map((event, index) => (
                <tr key={index}>
                  <td className="nowrap">{new Date(event.timestamp_ms).toLocaleTimeString()}</td>
                  <td>{event.service}</td>
                  <td className="nowrap">{event.kind} {event.phase}</td>
                  <td><code>{event.detail || event.peer_addr || event.smtp_code || ''}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </Panel>
  );
}

const relations: Record<History['related'][number]['relation'], string> = {
  source: 'This one was written because of it',
  result: 'Written because of this one',
  same_message_id: 'The same Message-ID: another try, or another copy',
};

function Message({ history }: { history: History }) {
  const message = history.message;
  return (
    <>
      <Panel title={message ? `From ${senderText(message)}` : 'An older message'} subtitle={message ? `Arrived ${formatDate(seconds(message.at_ms))}` : 'Recorded by an earlier version, which did not note its sender and recipients'}>
        {message && (
          <ul className="recipientList current">
            {message.recipients.map((recipient) => (
              <li key={recipient.address}>
                <OutcomePill outcome={recipient.outcome} />
                <span>
                  <strong>{recipient.address || 'No recipient named'}</strong>
                  {recipient.state}.<Due recipient={recipient} />
                  {recipient.reason && <code>{recipient.reason}</code>}
                  {recipient.queued && <small><AppLink href={`/delivery?${new URLSearchParams({ spool: recipient.queued.spool, recipient: recipient.address })}`}>Show in the outbound queue</AppLink></small>}
                </span>
              </li>
            ))}
          </ul>
        )}
        {message && message.recipient_count > message.recipients.length && <p className="panelNote">and {numberFmt.format(message.recipient_count - message.recipients.length)} more recipients</p>}
        <dl className="messageIds">
          {message?.header_id && <div><dt>Message-ID</dt><dd><code>{message.header_id}</code><CopyButton value={message.header_id} label="Copy the Message-ID" /></dd></div>}
          <div><dt>Tracking ID</dt><dd><code>{history.id}</code><CopyButton value={history.id} label="Copy the tracking ID" /></dd></div>
        </dl>
      </Panel>
      <Timeline history={history} />
      {history.related.length > 0 && (
        <Panel title="Related messages">
          <ul className="recipientList current">
            {history.related.map((other) => (
              <li key={other.id}>
                {other.recipients[0] && <OutcomePill outcome={other.recipients[0].outcome} />}
                <span>
                  <AppLink href={messagePath(other.id)}>{senderText(other)} → {other.recipients[0]?.address || 'no recipient'}</AppLink>
                  <small>{formatDate(seconds(other.at_ms))} · {relations[other.relation]}</small>
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

function Detail({ id, back }: { id: string; back: string }) {
  const loaded = useResource(async () => {
    try {
      return { id, history: await messageHistory(id) };
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return { id, history: null };
      throw err;
    }
  }, [id], 15000);
  const current = loaded.data?.id === id ? loaded.data : null;
  // The link that was followed is gone; start from the top of the new page.
  const top = useRef<HTMLDivElement>(null);
  useEffect(() => { top.current?.focus(); }, [id]);
  return (
    <div className="messageDetail" ref={top} tabIndex={-1} aria-label="Message history" role="region">
      <AppLink href={back} className="linkButton"><ArrowLeft size={14} />Back to the messages</AppLink>
      <ErrorBanner error={loaded.error} />
      {current?.history && <Message history={current.history} />}
      {current && !current.history && <Panel title="Not found"><Empty>Nothing is recorded under this ID. It may be older than what is kept, or not complete.</Empty></Panel>}
      {!current && !loaded.error && <Empty>Loading…</Empty>}
    </div>
  );
}

export function MessagesPage() {
  const params = new URLSearchParams(useQuery());
  const id = params.get('id');
  const search = searchFrom(params);
  // Where "back" leads from a message: the results it was found in.
  const list = useRef('/messages');
  if (!id) list.current = pathOf(search);
  return id ? <Detail id={id} back={list.current} /> : <SearchPanel search={search} />;
}
