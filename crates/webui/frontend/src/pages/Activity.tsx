import { useEffect, useRef, useState } from 'react';
import { ChevronRight, ChevronsLeft, Download, Search, X } from 'lucide-react';
import { ActivityPage as Found, ActivitySearch, Detail, Entry, exportPath, findActivity } from '../api/activity';
import { AppLink, Empty, ErrorBanner, formatDate, formatRelative, numberFmt, openPath, Panel, plural, SkeletonRows, useQuery, useResource } from '../ui';

const times: { id: string; label: string }[] = [
  { id: '', label: 'Any time' },
  { id: '1d', label: 'Last 24 hours' },
  { id: '7d', label: 'Last 7 days' },
  { id: '30d', label: 'Last 30 days' },
  { id: 'custom', label: 'Between…' },
];

const nothing: ActivitySearch = { q: '', who: '', kind: '', object: '', domain: '', when: '', from: '', to: '', before: '' };

function searchFrom(params: URLSearchParams): ActivitySearch {
  const search = { ...nothing };
  for (const key of Object.keys(nothing) as (keyof ActivitySearch)[]) search[key] = params.get(key) || '';
  if (!times.some((time) => time.id === search.when)) search.when = '';
  if (!/^\d+$/.test(search.before)) search.before = '';
  return search;
}

function pathOf(search: ActivitySearch): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(search)) {
    const custom = key === 'from' || key === 'to';
    if (value && (!custom || search.when === 'custom')) params.set(key, value);
  }
  return `/activity${params.size ? `?${params}` : ''}`;
}

const via: Record<Entry['via'], string> = {
  console: 'In the console',
  script: 'With a script or program',
  command_line: 'On the command line',
};

const results: Record<Entry['result'], { label: string; tone: string } | null> = {
  done: null,
  started: { label: 'Started', tone: '' },
  partly: { label: 'Not complete', tone: 'warn' },
  failed: { label: 'Did not work', tone: 'error' },
};

/** What was there and what is there now, readable without seeing the arrow. */
function Change({ detail }: { detail: Detail }) {
  const { before, after } = detail;
  return (
    <div>
      <dt>{detail.name}</dt>
      <dd>
        {before !== undefined && <><span className="visuallyHidden">before: </span><del>{before}</del></>}
        {before !== undefined && after !== undefined && <span aria-hidden="true"> → </span>}
        {after !== undefined && <><span className="visuallyHidden">{before !== undefined ? 'now: ' : ''}</span><span>{after}</span></>}
      </dd>
    </div>
  );
}

function EntryRow({ entry }: { entry: Entry }) {
  const result = results[entry.result];
  const count = entry.details.length;
  return (
    <tr>
      <td className="cardTitle activityWhat">
        <strong>{entry.summary}</strong>
        {result && <span className={`pill ${result.tone}`}>{result.label}</span>}
        {entry.times > 1 && <span className="pill warn">{numberFmt.format(entry.times)} times</span>}
        {entry.reason && <small>{entry.reason}</small>}
        {count > 0 && (
          <details className="activityDetails">
            <summary>{plural(count, 'detail')}<span className="visuallyHidden"> of: {entry.summary}</span></summary>
            <dl>{entry.details.map((detail, index) => <Change key={index} detail={detail} />)}</dl>
          </details>
        )}
      </td>
      <td className="activityWho" data-label="Who">
        <span>{entry.who || 'Not known'}</span>
        <small>{via[entry.via]}{entry.address && <>, from {entry.address}</>}{entry.note && <>, {entry.note}</>}</small>
      </td>
      <td className="nowrap" data-label="When">
        <time dateTime={new Date(entry.at * 1000).toISOString()} title={formatRelative(entry.at)}>{formatDate(entry.at)}</time>
        {entry.last_at && <small>last {formatDate(entry.last_at)}</small>}
      </td>
    </tr>
  );
}

function KeptNote({ kept }: { kept: NonNullable<Found['kept']> }) {
  return (
    <p className="panelNote">
      Kept for {plural(kept.days, 'day')} and up to {numberFmt.format(kept.entries)} entries; <AppLink href="/settings">change this in the settings</AppLink>, under Activity.
      Passwords, keys and what is in messages are never recorded. Nobody can change or delete entries here, but whoever has root on the server can change its database.
    </p>
  );
}

/** `asked` counts the searches, so that the same one can be repeated. */
function Results({ search, asked, onChoices }: { search: ActivitySearch; asked: number; onChoices: (page: Found) => void }) {
  const path = pathOf(search);
  const found = useResource(async () => ({ path, page: await findActivity(search) }), [path, asked]);
  const page = found.data?.path === path ? found.data.page : null;
  useEffect(() => { if (page?.kinds) onChoices(page); }, [page, onChoices]);
  const narrowed = pathOf({ ...search, before: '' }) !== '/activity';
  return (
    <>
      <ErrorBanner error={found.error} />
      <div className="tableScroll" aria-busy={found.loading}>
        <table className="activityTable cardTable">
          <thead><tr><th>What</th><th>Who</th><th>When</th></tr></thead>
          <tbody>
            {!page && !found.error && <SkeletonRows cols={3} />}
            {page?.entries.map((entry) => <EntryRow key={entry.id} entry={entry} />)}
          </tbody>
        </table>
      </div>
      <div role="status">
        {page && page.entries.length === 0 && <Empty>{narrowed || search.before ? 'Nothing that fits is recorded.' : 'Nothing has been changed since rMail began to record it.'}</Empty>}
      </div>
      {(search.before || page?.next) && (
        <nav className="pager" aria-label="Pages">
          <button type="button" className="button" disabled={!search.before} onClick={() => openPath(pathOf({ ...search, before: '' }))}><ChevronsLeft size={16} />Newest</button>
          <button type="button" className="button" disabled={!page?.next} onClick={() => page?.next && openPath(pathOf({ ...search, before: String(page.next) }))}>Older<ChevronRight size={16} /></button>
        </nav>
      )}
    </>
  );
}

export function ActivityPage() {
  const search = searchFrom(new URLSearchParams(useQuery('/activity')));
  // What is typed; a choice from a list is looked for at once.
  const [draft, setDraft] = useState(search);
  const [asked, setAsked] = useState(0);
  const [choices, setChoices] = useState<Found | null>(null);
  const field = useRef<HTMLInputElement>(null);
  const path = pathOf(search);
  useEffect(() => setDraft(search), [path]); // eslint-disable-line react-hooks/exhaustive-deps
  const go = (next: ActivitySearch) => {
    setDraft(next);
    const to = pathOf({ ...next, q: next.q.trim(), before: '' });
    if (to !== path) openPath(to);
    else setAsked((count) => count + 1);
  };
  const clear = (next: ActivitySearch) => {
    go(next);
    // The button that was pressed is gone.
    field.current?.focus();
  };
  const people = choices?.people || [];
  const about = search.object || search.domain;
  return (
    <Panel
      title="Who changed what"
      subtitle="In this console, with a script or on the command line; newest first"
      actions={<>
        <a className="button" href={exportPath(search, 'csv')} download="activity.csv"><Download size={16} />CSV<span className="visuallyHidden"> of all that is found, for a spreadsheet</span></a>
        <a className="button" href={exportPath(search, 'json')} download="activity.json"><Download size={16} />JSON<span className="visuallyHidden"> of all that is found, for a program</span></a>
      </>}
    >
      <form className="queueFilter messageFilter" role="search" aria-label="Activity" onSubmit={(event) => { event.preventDefault(); go(draft); }}>
        <div className="searchBox">
          <Search size={16} aria-hidden="true" />
          <input ref={field} type="search" value={draft.q} maxLength={200} onChange={(event) => setDraft({ ...draft, q: event.target.value })} placeholder="Address, domain, setting or word" aria-label="Look for" autoCapitalize="none" autoCorrect="off" spellCheck={false} />
        </div>
        <select aria-label="Who" value={draft.who} onChange={(event) => go({ ...draft, who: event.target.value })}>
          <option value="">Anybody</option>
          {draft.who && !people.includes(draft.who) && <option value={draft.who}>{draft.who}</option>}
          {people.map((name) => <option key={name} value={name}>{name}</option>)}
        </select>
        <select aria-label="Kind" value={draft.kind} onChange={(event) => go({ ...draft, kind: event.target.value })}>
          <option value="">Everything</option>
          {(choices?.kinds || (draft.kind ? [{ id: draft.kind, label: draft.kind }] : [])).map((kind) => <option key={kind.id} value={kind.id}>{kind.label}</option>)}
        </select>
        <select aria-label="When" value={draft.when} onChange={(event) => (event.target.value === 'custom' ? setDraft({ ...draft, when: 'custom' }) : go({ ...draft, when: event.target.value }))}>
          {times.map((time) => <option key={time.id} value={time.id}>{time.label}</option>)}
        </select>
        {draft.when === 'custom' && (
          <>
            <label className="timeLabel">From <input type="datetime-local" value={draft.from} onChange={(event) => setDraft({ ...draft, from: event.target.value })} /></label>
            <label className="timeLabel">To <input type="datetime-local" value={draft.to} onChange={(event) => setDraft({ ...draft, to: event.target.value })} /></label>
          </>
        )}
        <button className="button primary"><Search size={16} />Search</button>
        {pathOf(draft) !== '/activity' && <button type="button" className="button" onClick={() => clear(nothing)}><X size={16} />Clear</button>}
      </form>
      {about && (
        <p className="panelNote activityAbout">
          Only what is about <strong>{about}</strong>{search.domain && ' and its addresses'}. <button type="button" className="linkButton" onClick={() => clear({ ...search, object: '', domain: '' })}>Show everything</button>
        </p>
      )}
      <Results search={search} asked={asked} onChoices={setChoices} />
      {choices?.kept && <KeptNote kept={choices.kept} />}
    </Panel>
  );
}
