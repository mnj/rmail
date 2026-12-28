// The list: search, what is chosen, and the messages by day.
import React, { memo, useMemo, useRef } from 'react';
import { AlertOctagon, AlertTriangle, Archive, FolderInput, Mail as MailIcon, MailOpen, Menu as MenuIcon, MoreHorizontal, Paperclip, PenSquare, Plane, RefreshCw, Search, Sparkles, Star, Trash2, X } from 'lucide-react';
import { isLong } from '../conversation';
import { Group, Row, groupRows, participants, recipients, refsOf, rowDate, rowKey, targetOf } from '../maillist';
import { formatRoute } from '../routes';
import { Folder, brief, can, hasFlag, methodLabel } from '../types';
import { Banner, Guard, IconButton, Menu, plainClick, useNarrower } from '../ui';
import { LabelChips, MoveItems } from './parts';
import { NO_ADDRESS, splitSender } from './sender';
import { Mail, PAGE, allowed, folderLabel, messageCount } from './state';

/** What a row does; one object for all rows and for good, so that only rows that change are drawn again. */
type RowActions = Pick<Mail, 'openRow' | 'tick' | 'actOn' | 'removeLabel' | 'resolveSuggestion'>;

const MessageRow = memo(function MessageRow({ m, own, query, meaning, folder, outgoing, today, open, ticked, actions }: {
  m: Row; own: string[]; query: string; meaning: boolean; folder: Folder | undefined; outgoing: boolean; today: string; open: boolean; ticked: boolean; actions: React.RefObject<RowActions>;
}) {
  // Writing dates takes longer than all the rest: only for rows that change, or when the day does.
  const date = useMemo(() => rowDate(m.internal_date), [m.internal_date, today]); // eslint-disable-line react-hooks/exhaustive-deps
  const from = splitSender(m.from);
  const unread = !hasFlag(m.flags, '\\Seen');
  const starred = hasFlag(m.flags, '\\Flagged');
  /** Of a conversation with several messages, what there is to say about all of them. */
  const of = isLong(m) ? m.conversation : undefined;
  const writers = of && participants(of, m.from, own);
  return (
    <li data-ref={rowKey(m)} className={`row ${unread ? 'unread' : ''} ${open ? 'selected' : ''} ${ticked ? 'checked' : ''}`}
      // Shift chooses a range here, not text.
      onMouseDown={(event) => { if (event.shiftKey) event.preventDefault(); }}>
      <label className="tick">
        <input type="checkbox" aria-label={`Select ${brief(m.subject, 200) || 'message'}`} checked={ticked}
          onChange={(event) => actions.current.tick(m, event.target.checked, (event.nativeEvent as MouseEvent).shiftKey)} />
      </label>
      <a className="row-main" href={formatRoute({ view: 'mail', folder: m.folder, query, meaning, message: { uid: m.uid, uidvalidity: m.uidvalidity } })} aria-current={open ? 'true' : undefined}
        onClick={(event) => {
          if (event.shiftKey) {
            event.preventDefault();
            actions.current.tick(m, true, true);
          } else if (plainClick(event)) {
            event.preventDefault();
            actions.current.openRow(m);
          }
        }}
        onKeyDown={(event) => { if (event.key === ' ' && !event.repeat) { event.preventDefault(); actions.current.openRow(m); } }}>
        {unread && <span className="sr-only">Unread. </span>}
        {outgoing
          ? <span className="from" title={m.to}>To: {recipients(m.to)}</span>
          : of && writers ? <span className="from people" title={of.people.map((one) => splitSender(one).address ?? NO_ADDRESS).join(', ')}>{writers.others && <span className="others">{writers.others}</span>}<span className="writer">{writers.writer}</span></span>
          : <span className="from" title={from.address ?? NO_ADDRESS}>{brief(from.name, 160) || '(unknown)'}</span>}
        <span className="date">{of && <span className="many">{of.count}<span className="sr-only"> messages. </span></span>}{m.has_attachments && <Paperclip size={13} aria-label="Has attachments" />}{date}</span>
        <span className="subject">{brief(m.subject, 200) || '(no subject)'}</span>
        <span className="snippet">{m.snippet}</span>
      </a>
      <button className={`icon star ${starred ? 'starred' : ''}`} aria-label={starred ? 'Unstar' : 'Star'} title={starred ? 'Unstar' : 'Star'} aria-pressed={starred} disabled={!allowed(folder, 'flag')}
        onClick={() => actions.current.actOn(starred ? 'unflag' : 'flag', [targetOf(m)])}><Star size={15} /></button>
      {(m.labels?.length || m.suggestion) ? (
        <div className="row-extra">
          <LabelChips labels={m.labels || []} onRemove={can(folder, 'w') && refsOf(m).length === 1 ? (label) => actions.current.removeLabel(m, label) : undefined} />
          {m.suggestion && (
            <span className="suggestion-chip">
              <button onClick={() => actions.current.resolveSuggestion(m, 'accept')} title={`Move to ${m.suggestion.folder} (suggested from ${methodLabel[m.suggestion.method]})`}><FolderInput size={12} />{m.suggestion.folder}</button>
              <button onClick={() => actions.current.resolveSuggestion(m, 'dismiss')} aria-label="Not this folder" title="Not this folder"><X size={12} /></button>
            </span>
          )}
        </div>
      ) : null}
    </li>
  );
});

export function List({ mail, own, offline, searchRef, canSearchMeaning, awayNote, onAway, onFolders, onCompose }: {
  mail: Mail; own: string[]; offline: boolean; searchRef: React.RefObject<HTMLInputElement | null>; canSearchMeaning: boolean;
  /** Said above the list while out-of-office replies are on. */
  awayNote: string | null; onAway: () => void;
  /** Opens the folders where they are not next to the list. */
  onFolders: () => void; onCompose?: () => void;
}) {
  const { list, messages, total, current, checkedRows, checkedTargets, loading } = mail;
  const actions = useRef<RowActions>(mail);
  actions.current = mail;
  const name = current ? folderLabel(current) : list.folder;
  const meaning = canSearchMeaning && !current?.owner;
  const title = list.query ? `${list.meaning ? 'Closest to' : 'Results for'} “${list.query}”` : name;
  // Results by meaning come best first, which days would take apart.
  const today = new Date().toDateString();
  const groups = useMemo<Group[]>(() => (list.query && list.meaning ? [{ label: '', rows: messages }] : groupRows(messages)), [messages, list.query, list.meaning, today]);
  /** How many messages are acted on. A plain number always counts messages. */
  const checkedCount = checkedTargets.reduce((sum, { refs }) => sum + refs.length, 0);
  const grouped = messages.some((m) => m.conversation);
  const suggested = list.folder === 'INBOX' ? messages.filter((m) => m.suggestion).length : 0;
  const all = messages.length > 0 && checkedRows.length === messages.length;
  const unread = checkedRows.some((m) => !hasFlag(m.flags, '\\Seen'));
  const head = useRef<HTMLDivElement>(null);
  const narrow = useNarrower(head, 330);
  const shared = Boolean(current?.owner);
  const said = !list.loaded || loading ? '' : list.query ? (total ? `${total} result${total === 1 ? '' : 's'} for ${list.query}` : 'No messages match your search') : `${name}, ${total} ${grouped ? 'conversation' : 'message'}${total === 1 ? '' : 's'}`;

  return (
    <section className="mailbox" aria-label="Messages">
      <div className="list-search">
        <IconButton label="Folders" className="only-drawer" onClick={onFolders}><MenuIcon size={18} /></IconButton>
        <form className="search-field" role="search" onSubmit={(event) => { event.preventDefault(); mail.search(mail.query, mail.byMeaning && meaning); }}>
          <Search size={16} />
          <input ref={searchRef} type="search" enterKeyHint="search" value={mail.query} onChange={(event) => mail.setQuery(event.target.value)} placeholder={`Search ${name}`} aria-label={`Search ${name}`} />
          {(list.query || mail.query) && <IconButton label="Clear search" className="tiny" onClick={() => { mail.setQuery(''); if (list.query) mail.search('', false); searchRef.current?.focus(); }}><X size={14} /></IconButton>}
          {meaning && <button type="button" className="meaning" aria-pressed={mail.byMeaning} aria-label="By meaning" title={mail.byMeaning ? 'Searching by meaning (click for words)' : 'Searching by words (click for meaning)'} onClick={() => mail.setByMeaning(!mail.byMeaning)}><Sparkles size={13} /><span>By meaning</span></button>}
        </form>
        <IconButton label="Refresh" onClick={mail.refresh}><RefreshCw size={16} className={loading ? 'spin' : ''} /></IconButton>
      </div>
      <div className="list-head" ref={head}>
        <label className="tick"><input type="checkbox" aria-label="Select all" disabled={!messages.length} checked={all} ref={(element) => { if (element) element.indeterminate = checkedRows.length > 0 && !all; }} onChange={(event) => mail.tickAll(event.target.checked)} /></label>
        {checkedRows.length > 0 ? (
          <div className="bulk" role="toolbar" aria-label="Selected messages">
            <span title={grouped ? messageCount(checkedCount) : undefined}>{checkedRows.length}<span className="word"> selected</span>{checkedCount > checkedRows.length && <span className="word"> ({messageCount(checkedCount)})</span>}</span>
            {!shared && <IconButton label="Archive (e)" onClick={() => mail.actOn('archive', checkedTargets)}><Archive size={16} /></IconButton>}
            {allowed(current, 'delete') && <IconButton label="Delete (#)" onClick={() => mail.actOn('delete', checkedTargets)}><Trash2 size={16} /></IconButton>}
            {!shared && <>
              <IconButton label="Junk (!)" onClick={() => mail.actOn('junk', checkedTargets)}><AlertOctagon size={16} /></IconButton>
              <Menu label="Move to…" icon={<FolderInput size={16} />} right>{(close) => <MoveItems mail={mail} targets={checkedTargets} close={close} />}</Menu>
            </>}
            {allowed(current, 'mark_read') && !narrow && (unread
              ? <IconButton label="Mark read" onClick={() => mail.actOn('mark_read', checkedTargets)}><MailOpen size={16} /></IconButton>
              : <IconButton label="Mark unread (u)" onClick={() => mail.actOn('mark_unread', checkedTargets)}><MailIcon size={16} /></IconButton>)}
            {(allowed(current, 'mark_read') || allowed(current, 'flag')) && (
              <Menu label="More for the selection" icon={<MoreHorizontal size={16} />} right>
                {(close) => {
                  const item = (action: string, text: string, icon: React.ReactNode) => <button role="menuitem" onClick={() => { close(); mail.actOn(action, checkedTargets); }}>{icon}{text}</button>;
                  return <>
                    {allowed(current, 'mark_read') && <>
                      {item('mark_read', 'Mark read', <MailOpen size={16} />)}
                      {item('mark_unread', 'Mark unread', <MailIcon size={16} />)}
                    </>}
                    {allowed(current, 'flag') && <>
                      {item('flag', 'Star', <Star size={16} />)}
                      {item('unflag', 'Unstar', <Star size={16} />)}
                    </>}
                  </>;
                }}
              </Menu>
            )}
          </div>
        ) : <>
          <h1 title={title}>{title}</h1>
          {suggested > 0 && <button className="link small" onClick={mail.acceptAll} title="Move every suggested message to its suggested folder">Move {suggested} suggested</button>}
          <span className="list-count">{total ? `${messages.length < total ? `${messages.length} of ` : ''}${total}${grouped ? ` conversation${total === 1 ? '' : 's'}` : ''}` : ''}</span>
        </>}
      </div>
      <p className="sr-only" role="status">{said}</p>
      {awayNote && <Banner className="strip" tone="info" icon={<Plane size={15} />} actions={<button onClick={onAway}>Change</button>}>{awayNote}</Banner>}
      {/* Next to the list, the folders say it themselves. */}
      {Boolean(mail.foldersWait?.failures) && !offline && <Banner className="strip only-drawer" tone="warn" role="status" icon={<AlertTriangle size={15} />} actions={<button onClick={mail.retryFolders}>{mail.foldersWait?.asked ? 'Trying again…' : 'Try again'}</button>}>Your other folders could not be loaded.</Banner>}
      {list.sorting && !offline && <Banner className="strip" tone="info" role="status" icon={<RefreshCw size={15} />}>Older messages are still being put into conversations.</Banner>}
      {mail.syncError && !offline && <Banner className="strip" tone="warn" role="status" icon={<AlertTriangle size={15} />} actions={<button onClick={mail.refresh}>Try again</button>}>Could not refresh: {mail.syncError}</Banner>}
      <div className={`message-list ${checkedRows.length ? 'ticking' : ''}`} aria-busy={loading} tabIndex={-1} ref={mail.listEl}>
        {groups.map((group, index) => {
          const rows = (
            <ul role="list" aria-label={group.label || 'Messages'}>
              {group.rows.map((m) => (
                <Guard key={rowKey(m)} of={m} fallback={() => (
                  <li data-ref={rowKey(m)} className={`row ${mail.openIs(m) ? 'selected' : ''}`}><a className="row-main" href={formatRoute({ view: 'mail', folder: m.folder, query: list.query, meaning: list.meaning, message: { uid: m.uid, uidvalidity: m.uidvalidity } })}>This message could not be shown.</a></li>
                )}>{() => <MessageRow m={m} own={own} query={list.query} meaning={list.meaning}
                  folder={current} outgoing={mail.outgoing} today={today} open={mail.openIs(m)} ticked={mail.checkedKeys.has(rowKey(m))} actions={actions} />}</Guard>
              ))}
            </ul>
          );
          return group.label ? <section key={`${group.label} ${index}`}><h2>{group.label}</h2>{rows}</section> : <React.Fragment key="all">{rows}</React.Fragment>;
        })}
        {!list.loaded && (mail.listError
          ? <div className="empty-list" role="alert"><p>{mail.listError}</p><button className="secondary" onClick={mail.retryList}>Try again</button></div>
          : <ul className="waiting" aria-hidden="true">{Array.from({ length: 8 }, (_, i) => <li key={i}><i /><i /><i /></li>)}</ul>)}
        {list.loaded && messages.length === 0 && total === 0 && (
          <div className="empty-list">
            <p>{list.query ? 'No messages match your search.' : 'No messages here.'}</p>
            {list.query && <button className="secondary" onClick={() => mail.search('', false)}>Show all of {name}</button>}
          </div>
        )}
        {list.loaded && messages.length < total && <button className="secondary load-more" disabled={loading} onClick={mail.loadMore}>{loading ? 'Loading…' : `Load ${Math.min(PAGE, total - messages.length)} more`}</button>}
      </div>
      {onCompose && <button className="compose-float" onClick={onCompose}><PenSquare size={18} />New message</button>}
    </section>
  );
}
