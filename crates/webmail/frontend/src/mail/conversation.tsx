// An open conversation: all its messages, one under the other. What has been
// read is folded to a line; every line says who wrote it, name and address.
import { ReactNode, memo, useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ChevronUp, Code2, Download, Forward, MoreHorizontal, Paperclip, Pencil, Reply, ReplyAll, Star, Trash2 } from 'lucide-react';
import { folderPath } from '../api';
import { Line, isDraft, newcomers, pieces } from '../conversation';
import { MessageRef, OpenMessage, refKey } from '../maillist';
import { brief, formatFullDate, formatListDate, hasFlag } from '../types';
import { Guard, IconButton, Menu, NotShown } from '../ui';
import { Desk, Letter, Subject } from './letter';
import { NO_ADDRESS, splitSender } from './sender';
import { allowed, folderLabel, messageCount } from './state';

export type Answer = 'reply' | 'all' | 'forward';
/** A message to act on, and whether its pictures from other servers are shown. */
export type Answered = { detail: OpenMessage; remote: boolean };

/** What a message has that the others may not: said on its line, and above it when it is unfolded. `place` is its folder, if that is another one. */
function Tags({ line, place, note }: { line: Line; place?: string; note?: string }) {
  return <>
    {isDraft(line) && <span className="tag warn">Draft</span>}
    {place && !isDraft(line) && <span className="tag">{place}</span>}
    {note && <span className={`tag ${note.startsWith('New') ? '' : 'danger'}`}>{note}</span>}
  </>;
}

const nameOf = (line: Line) => brief(splitSender(line.from).name, 160) || '(unknown)';

/** A message as a line. There can be a thousand: one is only drawn again when something about it has changed. */
const Folded = memo(function Folded({ line, place, note, onToggle }: { line: Line; place?: string; note?: string; onToggle: (line: Line) => void }) {
  const from = splitSender(line.from);
  const unread = !hasFlag(line.flags, '\\Seen');
  return (
    <li data-line={refKey(line)} className={`thread-line ${unread ? 'unread' : ''}`}>
      <h2><button aria-expanded={false} onClick={() => onToggle(line)}>
        {unread && <span className="sr-only">Unread. </span>}
        <span className="from"><bdi>{nameOf(line)}</bdi>{from.address !== from.name && <bdi className={from.address ? 'address' : 'address none'} dir="ltr">{from.address ?? NO_ADDRESS}</bdi>}</span>
        <span className="date">{hasFlag(line.flags, '\\Flagged') && <Star size={13} className="starred" aria-label="Starred" />}{line.has_attachments && <Paperclip size={13} aria-label="Has attachments" />}{formatListDate(line.internal_date)}</span>
        <span className="tags"><Tags line={line} place={place} note={note} /></span>
        <span className="snippet">{line.snippet}</span>
      </button></h2>
    </li>
  );
});

export function Conversation({ desk, lines, canSend, related, panel, onAnswer, onEditDraft, onSource }: {
  desk: Desk; lines: Line[]; canSend: boolean;
  /** Whether to list what is close to the chosen message in meaning. */
  related: boolean;
  /** What the assistant found, for the message that an answer is to. */
  panel: ReactNode;
  onAnswer: (kind: Answer, to: Answered) => void; onEditDraft: (draft: OpenMessage) => void; onSource: (ref: MessageRef) => void;
}) {
  const { mail, own } = desk;
  const { open, openRefs, openFolder, shown, answering } = mail;
  const [all, setAll] = useState(false);
  const list = useRef<HTMLOListElement>(null);
  const notes = useMemo(() => newcomers(lines, own), [lines, own]);
  const chosen = lines.find((line) => line.folder === open?.folder && line.uid === open.uid);
  const here = openRefs.length;
  const folder = openFolder ? folderLabel(openFolder) : open?.folder;

  // To the first message that is unfolded: those before it have been read.
  useLayoutEffect(() => {
    const first = list.current?.querySelector('article')?.closest('li');
    if (first?.previousElementSibling) first.scrollIntoView({ block: 'start' });
  }, []);
  /** Where the focus goes after a line was replaced by its message, or the other way round. */
  const focus = useRef('');
  useLayoutEffect(() => {
    if (!focus.current) return;
    const item = list.current?.querySelector(`[data-line="${CSS.escape(focus.current)}"]`);
    item?.querySelector<HTMLElement>('article, button')?.focus({ preventScroll: true });
    focus.current = '';
  });
  const toggleLine = useRef(mail.toggleLine);
  toggleLine.current = mail.toggleLine;
  const toggle = useCallback((line: Line) => {
    focus.current = refKey(line);
    toggleLine.current(line);
  }, []);

  function menu(line: Line, letter: Answered | undefined) {
    const place = mail.folderNamed(line.folder);
    const starred = hasFlag(line.flags, '\\Flagged');
    const answer = (kind: Answer, text: string, icon: ReactNode, close: () => void) => letter && (
      <button role="menuitem" onClick={() => { close(); onAnswer(kind, letter); }}>{icon}{text}</button>
    );
    return (
      <div className="thread-actions">
        {isDraft(line) && canSend && <button className="secondary small-button" disabled={!letter} onClick={() => letter && onEditDraft(letter.detail)}><Pencil size={14} />Edit draft</button>}
        <Menu label="More for this message" icon={<MoreHorizontal size={16} />} right>
          {(close) => <>
            {canSend && !isDraft(line) && letter && <>
              {answer('reply', 'Reply', <Reply size={16} />, close)}
              {answer('all', 'Reply all', <ReplyAll size={16} />, close)}
              {answer('forward', 'Forward', <Forward size={16} />, close)}
              <div role="separator" />
            </>}
            {allowed(place, 'flag') && <button role="menuitem" onClick={() => { close(); mail.act(starred ? 'unflag' : 'flag', [line]); }}><Star size={16} />{starred ? 'Unstar this message' : 'Star this message'}</button>}
            {allowed(place, 'delete') && <button role="menuitem" onClick={() => { close(); mail.act('delete', [line]); }}><Trash2 size={16} />Delete this message</button>}
            <button role="menuitem" onClick={() => { close(); onSource(line); }}><Code2 size={16} />View source</button>
            <a role="menuitem" href={`${folderPath(line.folder)}/messages/${line.uid}/raw?download=1`} download onClick={close}><Download size={16} />Download .eml</a>
          </>}
        </Menu>
        <IconButton label="Fold this message" onClick={() => toggle(line)}><ChevronUp size={16} /></IconButton>
      </div>
    );
  }

  const placeOf = (line: Line) => {
    if (line.folder === open?.folder) return undefined;
    const place = mail.folderNamed(line.folder);
    return place ? folderLabel(place) : line.folder;
  };

  function item(line: Line) {
    const key = refKey(line);
    const letter = shown.includes(key) ? mail.letterOf(key) : undefined;
    const about = { line, place: placeOf(line), note: notes.get(key) };
    if (!letter) return <Folded key={key} {...about} onToggle={toggle} />;
    const name = nameOf(line);
    const { detail, remote } = letter;
    const heading = <h2 className="sr-only">From {name}, {formatFullDate(line.internal_date)}</h2>;
    const waiting = (content: ReactNode) => (
      <header className="letter-head">{heading}<div className="thread-tags"><Tags {...about} /><strong>{name}</strong><span className="spacer" />{menu(line, undefined)}</div>{content}</header>
    );
    return (
      <li key={key} data-line={key} className="unfolded">
        <article className="letter" tabIndex={-1} aria-label={`Message from ${name}`}>
          {!detail ? waiting(letter.error
            ? <div className="reader-error" role="alert"><p>{letter.error}</p><button className="secondary" onClick={() => (key === refKeyOf(chosen) ? mail.retryOpen() : mail.loadLetter(line))}>Try again</button></div>
            : <p className="muted part-loading" role="status">Loading…</p>)
            : (
              <Guard of={detail} fallback={(again) => waiting(<NotShown what="This message">
                <button className="secondary" onClick={again}>Try again</button>
                <button className="secondary" onClick={() => onSource(line)}>View source</button>
              </NotShown>)}>{() => (
                <Letter desk={desk} message={detail} folder={mail.folderNamed(line.folder)}
                  title={<>{heading}<div className="thread-tags"><Tags {...about} /></div></>} menu={menu(line, { detail, remote })}
                  listed={line === chosen ? mail.openListed : undefined} panel={answering?.detail === detail ? panel : null}
                  related={related && line === chosen} onLoadImages={() => mail.loadRemoteContent(line)} />
              )}</Guard>
            )}
        </article>
      </li>
    );
  }

  return (
    <div className="thread">
      <header className="thread-head">
        <Subject text={chosen?.subject || lines[0].subject} headingRef={mail.headingRef} />
        <p className="muted small">
          {messageCount(lines.length)}{here < lines.length && here > 0 && `, ${here} of them in ${folder}. Archive, delete, move and star act on ${here === 1 ? 'that one' : `those ${here}`}`}
        </p>
      </header>
      <ol role="list" aria-label="Messages of this conversation" ref={list}>
        {pieces(lines, shown, all).map((piece) => ('line' in piece ? item(piece.line) : (
          <li key="hidden" className="thread-more">
            <button className="link" onClick={() => { focus.current = refKey(piece.hidden[0]); setAll(true); }}>Show {piece.hidden.length} more messages</button>
            {piece.hidden.some((line) => !hasFlag(line.flags, '\\Seen')) && <span className="muted small">{piece.hidden.filter((line) => !hasFlag(line.flags, '\\Seen')).length} unread</span>}
          </li>
        )))}
      </ol>
    </div>
  );
}

const refKeyOf = (line: Line | undefined) => (line ? refKey(line) : '');
