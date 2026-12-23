// The open message.
import { useRef, useState } from 'react';
import {
  AlertOctagon, AlertTriangle, Archive, BookUser, ChevronDown, ChevronLeft, Code2, Download, FolderInput, Forward, Image as ImageIcon, Info, Mail as MailIcon, MoreHorizontal, Pencil, Reply, ReplyAll, Star, Trash2,
} from 'lucide-react';
import { folderPath } from '../api';
import { ContactSeed } from '../contacts';
import { Crypto } from '../crypto/hook';
import { ENCRYPTED, ProtectedMessage } from '../crypto/reader';
import { BookingCard, InvitationCard } from '../invitation';
import { MessageRef, OpenMessage, recipients } from '../maillist';
import { RelatedPanel } from '../related';
import { Api, Organize, addressList, can, formatFullDate, hasFlag, methodLabel, splitAddress } from '../types';
import { Banner, IconButton, Menu, useNarrower } from '../ui';
import { MessageFrame } from './frame';
import { useInsights } from './insights';
import { Attachments, LabelChips, MoveItems } from './parts';
import { senderNotes } from './sender';
import { Mail, allowed } from './state';

export type Answer = 'reply' | 'all' | 'forward';

/** Who, to whom and when; the rest of the header on request. */
function Head({ message, address, onSaveContact }: { message: OpenMessage; address: string; onSaveContact: (seed: ContactSeed) => void }) {
  const [more, setMore] = useState(false);
  const from = splitAddress(message.from);
  const lines: [string, string[]][] = [
    ['From', [message.from]],
    ['Reply to', message.reply_to && message.reply_to !== message.from ? addressList(message.reply_to) : []],
    ['To', addressList(message.to)],
    ['Cc', addressList(message.cc)],
    ['Bcc', addressList(message.bcc)],
    ['Date', [message.date || formatFullDate(message.internal_date)]],
  ];
  return (
    <div className="message-head">
      <div className="avatar" aria-hidden="true">{(from.name || '?').charAt(0).toUpperCase()}</div>
      <div className="head-text">
        <div><strong>{from.name || '(unknown)'}</strong>{from.address && from.address !== from.name && <span>{from.address}</span>}</div>
        <button className="head-more" aria-expanded={more} title="Header details" onClick={() => setMore(!more)}>
          <span>To {recipients(message.to || address)}{message.cc && `, cc ${recipients(message.cc)}`}</span><ChevronDown size={14} />
        </button>
      </div>
      <time className="muted small" title={message.date}>{formatFullDate(message.internal_date)}</time>
      {more && (
        <dl className="head-details">
          {lines.filter(([, values]) => values.length).map(([label, values]) => <div key={label}><dt>{label}</dt><dd>{values.map((value, i) => <div key={i}>{value}</div>)}</dd></div>)}
          <button className="link" onClick={() => onSaveContact({ name: from.name, email: from.address })}>Add {from.name || from.address} to contacts</button>
        </dl>
      )}
    </div>
  );
}

export function Reader({ api, mail, address, canSend, crypto, organize, onAnswer, onEditDraft, onSaveContact, onSource, onAssistSettings }: {
  api: Api; mail: Mail; address: string; canSend: boolean; crypto: Crypto; organize: Organize | null;
  onAnswer: (kind: Answer) => void; onEditDraft: () => void; onSaveContact: (seed: ContactSeed) => void; onSource: (ref: MessageRef) => void; onAssistSettings: () => void;
}) {
  const { open, selected, openRef, openFolder, openFlags, openListed } = mail;
  const bar = useRef<HTMLDivElement>(null);
  const narrow = useNarrower(bar, 520);
  /** The "More" menu shows the folders to move to (where there is no room for that button). */
  const [moving, setMoving] = useState(false);
  const own = !openFolder?.owner;
  const { menu, panel } = useInsights({
    api, folder: open?.folder ?? '', message: own ? selected : null, organize,
    onLabelsChanged: () => { if (selected) mail.reloadMessage(selected); }, onOpenSettings: onAssistSettings, onSaveContact,
  });
  const starred = hasFlag(openFlags, '\\Flagged');
  const draft = openFolder?.special_use === '\\Drafts' || hasFlag(openFlags, '\\Draft');
  const notes = selected ? senderNotes(selected) : [];
  const suspicious = notes.some((note) => note.suspicious);
  const locked = Boolean(selected?.protection && ENCRYPTED.has(selected.protection));

  return (
    <section className="reader" aria-label="Message">
      <div className="reader-actions" ref={bar} role={open ? 'toolbar' : undefined} aria-label="Message actions">
        {open && <>
          <IconButton label="Back" className="only-narrow" onClick={mail.closeMessage}><ChevronLeft size={20} /></IconButton>
          {canSend && (draft
            ? <button className="primary" disabled={!selected} onClick={onEditDraft}><Pencil size={15} />Edit draft</button>
            : <>
              <button className="secondary" disabled={!selected} title="Reply (r)" onClick={() => onAnswer('reply')}><Reply size={16} />Reply</button>
              {!narrow && <>
                <IconButton label="Reply all (a)" disabled={!selected} onClick={() => onAnswer('all')}><ReplyAll size={16} /></IconButton>
                <IconButton label="Forward (f)" disabled={!selected} onClick={() => onAnswer('forward')}><Forward size={16} /></IconButton>
              </>}
            </>)}
          {openRef && <>
            <span className="divider" />
            {own && <IconButton label="Archive (e)" onClick={() => mail.act('archive', [openRef])}><Archive size={16} /></IconButton>}
            {allowed(openFolder, 'delete') && <IconButton label="Delete (#)" onClick={() => mail.act('delete', [openRef])}><Trash2 size={16} /></IconButton>}
            {own && !narrow && <>
              <IconButton label="Junk (!)" onClick={() => mail.act('junk', [openRef])}><AlertOctagon size={16} /></IconButton>
              <Menu label="Move to…" icon={<FolderInput size={16} />}>{(close) => <MoveItems mail={mail} refs={[openRef]} close={close} />}</Menu>
            </>}
            <span className="spacer" />
            {menu}
            {allowed(openFolder, 'flag') && <IconButton label={starred ? 'Unstar (s)' : 'Star (s)'} className={starred ? 'starred' : ''} onClick={() => mail.act(starred ? 'unflag' : 'flag', [openRef])}><Star size={16} /></IconButton>}
            {allowed(openFolder, 'mark_unread') && !narrow && <IconButton label="Mark unread (u)" onClick={() => mail.markUnread(openRef)}><MailIcon size={16} /></IconButton>}
            <Menu label="More" icon={<MoreHorizontal size={16} />} right onOpen={() => setMoving(false)}>
              {(close) => (moving ? <MoveItems mail={mail} refs={[openRef]} close={close} /> : <>
                {narrow && <>
                  {canSend && selected && !draft && <>
                    <button role="menuitem" onClick={() => { close(); onAnswer('all'); }}><ReplyAll size={16} />Reply all</button>
                    <button role="menuitem" onClick={() => { close(); onAnswer('forward'); }}><Forward size={16} />Forward</button>
                    <div role="separator" />
                  </>}
                  {own && <>
                    <button role="menuitem" onClick={() => setMoving(true)}><FolderInput size={16} />Move to…</button>
                    <button role="menuitem" onClick={() => { close(); mail.act('junk', [openRef]); }}><AlertOctagon size={16} />Junk</button>
                  </>}
                  {allowed(openFolder, 'mark_unread') && <button role="menuitem" onClick={() => { close(); mail.markUnread(openRef); }}><MailIcon size={16} />Mark unread</button>}
                  <div role="separator" />
                </>}
                {selected && <button role="menuitem" onClick={() => { close(); onSaveContact({ name: splitAddress(selected.from).name, email: splitAddress(selected.from).address }); }}><BookUser size={16} />Add sender to contacts</button>}
                <button role="menuitem" onClick={() => { close(); onSource(openRef); }}><Code2 size={16} />View source</button>
                <a role="menuitem" href={`${folderPath(openRef.folder)}/messages/${openRef.uid}/raw?download=1`} download onClick={close}><Download size={16} />Download .eml</a>
              </>)}
            </Menu>
          </>}
        </>}
      </div>
      {!open ? <div className="empty"><MailIcon size={28} strokeWidth={1.5} /><p>No message selected</p><span className="small">Press <kbd>?</kbd> for keyboard shortcuts</span></div> : (
        <div className="reader-scroll" key={`${open.folder}/${open.uid}`} tabIndex={-1}>
          <article className="letter">
            {!selected && <>
              {open.subject && <h1 className="subject-line">{open.subject}</h1>}
              {open.error
                ? <div className="reader-error" role="alert"><p>{open.error}</p><button className="secondary" onClick={mail.retryOpen}>Try again</button></div>
                : <p className="muted part-loading" role="status">Loading…</p>}
            </>}
            {selected && <>
              <h1 className="subject-line" tabIndex={-1} ref={mail.headingRef}>{selected.subject || '(no subject)'}</h1>
              <LabelChips labels={selected.labels} onRemove={can(openFolder, 'w') ? (label) => mail.removeLabel(selected, label) : undefined} />
              <Head message={selected} address={address} onSaveContact={onSaveContact} />
              {notes.length > 0 && (
                <Banner tone={suspicious ? 'danger' : 'info'} role="note" icon={suspicious ? <AlertTriangle size={16} /> : <Info size={16} />}>{notes.map((note) => <div key={note.text}>{note.text}</div>)}</Banner>
              )}
              {openListed?.suggestion && (
                <Banner icon={<FolderInput size={16} />} actions={<><button onClick={() => mail.resolveSuggestion(openListed, 'accept')}>Move</button><button onClick={() => mail.resolveSuggestion(openListed, 'dismiss')}>Not this</button></>}>
                  Suggested folder: <strong>{openListed.suggestion.folder}</strong>, based on {methodLabel[openListed.suggestion.method]}.
                </Banner>
              )}
              {panel}
              {selected.invitation && <InvitationCard api={api} folder={selected.folder} uid={selected.uid} invitation={selected.invitation} />}
              {selected.booking && <BookingCard api={api} booking={selected.booking} />}
              {selected.protection && <ProtectedMessage crypto={crypto} folder={selected.folder} uid={selected.uid} protection={selected.protection} from={selected.from} textBody={selected.text_body} />}
              {!locked && <>
                {selected.html_body && selected.has_remote_content && (
                  <Banner tone="warn" icon={<ImageIcon size={16} />} actions={<button onClick={mail.loadRemoteContent}>Load images</button>}>Images from other servers are not shown: loading them tells the sender that you read this.</Banner>
                )}
                {selected.html_body
                  ? <MessageFrame html={selected.html_body} title="Message" />
                  : <pre className="text-message">{selected.text_body}</pre>}
                <Attachments folder={selected.folder} uid={selected.uid} attachments={selected.attachments} />
              </>}
              {own && organize?.search_enabled && <RelatedPanel api={api} folder={selected.folder} uid={selected.uid} onOpen={mail.openRelated} />}
            </>}
          </article>
        </div>
      )}
    </section>
  );
}
