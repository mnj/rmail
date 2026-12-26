// The open message.
import { ReactNode, useEffect, useRef, useState } from 'react';
import {
  AlertOctagon, AlertTriangle, Archive, BookUser, ChevronDown, ChevronLeft, Code2, Download, FolderInput, Forward, Image as ImageIcon, Info, Mail as MailIcon, MoreHorizontal, Pencil, Reply, ReplyAll, Star, Trash2,
} from 'lucide-react';
import { folderPath } from '../api';
import { ContactSeed } from '../contacts';
import { Crypto } from '../crypto/hook';
import { ProtectedMessage } from '../crypto/reader';
import { BookingCard, InvitationCard } from '../invitation';
import { MessageRef, OpenMessage, recipients } from '../maillist';
import { RelatedPanel } from '../related';
import { Api, Organize, addressList, brief, can, formatFullDate, hasFlag, methodLabel } from '../types';
import { Banner, Guard, IconButton, Menu, NotShown, useNarrower } from '../ui';
import { MessageFrame, TextMessage } from './frame';
import { From } from './from';
import { useInsights } from './insights';
import { Attachments, LabelChips, MoveItems } from './parts';
import { namesOthers, senderContact, senderNotes, splitSender, straight } from './sender';
import { Mail, allowed } from './state';

export type Answer = 'reply' | 'all' | 'forward';

/** The subject: of an endless one the beginning, and the rest on request. */
function Subject({ text, headingRef }: { text: string; headingRef: Mail['headingRef'] }) {
  const [whole, setWhole] = useState(false);
  const start = brief(text, 200);
  return <>
    <h1 className="subject-line" tabIndex={-1} ref={headingRef}>{(whole ? text : start) || '(no subject)'}</h1>
    {start !== text && <button className="link subject-more" aria-expanded={whole} onClick={() => setWhole(!whole)}>{whole ? 'Show less of the subject' : 'Show the whole subject'}</button>}
  </>;
}

/** Who, to whom and when; the rest of the header on request. */
function Head({ message, address, onSaveContact }: { message: OpenMessage; address: string; onSaveContact: (seed: ContactSeed) => void }) {
  const [more, setMore] = useState(false);
  const from = splitSender(message.from);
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
      <div className="avatar" aria-hidden="true">{/[\p{L}\p{N}]/u.exec(from.name)?.[0].toUpperCase() ?? '?'}</div>
      <div className="head-text">
        <From from={message.from} />
        <button className="head-more" aria-expanded={more} title="Header details" onClick={() => setMore(!more)}>
          <span>To {recipients(message.to || address)}{message.cc && `, cc ${recipients(message.cc)}`}</span><ChevronDown size={14} />
        </button>
      </div>
      <time className="muted small" title={message.date}>{formatFullDate(message.internal_date)}</time>
      {more && (
        <dl className="head-details">
          {lines.filter(([, values]) => values.length).map(([label, values]) => <div key={label}><dt>{label}</dt><dd>{values.map((value, i) => <div key={i}>{straight(brief(value, 1000))}</div>)}</dd></div>)}
          <button className="link" onClick={() => onSaveContact(senderContact(message.from))}>Add {straight(brief(from.name, 160) || 'the sender')} to contacts</button>
        </dl>
      )}
    </div>
  );
}

/** The addresses in the address books, asked for only when the message's sender gives one of somebody. Until they are here, and without them, nobody is a contact. */
function useContactAddresses(api: Api, message: OpenMessage | null): string[] {
  const [addresses, setAddresses] = useState<string[]>([]);
  const wanted = message && namesOthers(message.from) ? `${message.folder}/${message.uidvalidity}/${message.uid}` : '';
  useEffect(() => {
    if (!wanted) return;
    let live = true;
    api<{ contacts: { emails: { value: string }[] }[] }>('/api/addressbook')
      .then(({ contacts }) => { if (live) setAddresses(contacts.flatMap((one) => one.emails.map((email) => email.value))); }, () => undefined);
    return () => { live = false; };
  }, [api, wanted]);
  return addresses;
}

export function Reader({ api, mail, address, own: addresses, canSend, crypto, organize, onAnswer, onEditDraft, onSaveContact, onSource, onAssistSettings }: {
  api: Api; mail: Mail; address: string; own: string[]; canSend: boolean; crypto: Crypto; organize: Organize | null;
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
  /** With messages ticked the keys are for those (shortcuts.ts). */
  const label = (text: string, key: string) => (mail.checkedRows.length ? text : `${text} (${key})`);
  const starred = hasFlag(openFlags, '\\Flagged');
  const draft = openFolder?.special_use === '\\Drafts' || hasFlag(openFlags, '\\Draft');
  const contacts = useContactAddresses(api, selected);
  const notes = selected ? senderNotes(selected, { own: addresses, contacts }) : [];
  const suspicious = notes.some((note) => note.suspicious);

  /**
   * The message: a header with everything the app has to say about it, a line,
   * and under that the sender's own words on a sheet with an edge. Whatever
   * those look like, they cannot be taken for the app's. With `locked` they
   * are encrypted, and the server has nothing but that.
   */
  const letter = (message: OpenMessage, protection: ReactNode, decrypted: ReactNode, beside: ReactNode, locked: boolean) => <>
    <header className="letter-head">
      <Subject text={message.subject} headingRef={mail.headingRef} />
      <LabelChips labels={message.labels} onRemove={can(openFolder, 'w') ? (one) => mail.removeLabel(message, one) : undefined} />
      <Head message={message} address={address} onSaveContact={onSaveContact} />
      {notes.length > 0 && (
        <Banner tone={suspicious ? 'danger' : 'info'} role="note" icon={suspicious ? <AlertTriangle size={16} /> : <Info size={16} />}>{notes.map((note) => <div key={note.text}>{note.text}</div>)}</Banner>
      )}
      {protection}
      {!locked && message.html_body && message.has_remote_content && (
        <Banner tone="warn" icon={<ImageIcon size={16} />} actions={<button onClick={mail.loadRemoteContent}>Load images</button>}>Images from other servers are not shown: loading them tells the sender that you read this.</Banner>
      )}
      {openListed?.suggestion && (
        <Banner icon={<FolderInput size={16} />} actions={<><button onClick={() => mail.resolveSuggestion(openListed, 'accept')}>Move</button><button onClick={() => mail.resolveSuggestion(openListed, 'dismiss')}>Not this</button></>}>
          Suggested folder: <strong>{openListed.suggestion.folder}</strong>, based on {methodLabel[openListed.suggestion.method]}.
        </Banner>
      )}
      {panel}
      {!locked && message.invitation && <InvitationCard api={api} folder={message.folder} uid={message.uid} invitation={message.invitation} />}
      {!locked && message.booking && <BookingCard api={api} booking={message.booking} />}
    </header>
    <div className="letter-body">
      {decrypted}
      {!locked && <>
        {message.html_body
          ? <MessageFrame html={message.html_body} title="Message" />
          : <TextMessage text={message.text_body} />}
        <Attachments folder={message.folder} uid={message.uid} attachments={message.attachments} />
      </>}
      {beside}
      {own && organize?.search_enabled && <RelatedPanel api={api} folder={message.folder} uid={message.uid} onOpen={mail.openRelated} />}
    </div>
  </>;

  return (
    <section className="reader" aria-label="Message">
      <div className="reader-actions" ref={bar} role={open ? 'toolbar' : undefined} aria-label="Message actions">
        {open && <>
          <IconButton label="Back" className="only-narrow" onClick={mail.closeMessage}><ChevronLeft size={20} /></IconButton>
          {canSend && (draft
            ? <button className="primary reply" disabled={!selected} aria-label="Edit draft" title="Edit draft" onClick={onEditDraft}><Pencil size={15} /><span>Edit<span className="rest"> draft</span></span></button>
            : <>
              <button className="secondary reply" disabled={!selected} aria-label="Reply" title={label('Reply', 'r')} onClick={() => onAnswer('reply')}><Reply size={16} /><span>Reply</span></button>
              {!narrow && <>
                <IconButton label={label('Reply all', 'a')} disabled={!selected} onClick={() => onAnswer('all')}><ReplyAll size={16} /></IconButton>
                <IconButton label={label('Forward', 'f')} disabled={!selected} onClick={() => onAnswer('forward')}><Forward size={16} /></IconButton>
              </>}
            </>)}
          {openRef && <>
            <span className="divider" />
            {own && <IconButton label={label('Archive', 'e')} onClick={() => mail.act('archive', [openRef])}><Archive size={16} /></IconButton>}
            {allowed(openFolder, 'delete') && <IconButton label={label('Delete', '#')} onClick={() => mail.act('delete', [openRef])}><Trash2 size={16} /></IconButton>}
            {own && !narrow && <>
              <IconButton label={label('Junk', '!')} onClick={() => mail.act('junk', [openRef])}><AlertOctagon size={16} /></IconButton>
              <Menu label="Move to…" icon={<FolderInput size={16} />}>{(close) => <MoveItems mail={mail} refs={[openRef]} close={close} />}</Menu>
            </>}
            <span className="spacer" />
            {menu}
            {allowed(openFolder, 'flag') && <IconButton label={label(starred ? 'Unstar' : 'Star', 's')} className={starred ? 'starred' : ''} onClick={() => mail.act(starred ? 'unflag' : 'flag', [openRef])}><Star size={16} /></IconButton>}
            {allowed(openFolder, 'mark_unread') && !narrow && <IconButton label={label('Mark unread', 'u')} onClick={() => mail.markUnread(openRef)}><MailIcon size={16} /></IconButton>}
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
                {selected && <button role="menuitem" onClick={() => { close(); onSaveContact(senderContact(selected.from)); }}><BookUser size={16} />Add sender to contacts</button>}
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
            {!selected ? (
              <header className="letter-head">
                {open.subject && <h1 className="subject-line">{brief(open.subject, 200)}</h1>}
                {open.error
                  ? <div className="reader-error" role="alert"><p>{open.error}</p><button className="secondary" onClick={mail.retryOpen}>Try again</button></div>
                  : <p className="muted part-loading" role="status">Loading…</p>}
              </header>
            ) : <Guard of={selected} fallback={(again) => (
              // The bar above still works: archive it, go on to the next, look at the source.
              <header className="letter-head">
                <h1 className="subject-line" tabIndex={-1} ref={mail.headingRef}>{brief(selected.subject, 200) || '(no subject)'}</h1>
                <NotShown what="This message">
                  <button className="secondary" onClick={() => { again(); mail.retryOpen(); }}>Try again</button>
                  {openRef && <button className="secondary" onClick={() => onSource(openRef)}>View source</button>}
                </NotShown>
              </header>
            )}>{() => (selected.protection ? (
              <ProtectedMessage crypto={crypto} message={selected} files={selected.beside && <Attachments folder={selected.folder} uid={selected.uid} attachments={selected.beside.attachments} />}>
                {(notes, content, beside, closed) => letter(selected, notes, content, beside, closed)}
              </ProtectedMessage>
            ) : letter(selected, null, null, null, false))}</Guard>}
          </article>
        </div>
      )}
    </section>
  );
}
