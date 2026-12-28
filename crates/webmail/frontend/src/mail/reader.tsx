// The open message.
import { useRef, useState } from 'react';
import {
  AlertOctagon, Archive, BookUser, ChevronLeft, Code2, Download, FolderInput, Forward, Mail as MailIcon, MoreHorizontal, Pencil, Reply, ReplyAll, Star, Trash2,
} from 'lucide-react';
import { folderPath } from '../api';
import { ContactSeed } from '../contacts';
import { Crypto } from '../crypto/hook';
import { MessageRef, OpenMessage } from '../maillist';
import { Api, Organize, brief, hasFlag } from '../types';
import { Guard, IconButton, Menu, NotShown, useNarrower } from '../ui';
import { Answer, Answered, Conversation } from './conversation';
import { useInsights } from './insights';
import { Desk, Letter, Subject } from './letter';
import { MoveItems } from './parts';
import { senderContact } from './sender';
import { Mail, allowed } from './state';

export function Reader({ api, mail, address, own, names, canSend, crypto, organize, onAnswer, onEditDraft, onSaveContact, onSource, onAssistSettings }: {
  api: Api; mail: Mail; address: string; own: string[]; names: string[]; canSend: boolean; crypto: Crypto; organize: Organize | null;
  onAnswer: (kind: Answer, to: Answered) => void; onEditDraft: (draft: OpenMessage) => void; onSaveContact: (seed: ContactSeed) => void; onSource: (ref: MessageRef) => void; onAssistSettings: () => void;
}) {
  const { open, selected, openRef, openTarget, openFolder, openFlags, openListed, lines, linesWait, answering } = mail;
  /** What is loaded of the open message, or in a conversation of the one that an answer is to. */
  const read = answering?.detail ?? null;
  const bar = useRef<HTMLDivElement>(null);
  const narrow = useNarrower(bar, 520);
  /** The "More" menu shows the folders to move to (where there is no room for that button). */
  const [moving, setMoving] = useState(false);
  const mine = !openFolder?.owner;
  const { menu, panel } = useInsights({
    api, folder: read?.folder ?? open?.folder ?? '', message: mine ? read : null, organize,
    onLabelsChanged: () => { if (read) mail.reloadMessage(read); }, onOpenSettings: onAssistSettings, onSaveContact,
  });
  /** With messages ticked the keys are for those (shortcuts.ts). */
  const label = (text: string, key: string) => (mail.checkedRows.length ? text : `${text} (${key})`);
  const starred = hasFlag(openFlags, '\\Flagged');
  const answer = (kind: Answer) => { if (answering) onAnswer(kind, answering); };
  const desk: Desk = { api, mail, address, own, crypto, onSaveContact };
  const related = mine && Boolean(organize?.search_enabled);
  const targets = openTarget ? [openTarget] : [];
  const draft = openFolder?.special_use === '\\Drafts' || hasFlag(openFlags, '\\Draft');

  return (
    <section className="reader" aria-label="Message">
      <div className="reader-actions" ref={bar} role={open ? 'toolbar' : undefined} aria-label="Message actions">
        {open && <>
          <IconButton label="Back" className="only-narrow" onClick={mail.closeMessage}><ChevronLeft size={20} /></IconButton>
          {canSend && (draft
            ? <button className="primary reply" disabled={!selected} aria-label="Edit draft" title="Edit draft" onClick={() => selected && onEditDraft(selected)}><Pencil size={15} /><span>Edit<span className="rest"> draft</span></span></button>
            : <>
              <button className="secondary reply" disabled={!answering} aria-label="Reply" title={label('Reply', 'r')} onClick={() => answer('reply')}><Reply size={16} /><span>Reply</span></button>
              {!narrow && <>
                <IconButton label={label('Reply all', 'a')} disabled={!answering} onClick={() => answer('all')}><ReplyAll size={16} /></IconButton>
                <IconButton label={label('Forward', 'f')} disabled={!answering} onClick={() => answer('forward')}><Forward size={16} /></IconButton>
              </>}
            </>)}
          {openRef && <>
            <span className="divider" />
            {mine && <IconButton label={label('Archive', 'e')} onClick={() => mail.actOn('archive', targets)}><Archive size={16} /></IconButton>}
            {allowed(openFolder, 'delete') && <IconButton label={label('Delete', '#')} onClick={() => mail.actOn('delete', targets)}><Trash2 size={16} /></IconButton>}
            {mine && !narrow && <>
              <IconButton label={label('Junk', '!')} onClick={() => mail.actOn('junk', targets)}><AlertOctagon size={16} /></IconButton>
              <Menu label="Move to…" icon={<FolderInput size={16} />}>{(close) => <MoveItems mail={mail} targets={targets} close={close} />}</Menu>
            </>}
            <span className="spacer" />
            {menu}
            {allowed(openFolder, 'flag') && <IconButton label={label(starred ? 'Unstar' : 'Star', 's')} className={starred ? 'starred' : ''} onClick={() => mail.actOn(starred ? 'unflag' : 'flag', targets)}><Star size={16} /></IconButton>}
            {allowed(openFolder, 'mark_unread') && !narrow && <IconButton label={label('Mark unread', 'u')} onClick={() => mail.markUnread()}><MailIcon size={16} /></IconButton>}
            <Menu label="More" icon={<MoreHorizontal size={16} />} right onOpen={() => setMoving(false)}>
              {(close) => (moving ? <MoveItems mail={mail} targets={targets} close={close} /> : <>
                {narrow && <>
                  {canSend && answering && !draft && <>
                    <button role="menuitem" onClick={() => { close(); answer('all'); }}><ReplyAll size={16} />Reply all</button>
                    <button role="menuitem" onClick={() => { close(); answer('forward'); }}><Forward size={16} />Forward</button>
                    <div role="separator" />
                  </>}
                  {mine && <>
                    <button role="menuitem" onClick={() => setMoving(true)}><FolderInput size={16} />Move to…</button>
                    <button role="menuitem" onClick={() => { close(); mail.actOn('junk', targets); }}><AlertOctagon size={16} />Junk</button>
                  </>}
                  {allowed(openFolder, 'mark_unread') && <button role="menuitem" onClick={() => { close(); mail.markUnread(); }}><MailIcon size={16} />Mark unread</button>}
                  <div role="separator" />
                </>}
                {read && <button role="menuitem" onClick={() => { close(); onSaveContact(senderContact(read.from)); }}><BookUser size={16} />Add sender to contacts</button>}
                {/* In a conversation each message has these itself. */}
                {!lines && <>
                  <button role="menuitem" onClick={() => { close(); onSource(openRef); }}><Code2 size={16} />View source</button>
                  <a role="menuitem" href={`${folderPath(openRef.folder)}/messages/${openRef.uid}/raw?download=1`} download onClick={close}><Download size={16} />Download .eml</a>
                </>}
              </>)}
            </Menu>
          </>}
        </>}
      </div>
      {!open ? <div className="empty"><MailIcon size={28} strokeWidth={1.5} /><p>No message selected</p><span className="small">Press <kbd>?</kbd> for keyboard shortcuts</span></div> : (
        <div className="reader-scroll" key={`${open.folder}/${open.uid}`} tabIndex={-1}>
          {lines ? <Conversation desk={desk} names={names} lines={lines} canSend={canSend} related={related} panel={panel} onAnswer={onAnswer} onEditDraft={onEditDraft} onSource={onSource} /> : <article className="letter">
            {!selected || linesWait ? (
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
            )}>{() => (
              <Letter desk={desk} message={selected} folder={openFolder} title={<Subject text={selected.subject} headingRef={mail.headingRef} />}
                listed={openListed} panel={panel} related={related} onLoadImages={() => mail.loadRemoteContent()} />
            )}</Guard>}
          </article>}
        </div>
      )}
    </section>
  );
}
