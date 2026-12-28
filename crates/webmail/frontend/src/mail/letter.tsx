// One message: what the app has to say about it, and under that what is in it.
import { ReactNode, useEffect, useState } from 'react';
import { AlertTriangle, ChevronDown, FolderInput, Image as ImageIcon, Info } from 'lucide-react';
import { ContactSeed } from '../contacts';
import { Crypto } from '../crypto/hook';
import { ProtectedMessage, Tone } from '../crypto/reader';
import { BookingCard, InvitationCard } from '../invitation';
import { OpenMessage, Row, recipients } from '../maillist';
import { RelatedPanel } from '../related';
import { Api, Folder, addressList, brief, can, formatFullDate, methodLabel } from '../types';
import { Banner } from '../ui';
import { MessageFrame, TextMessage } from './frame';
import { From } from './from';
import { Attachments, LabelChips } from './parts';
import { namesOthers, senderContact, senderNotes, splitSender, straight } from './sender';
import { Mail } from './state';

/** The subject: of an endless one the beginning, and the rest on request. */
export function Subject({ text, headingRef }: { text: string; headingRef: Mail['headingRef'] }) {
  const [whole, setWhole] = useState(false);
  const start = brief(text, 200);
  return <>
    <h1 className="subject-line" tabIndex={-1} ref={headingRef}>{(whole ? text : start) || '(no subject)'}</h1>
    {start !== text && <button className="link subject-more" aria-expanded={whole} onClick={() => setWhole(!whole)}>{whole ? 'Show less of the subject' : 'Show the whole subject'}</button>}
  </>;
}

/** Who, to whom and when; the rest of the header on request. */
function Head({ message, address, onSaveContact, menu }: { message: OpenMessage; address: string; onSaveContact: (seed: ContactSeed) => void; menu?: ReactNode }) {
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
      {menu}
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
function useContactAddresses(api: Api, message: OpenMessage): string[] {
  const [addresses, setAddresses] = useState<string[]>([]);
  const wanted = namesOthers(message.from) ? `${message.folder}/${message.uidvalidity}/${message.uid}` : '';
  useEffect(() => {
    if (!wanted) return;
    let live = true;
    api<{ contacts: { emails: { value: string }[] }[] }>('/api/addressbook')
      .then(({ contacts }) => { if (live) setAddresses(contacts.flatMap((one) => one.emails.map((email) => email.value))); }, () => undefined);
    return () => { live = false; };
  }, [api, wanted]);
  return addresses;
}

/** What every message in the reader is drawn with. */
export type Desk = { api: Api; mail: Mail; address: string; /** The user's addresses. */ own: string[]; crypto: Crypto; onSaveContact: (seed: ContactSeed) => void };

/**
 * The message: a header with everything the app has to say about it, a line,
 * and under that the sender's own words on a sheet with an edge. Whatever
 * those look like, they cannot be taken for the app's.
 */
export function Letter({ desk, message, folder, title, menu, listed, panel, related, onVerdict, onLoadImages }: {
  desk: Desk; message: OpenMessage; folder: Folder | undefined;
  /** Above the header: the subject, where the message is shown by itself. */
  title: ReactNode;
  /** At the end of the header, in a conversation. */
  menu?: ReactNode;
  /** Its row, when it is the one to say what is suggested for it. */
  listed?: Row;
  /** What the assistant found in it. */
  panel: ReactNode;
  /** Whether to list what is close to it in meaning. */
  related: boolean;
  /** Is told the worst about its signatures, once they are checked. */
  onVerdict?: (tone: Tone) => void; onLoadImages: () => void;
}) {
  const { api, mail, address, own, crypto, onSaveContact } = desk;
  const contacts = useContactAddresses(api, message);
  const notes = senderNotes(message, { own, contacts });
  const suspicious = notes.some((note) => note.suspicious);
  /** With `locked` the sender's words are encrypted, and the server has nothing but that. */
  const letter = (protection: ReactNode, decrypted: ReactNode, beside: ReactNode, locked: boolean) => <>
    <header className="letter-head">
      {title}
      <LabelChips labels={message.labels} onRemove={can(folder, 'w') ? (one) => mail.removeLabel(message, one) : undefined} />
      <Head message={message} address={address} onSaveContact={onSaveContact} menu={menu} />
      {notes.length > 0 && (
        <Banner tone={suspicious ? 'danger' : 'info'} role="note" icon={suspicious ? <AlertTriangle size={16} /> : <Info size={16} />}>{notes.map((note) => <div key={note.text}>{note.text}</div>)}</Banner>
      )}
      {protection}
      {!locked && message.html_body && message.has_remote_content && (
        <Banner tone="warn" icon={<ImageIcon size={16} />} actions={<button onClick={onLoadImages}>Load images</button>}>Images from other servers are not shown: loading them tells the sender that you read this.</Banner>
      )}
      {listed?.suggestion && (
        <Banner icon={<FolderInput size={16} />} actions={<><button onClick={() => mail.resolveSuggestion(listed, 'accept')}>Move</button><button onClick={() => mail.resolveSuggestion(listed, 'dismiss')}>Not this</button></>}>
          Suggested folder: <strong>{listed.suggestion.folder}</strong>, based on {methodLabel[listed.suggestion.method]}.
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
      {related && <RelatedPanel api={api} folder={message.folder} uid={message.uid} shown={mail.lines ?? undefined} onOpen={mail.openRelated} />}
    </div>
  </>;

  return message.protection ? (
    <ProtectedMessage crypto={crypto} message={message} onVerdict={onVerdict} files={message.beside && <Attachments folder={message.folder} uid={message.uid} attachments={message.beside.attachments} />}>
      {letter}
    </ProtectedMessage>
  ) : letter(null, null, null, false);
}
