// Mail as one page: folders, list and reader, and the keys for them.
import { useRef, useState } from 'react';
import { Crypto } from '../crypto/hook';
import { ContactSeed } from '../contacts';
import { MessageRef, OpenMessage } from '../maillist';
import { FolderShareDialog } from '../sharing';
import { Api, Organize } from '../types';
import { useMedia } from '../prefs';
import { Guard, Modal, NotShown } from '../ui';
import { Answer, Answered } from './conversation';
import { Folders } from './folders';
import { List } from './list';
import { RawDialog } from './parts';
import { Reader } from './reader';
import { SHORTCUTS, SHORTCUT_NOTE, useShortcuts } from './shortcuts';
import { Mail } from './state';

export function ShortcutList({ canSend }: { canSend: boolean }) {
  return (
    <>
      <dl className="shortcuts">
        {SHORTCUTS.filter(([, , sending]) => canSend || !sending).map(([keys, does]) => (
          <div key={does}><dt>{does}</dt><dd>{keys.map((key) => <span key={key}> <kbd>{key}</kbd></span>)}</dd></div>
        ))}
      </dl>
      <p className="hint">{SHORTCUT_NOTE}</p>
    </>
  );
}

export function MailView({ api, mail, address, own, names, canSend, offline, composing, hidden, crypto, organize, awayNote, onAway, onAssistSettings, onCompose, onAnswer, onEditDraft, onSaveContact }: {
  api: Api; mail: Mail; address: string; canSend: boolean; offline: boolean; composing: boolean; crypto: Crypto; organize: Organize | null;
  /** The user's addresses and those of mailboxes shared with them. */
  own: string[];
  /** What the user is called. */
  names: string[];
  /** Another view is in front. Mail stays as it is behind it, scrolled where it was. */
  hidden: boolean;
  awayNote: string | null; onAway: () => void; onAssistSettings: () => void;
  onCompose?: () => void; onAnswer: (kind: Answer, to: Answered) => void; onEditDraft: (draft: OpenMessage) => void; onSaveContact: (seed: ContactSeed) => void;
}) {
  const searchRef = useRef<HTMLInputElement>(null);
  const [drawer, setDrawer] = useState(false);
  const [help, setHelp] = useState(false);
  const [sharing, setSharing] = useState<string | null>(null);
  const [source, setSource] = useState<MessageRef | null>(null);
  const beside = useMedia('(min-width: 1181px)');
  useShortcuts(mail, hidden || composing, { answer: canSend ? (kind) => { if (mail.answering) onAnswer(kind, mail.answering); } : undefined, search: () => searchRef.current?.focus(), help: () => setHelp(true) });

  return (
    <div className={`mail ${mail.open ? 'reading' : ''}`} hidden={hidden}>
      {beside && <Folders mail={mail} onCompose={onCompose} onShare={setSharing} />}
      <Guard of={mail.list} fallback={() => (
        <section className="mailbox" aria-label="Messages"><div className="pane-status"><NotShown what="This list">
          <button className="secondary" onClick={mail.refresh}>Try again</button>
          {mail.list.folder !== 'INBOX' && <button className="secondary" onClick={() => mail.chooseFolder('INBOX')}>Go to the Inbox</button>}
        </NotShown></div></section>
      )}>{() => <List mail={mail} own={own} offline={offline} searchRef={searchRef} canSearchMeaning={Boolean(organize?.search_enabled)} awayNote={awayNote} onAway={onAway} onFolders={() => setDrawer(true)} onCompose={onCompose} />}</Guard>
      <Guard of={mail.open ? `${mail.open.folder}/${mail.open.uid}` : ''} fallback={(again) => (
        <section className="reader" aria-label="Message"><div className="pane-status"><NotShown what="This message">
          <button className="secondary" onClick={again}>Try again</button>
          <button className="secondary" onClick={mail.closeMessage}>Close message</button>
        </NotShown></div></section>
      )}>{() => <Reader api={api} mail={mail} address={address} own={own} names={names} canSend={canSend} crypto={crypto} organize={organize}
        onAnswer={onAnswer} onEditDraft={onEditDraft} onSaveContact={onSaveContact} onSource={setSource} onAssistSettings={onAssistSettings} />}</Guard>
      {drawer && !beside && !hidden && (
        <Modal title="Folders" className="drawer" onClose={() => setDrawer(false)}>
          <Folders mail={mail} onCompose={onCompose && (() => { setDrawer(false); onCompose(); })} onShare={(name) => { setDrawer(false); setSharing(name); }} onChosen={() => setDrawer(false)} />
        </Modal>
      )}
      {help && <Modal title="Keyboard shortcuts" onClose={() => setHelp(false)}><ShortcutList canSend={canSend} /></Modal>}
      {sharing !== null && <FolderShareDialog api={api} folder={sharing} onClose={() => setSharing(null)} />}
      {source && <RawDialog api={api} folder={source.folder} uid={source.uid} onClose={() => setSource(null)} />}
    </div>
  );
}
