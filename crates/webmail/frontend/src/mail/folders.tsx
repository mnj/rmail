// The folders, next to the list or in a drawer over it.
import { FolderPlus, MoreHorizontal, Pencil, PenSquare, Share2, Trash2, Users } from 'lucide-react';
import { useLayoutEffect, useRef } from 'react';
import { INBOX, formatRoute } from '../routes';
import { Folder, can, isUserFolder, sharedFolderName } from '../types';
import { Menu, plainClick } from '../ui';
import { folderIcon } from './parts';
import { Mail, folderLabel } from './state';

export function Folders({ mail, onCompose, onShare, onChosen }: { mail: Mail; onCompose?: () => void; onShare: (folder: string) => void; onChosen?: () => void }) {
  const row = (f: Folder) => {
    const Icon = f.owner ? Users : folderIcon(f);
    const current = f.name === mail.folder;
    const access = can(f, 'w') || can(f, 't') ? '' : ' (read only)';
    return (
      <li key={f.name} className={`folder ${current ? 'current' : ''} ${f.unread > 0 ? 'has-unread' : ''}`}>
        <a href={formatRoute({ ...INBOX, folder: f.name })} aria-current={current ? 'page' : undefined}
          title={f.owner ? `${sharedFolderName(f)}, shared by ${f.owner}${access}` : undefined}
          onClick={(event) => {
            if (!plainClick(event)) return;
            event.preventDefault();
            onChosen?.();
            mail.chooseFolder(f.name);
          }}>
          <Icon size={16} />
          <span className="folder-name">{folderLabel(f)}{f.owner && <small>{f.owner}</small>}</span>
          {f.unread > 0 && <span className="count">{f.unread}<span className="sr-only"> unread</span></span>}
        </a>
        {!f.owner && (
          <Menu label={`Actions for ${folderLabel(f)}`} icon={<MoreHorizontal size={16} />} right>
            {(close) => <>
              <button role="menuitem" onClick={() => { close(); onShare(f.name); }}><Share2 size={16} />Share…</button>
              {isUserFolder(f) && <>
                <button role="menuitem" onClick={() => { close(); mail.renameFolder(f.name); }}><Pencil size={16} />Rename…</button>
                <button role="menuitem" className="danger-quiet" onClick={() => { close(); mail.deleteFolder(f.name); }}><Trash2 size={16} />Delete…</button>
              </>}
            </>}
          </Menu>
        )}
      </li>
    );
  };
  const wait = mail.foldersWait;
  const shared = mail.folders.filter((f) => f.owner);
  // "Try again" goes when it has worked: the focus stays among the folders.
  const nav = useRef<HTMLElement>(null);
  const held = Boolean(nav.current?.contains(document.activeElement));
  useLayoutEffect(() => {
    if (!wait && held && (!document.activeElement || document.activeElement === document.body)) (nav.current?.querySelector<HTMLElement>('[aria-current]') ?? nav.current?.querySelector('a'))?.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [wait]);
  return (
    <div className="folders">
      {onCompose && <button className="primary" onClick={onCompose}><PenSquare size={16} />New message</button>}
      <nav aria-label="Folders" ref={nav}>
        <ul role="list">{mail.folders.filter((f) => !f.owner).map(row)}</ul>
        {/* The user's own folders come between the ones every account has and this button: it waits for them, so as not to move. */}
        {!wait && <button className="new-folder" onClick={mail.newFolder}><FolderPlus size={16} />New folder</button>}
        {wait && (
          <div className="folders-wait">
            {wait.failures > 0 ? <>
              <p role="alert">Your other folders could not be loaded.</p>
              <button className="link" onClick={mail.retryFolders}>{wait.asked ? 'Trying again…' : 'Try again'}</button>
            </> : <>
              <p className="sr-only">Loading your other folders…</p>
              <i /><i /><i />
            </>}
          </div>
        )}
        {shared.length > 0 && <><h2>Shared with me</h2><ul role="list">{shared.map(row)}</ul></>}
      </nav>
    </div>
  );
}
