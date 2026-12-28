// Small pieces of the mail views: labels, attachments, the message source
// and the menu of folders to move to.
import { useEffect, useState } from 'react';
import { AlertOctagon, Archive, Download, File, FileText, Folder as FolderIcon, FolderPlus, Image as ImageIcon, Inbox, Paperclip, Pencil, Send, Tag, Trash2, Users, X } from 'lucide-react';
import { folderPath } from '../api';
import { Target } from '../maillist';
import { Api, Attachment, Folder, Label, formatSize, isUserFolder } from '../types';
import { Modal } from '../ui';
import { Mail, folderLabel } from './state';

export function folderIcon(folder: Folder) {
  if (folder.owner) return Users;
  if (folder.name === 'INBOX') return Inbox;
  switch (folder.special_use) {
    case '\\Sent': return Send;
    case '\\Drafts': return Pencil;
    case '\\Archive': return Archive;
    case '\\Junk': return AlertOctagon;
    case '\\Trash': return Trash2;
    default: return FolderIcon;
  }
}

/** The folders messages can be moved to: the user's own first. */
export function MoveItems({ mail, targets, close }: { mail: Mail; targets: Target[]; close: () => void }) {
  const go = (name: string) => { close(); mail.actOn('move', targets, name); };
  const others = mail.folders.filter((f) => !isUserFolder(f) && !f.owner && f.special_use !== '\\Drafts' && f.special_use !== '\\Sent');
  return (
    <>
      {[...mail.userFolders, ...others].filter((f) => f.name !== targets[0]?.refs[0]?.folder).map((f) => {
        const Icon = folderIcon(f);
        return <button key={f.name} role="menuitem" onClick={() => go(f.name)}><Icon size={16} />{folderLabel(f)}</button>;
      })}
      <div role="separator" />
      <button role="menuitem" onClick={() => { close(); mail.newFolder(); }}><FolderPlus size={16} />New folder…</button>
    </>
  );
}

export function LabelChips({ labels, onRemove }: { labels: Label[]; onRemove?: (label: Label) => void }) {
  if (!labels.length) return null;
  return (
    <div className="label-chips">
      {labels.map((label) => (
        <span className="label-chip" key={label.keyword} title={label.description || label.name}>
          <Tag size={11} />{label.name}
          {onRemove && <button aria-label={`Remove label ${label.name}`} title="Remove label" onClick={() => onRemove(label)}><X size={11} /></button>}
        </span>
      ))}
    </div>
  );
}

/** The message as it was received. */
export function RawDialog({ api, folder, uid, onClose }: { api: Api; folder: string; uid: number; onClose: () => void }) {
  const [raw, setRaw] = useState<string | null>(null);
  const [error, setError] = useState('');
  const base = `${folderPath(folder)}/messages/${uid}/raw`;
  useEffect(() => {
    api<string>(base).then(setRaw).catch((err) => setError((err as Error).message));
  }, [api, base]);
  return (
    <Modal title="Message source" wide onClose={onClose} actions={<>
      <button type="button" className="secondary" disabled={!raw} onClick={() => raw && navigator.clipboard?.writeText(raw)}>Copy</button>
      <a className="secondary" href={`${base}?download=1`} download><Download size={14} />Download .eml</a>
    </>}>
      {error && <p className="error" role="alert">{error}</p>}
      <pre className="raw-source" tabIndex={0}>{raw ?? 'Loading…'}</pre>
    </Modal>
  );
}

function attachmentIcon(attachment: Attachment) {
  if (attachment.content_type.startsWith('image/')) return ImageIcon;
  if (attachment.content_type.startsWith('text/') || attachment.content_type === 'application/pdf') return FileText;
  return File;
}

export function Attachments({ folder, uid, attachments }: { folder: string; uid: number; attachments: Attachment[] }) {
  if (!attachments.length) return null;
  const url = (a: Attachment, inline = false) => `${folderPath(folder)}/messages/${uid}/attachments/${a.index}${inline ? '?inline=1' : ''}`;
  const previewable = (a: Attachment) => ['image/png', 'image/jpeg', 'image/gif', 'image/webp'].includes(a.content_type);
  const total = attachments.reduce((sum, a) => sum + a.size, 0);
  return (
    <section className="attachments" aria-label="Attachments">
      <h2><Paperclip size={14} />{attachments.length} attachment{attachments.length === 1 ? '' : 's'} <small>{formatSize(total)}</small></h2>
      <ul>
        {attachments.map((a) => {
          const Icon = attachmentIcon(a);
          return (
            <li key={a.index}>
              <a className="attachment" href={url(a)} download={a.filename} title={`Download ${a.filename}`}>
                {previewable(a) ? <img src={url(a, true)} alt="" loading="lazy" /> : <span><Icon size={20} /></span>}
                <span><strong>{a.filename}</strong>{formatSize(a.size)}</span>
                <Download size={14} />
              </a>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
