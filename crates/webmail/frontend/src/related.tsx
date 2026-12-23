// Messages close in meaning to the open one, from the user's search by
// meaning index (nothing is sent to a model). Hidden when there are none.
import { useEffect, useState } from 'react';
import { folderPath } from './api';
import { INBOX, formatRoute } from './routes';
import { splitSender } from './mail/sender';
import { Api, formatListDate } from './types';
import { plainClick } from './ui';

type Related = { folder: string; uid: number; from: string; subject: string; internal_date: number };

export function RelatedPanel({ api, folder, uid, onOpen }: { api: Api; folder: string; uid: number; onOpen: (folder: string, uid: number) => void }) {
  const [related, setRelated] = useState<Related[]>([]);
  useEffect(() => {
    let live = true;
    setRelated([]);
    api<{ messages: Related[] }>(`${folderPath(folder)}/messages/${uid}/related`)
      .then((data) => { if (live) setRelated(data.messages); })
      .catch(() => undefined);
    return () => { live = false; };
  }, [api, folder, uid]);
  if (!related.length) return null;
  return (
    <details className="related" open>
      <summary>Related messages</summary>
      <ul>
        {related.map((m) => (
          <li key={`${m.folder}:${m.uid}`}>
            <a href={formatRoute({ ...INBOX, folder: m.folder, message: { uid: m.uid } })} onClick={(event) => { if (plainClick(event)) { event.preventDefault(); onOpen(m.folder, m.uid); } }}>
              <span>{m.subject || '(no subject)'}</span>
              <span className="muted small"><bdi>{splitSender(m.from).name || splitSender(m.from).address}</bdi>{m.folder !== folder && <> · {m.folder === 'INBOX' ? 'Inbox' : m.folder}</>} · {formatListDate(m.internal_date)}</span>
            </a>
          </li>
        ))}
      </ul>
    </details>
  );
}
