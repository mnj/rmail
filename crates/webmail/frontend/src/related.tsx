// Messages close in meaning to the open one, from the user's search by
// meaning index (nothing is sent to a model). Hidden when there are none.
import { useEffect, useState } from 'react';
import { folderPath } from './api';
import { INBOX, formatRoute } from './routes';
import { NO_ADDRESS, splitSender } from './mail/sender';
import { Api, brief, formatListDate } from './types';
import { plainClick } from './ui';

type Related = { folder: string; uid: number; from: string; subject: string; internal_date: number };

export function RelatedPanel({ api, folder, uid, shown = [], onOpen }: {
  api: Api; folder: string; uid: number;
  /** What is on the page already, as the messages of its conversation. */
  shown?: { folder: string; uid: number }[];
  onOpen: (folder: string, uid: number) => void;
}) {
  const [found, setRelated] = useState<Related[]>([]);
  const related = found.filter((m) => !shown.some((one) => one.uid === m.uid && one.folder === m.folder));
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
              <span>{brief(m.subject, 200) || '(no subject)'}</span>
              <span className="muted small"><bdi title={splitSender(m.from).address ?? NO_ADDRESS}>{brief(splitSender(m.from).name, 160)}</bdi>{m.folder !== folder && <> · {m.folder === 'INBOX' ? 'Inbox' : m.folder}</>} · {formatListDate(m.internal_date)}</span>
            </a>
          </li>
        ))}
      </ul>
    </details>
  );
}
