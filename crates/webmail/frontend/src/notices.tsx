// The short notices at the bottom of the screen: what was just done (with
// Undo where there is one), and what failed.
import { useState } from 'react';
import { X } from 'lucide-react';
import { isAborted } from './api';
import { ApiError } from './types';

type Action = { label: string; run: () => void };
export type Notice = { text: string; action?: Action; error?: boolean };
export type Notices = {
  notice: Notice | null;
  flash: (text: string, action?: Action, seconds?: number) => void;
  /** Say that something the user asked for failed. It stays until dismissed. */
  fail: (err: unknown, what?: string, retry?: () => void) => void;
  dismiss: () => void;
};

export function useNotices(): Notices {
  const [notice, setNotice] = useState<Notice | null>(null);
  const [actions] = useState(() => ({
    flash: (text: string, action?: Action, seconds = 4) => {
      const next = { text, action };
      setNotice(next);
      window.setTimeout(() => setNotice((current) => (current === next ? null : current)), seconds * 1000);
    },
    fail: (err: unknown, what?: string, retry?: () => void) => {
      if (isAborted(err) || (err instanceof ApiError && err.status === 401)) return;
      const reason = (err as Error).message;
      // Asking again does not change a refusal.
      const refused = err instanceof ApiError && err.status >= 400 && err.status < 500;
      setNotice({ text: what ? `${what}: ${reason}` : reason, error: true, action: retry && !refused ? { label: 'Try again', run: retry } : undefined });
    },
    dismiss: () => setNotice(null),
  }));
  return { notice, ...actions };
}

export function Toast({ notice, dismiss }: Notices) {
  return (
    <div className="toast-region" role="status">
      {notice && (
        <div className={`toast ${notice.error ? 'error' : ''}`} role={notice.error ? 'alert' : undefined}>
          <span>{notice.text}</span>
          {notice.action && <button className="toast-action" onClick={notice.action.run}>{notice.action.label}</button>}
          {notice.error && <button className="toast-close" aria-label="Dismiss" title="Dismiss" onClick={dismiss}><X size={14} /></button>}
        </div>
      )}
    </div>
  );
}
