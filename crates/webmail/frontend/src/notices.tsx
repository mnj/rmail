// The short notices at the bottom of the screen: what was just done (with
// Undo where there is one), and what failed.
import { useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { isAborted } from './api';
import { ApiError } from './types';

/** `keyboard`: pressed with a key, so the user goes on from where the focus is. */
type Action = { label: string; run: (keyboard: boolean) => void };
export type Notice = { text: string; action?: Action; error?: boolean };
export type Notices = {
  notice: Notice | null;
  flash: (text: string, action?: Action, seconds?: number) => void;
  /** Say something they have to know. It stays until dismissed. */
  tell: (text: string, action?: Action) => void;
  /** Say that something the user asked for failed. It stays until dismissed. */
  fail: (err: unknown, what?: string, retry?: (keyboard: boolean) => void) => void;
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
    tell: (text: string, action?: Action) => setNotice({ text, error: true, action }),
    fail: (err: unknown, what?: string, retry?: (keyboard: boolean) => void) => {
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

/** `onFocusLost`: the notice went with the focus in it, which has to go somewhere. */
export function Toast({ notice, dismiss, onFocusLost }: Notices & { onFocusLost: () => void }) {
  const region = useRef<HTMLDivElement>(null);
  // Looked at before the change: afterwards the button is gone, and nothing says that it had the focus.
  const held = Boolean(region.current?.contains(document.activeElement));
  useEffect(() => {
    if (held && (!document.activeElement || document.activeElement === document.body)) onFocusLost();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [notice]);
  return (
    <div className="toast-region" role="status" ref={region}>
      {notice && (
        <div className={`toast ${notice.error ? 'error' : ''}`} role={notice.error ? 'alert' : undefined}>
          <span>{notice.text}</span>
          {notice.action && <button className="toast-action" onClick={(event) => notice.action!.run(event.detail === 0)}>{notice.action.label}</button>}
          {notice.error && <button className="toast-close" aria-label="Dismiss" title="Dismiss" onClick={dismiss}><X size={14} /></button>}
        </div>
      )}
    </div>
  );
}
