import { ShieldAlert } from 'lucide-react';
import { Shown } from './mime';

/** The lines of protected headers that are shown nowhere else, as plain text. */
export function UnreadLines({ unread }: { unread: NonNullable<Shown['unread']> }) {
  return (
    <div className="crypto-badge unknown_key" role="status">
      <ShieldAlert size={16} />
      <div>
        <span>These header lines could not be read:</span>
        <pre className="text-message">{unread.text}</pre>
        {unread.cut > 0 && <span>{unread.cut} more characters are not shown.</span>}
      </div>
    </div>
  );
}
