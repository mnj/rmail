import { ShieldAlert } from 'lucide-react';
import { Banner } from '../ui';
import { Shown } from './mime';

/** The lines of protected headers that are shown nowhere else, as plain text. */
export function UnreadLines({ unread }: { unread: NonNullable<Shown['unread']> }) {
  return (
    <Banner tone="warn" role="status" icon={<ShieldAlert size={16} />}>
      <span>These header lines could not be read:</span>
      <pre className="text-message">{unread.text}</pre>
      {unread.cut > 0 && <span>{unread.cut} more characters are not shown.</span>}
    </Banner>
  );
}
