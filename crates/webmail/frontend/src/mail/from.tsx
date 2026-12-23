// Who a message is from, in its header.
import { brief } from '../types';
import { NO_ADDRESS, splitSender } from './sender';

/**
 * The name, which is whatever the sender typed, and the address, which is what
 * counts: always there, whole, and in an element of its own, so that no name
 * can push it away or turn it around.
 */
export function From({ from }: { from: string }) {
  const { name, address } = splitSender(from);
  return (
    <div className="head-from">
      {name !== address && <strong className="head-name"><bdi>{brief(name, 160) || '(unknown)'}</bdi></strong>}
      {address ? <bdi className="head-address" dir="ltr">{address}</bdi> : <span className="head-address none">{NO_ADDRESS}</span>}
    </div>
  );
}
