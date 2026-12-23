// What is odd about a message's sender, from the message itself. The name in
// front of an address is whatever the sender typed; these are the ways it is
// used to pass for somebody else.
import { MessageDetail, addressList, splitAddress } from '../types';

export type SenderNote = { text: string; suspicious: boolean };

const domainOf = (address: string) => address.slice(address.lastIndexOf('@') + 1).toLowerCase();
/** `mail.shop.example` and `shop.example` belong together. */
const related = (a: string, b: string) => a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`);

export function senderNotes(message: Pick<MessageDetail, 'from' | 'reply_to'>): SenderNote[] {
  const notes: SenderNote[] = [];
  const { name, address } = splitAddress(message.from);
  const claimed = name === address ? undefined : /[^\s<>"'(),;:]+@[^\s<>"'(),;:]+\.[^\s<>"'(),;:.]+/.exec(name)?.[0];
  if (claimed && claimed.toLowerCase() !== address.toLowerCase()) {
    notes.push({ suspicious: true, text: `The sender calls itself ${claimed}, but the address is ${address}.` });
  }
  if (domainOf(address).split('.').some((label) => label.startsWith('xn--') || /[^\x00-\x7f]/.test(label))) {
    notes.push({ suspicious: true, text: `The address ${address} uses letters that can look like others. Check it before you trust it.` });
  }
  const replies = addressList(message.reply_to).map((one) => splitAddress(one).address);
  const elsewhere = replies.filter((one) => one.includes('@') && !related(domainOf(one), domainOf(address)));
  if (elsewhere.length) {
    // Usual for newsletters and lists; with a false name it is not.
    notes.push({ suspicious: Boolean(claimed) && notes.length > 0, text: `Replies go to ${elsewhere.join(', ')}.` });
  }
  return notes;
}
