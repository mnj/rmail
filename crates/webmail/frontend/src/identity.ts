// Who a message is from: one of the user's identities, or, in a draft, an
// address that is not one of theirs (any more), until they have chosen.
import { readable } from './mail/domains';
import { Identity, addressList, formatAddress, splitAddress } from './types';

/** The identity that was chosen, and what stood in From then; both empty in a new message, which is from the usual one. */
export type Sender = { id: string; from: string };

export type Resolved = {
  identity?: Identity;
  /** Whom the message is from as long as `identity` is not known. */
  stranger: string;
};

/** The address as two that are the same are written; a domain can be in letters or as `xn--…`. */
function plain(address: string): string {
  const at = address.lastIndexOf('@');
  return `${address.slice(0, at).toLowerCase()}@${readable(address.slice(at + 1))}`;
}

export const usualIdentity = (identities: Identity[], own: string): Identity | undefined =>
  identities.find((one) => one.email.toLowerCase() === own.toLowerCase()) || identities[0];

/**
 * What was saved or chosen decides, not what is usual: an address that is none
 * of the user's is never replaced by one that is. `identities` is null as long
 * as they are not known.
 */
export function resolveSender({ id, from }: Sender, identities: Identity[] | null, own: string): Resolved {
  const all = identities ?? [];
  const chosen = all.find((one) => one.id === id);
  if (chosen) return { identity: chosen, stranger: '' };
  if (!from.includes('@')) return { identity: usualIdentity(all, own), stranger: '' };
  if (addressList(from).length > 1) return { stranger: from };
  const { name, address } = splitAddress(from);
  const same = all.filter((one) => one.email === address);
  const alike = same.length ? same : all.filter((one) => plain(one.email) === plain(address));
  // One address can be there under several names.
  const identity = alike.find((one) => one.name.trim() === name) ?? alike[0];
  // As it is shown elsewhere, without the quotes that a header has around any name.
  return identity ? { identity, stranger: '' } : { stranger: formatAddress(name === address ? '' : name, address) };
}

export const senderOf = (one: Identity): Sender => ({ id: one.id, from: formatAddress(one.name, one.email) });

/** Why a message cannot be sent from there, or null when it can. */
export function senderProblem({ identity, stranger }: Resolved, identities: Identity[] | null, own: string): string | null {
  if (identity || !stranger) return null;
  if (identities) return `${stranger} is not one of your addresses. Choose who the message is from.`;
  // The server sends from the user's own address then.
  if (addressList(stranger).length === 1 && plain(splitAddress(stranger).address) === plain(own)) return null;
  return 'Your addresses could not be loaded yet, so the message cannot be sent from the one it was saved with. Nothing was sent: try again in a moment.';
}
