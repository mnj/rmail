// Sharing folders, calendars and address books with others on this server.
import React, { useCallback, useEffect, useState } from 'react';
import { BookUser, CalendarDays, Share2, X } from 'lucide-react';
import { folderPath } from './api';
import { Section } from './settings/section';
import { Api, CalendarListing, DavCollection, Grant } from './types';
import { IconButton, Modal } from './ui';

const accessLabel: Record<string, string> = { read: 'Can read', edit: 'Can read and change' };

/** Who one of the user's own folders is shared with, and changes to that. */
export function FolderShareDialog({ api, folder, onClose }: { api: Api; folder: string; onClose: () => void }) {
  const base = `${folderPath(folder)}/sharing`;
  const load = useCallback(() => api<Grant[]>(base), [api, base]);
  return (
    <ShareDialog api={api} base={base} load={load} name={folder === 'INBOX' ? 'Inbox' : folder} onClose={onClose}
      intro="People on this server you share with see the folder under “Shared with me” in webmail and under Other Users in mail apps. Read and starred marks are shared with them." />
  );
}

const davIntro = 'People on this server you share with see it in their calendar or contacts app (CalDAV/CardDAV) next to their own, read-only or with changes allowed. With changes allowed, invitations they send from a shared calendar come from you.';

/** The user's calendars and address books, shared from here since most calendar apps cannot share. */
export function SharingSettings({ api }: { api: Api }) {
  const [listing, setListing] = useState<CalendarListing | null>(null);
  const [error, setError] = useState('');
  const [sharing, setSharing] = useState<DavCollection | null>(null);
  const load = useCallback(() => api<CalendarListing>('/api/calendars').then(setListing).catch((err) => setError((err as Error).message)), [api]);
  useEffect(() => { load(); }, [load]);
  const grantsOf = useCallback(async () => {
    const fresh = await api<CalendarListing>('/api/calendars');
    setListing(fresh);
    const found = fresh.own.find((c) => c.kind === sharing?.kind && c.name === sharing?.name);
    return (found?.grants ?? []).map((grant) => ({ ...grant, rights: '' }));
  }, [api, sharing]);
  const icon = (kind: string) => (kind === 'calendar' ? <CalendarDays size={16} /> : <BookUser size={16} />);
  return (
    <Section title="Sharing" intro="Share your calendars and address books with other people on this server. Mail folders are shared from the menu next to each folder.">
      {error && <p className="error" role="alert">{error}</p>}
      {listing === null ? !error && <p className="muted">Loading…</p> : (
        <>
          <ul className="item-list">
            {listing.own.map((collection) => (
              <li key={`${collection.kind} ${collection.name}`}>
                {icon(collection.kind)}
                <span><strong>{collection.displayname}</strong><small>{collection.grants.length === 0 ? 'Not shared' : `Shared with ${collection.grants.length}`}</small></span>
                <button className="secondary small-button" aria-label={`Share ${collection.displayname}`} onClick={() => setSharing(collection)}><Share2 size={14} />Share…</button>
              </li>
            ))}
          </ul>
          {listing.shared.length > 0 && <>
            <h3>Shared with me</h3>
            <ul className="item-list">
              {listing.shared.map((collection) => (
                <li key={`${collection.kind} ${collection.owner} ${collection.name}`}>
                  {icon(collection.kind)}
                  <span><strong>{collection.displayname}</strong><small>From {collection.owner}{collection.access === 'read' ? ', read only' : ''}</small></span>
                </li>
              ))}
            </ul>
          </>}
        </>
      )}
      {sharing && (
        <ShareDialog api={api} base={`/api/calendars/${sharing.kind}/${encodeURIComponent(sharing.name)}/sharing`} load={grantsOf}
          name={sharing.displayname} intro={davIntro} onClose={() => setSharing(null)} />
      )}
    </Section>
  );
}

/** Who something of the user's is shared with (grants loaded by `load`, changed by PUT to `base`). */
function ShareDialog({ api, base, load: fetchGrants, name, intro, onClose }: { api: Api; base: string; load: () => Promise<Grant[]>; name: string; intro: string; onClose: () => void }) {
  const [grants, setGrants] = useState<Grant[] | null>(null);
  const [address, setAddress] = useState('');
  const [access, setAccess] = useState<'read' | 'edit'>('read');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(() => fetchGrants().then(setGrants).catch((err) => setError((err as Error).message)), [fetchGrants]);
  useEffect(() => { load(); }, [load]);
  async function change(who: string, next: string) {
    setBusy(true);
    setError('');
    try {
      await api(base, { method: 'PUT', body: JSON.stringify({ address: who, access: next }) });
      await load();
      return true;
    } catch (err) {
      setError((err as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }
  async function add(event: React.FormEvent) {
    event.preventDefault();
    if (await change(address.trim(), access)) setAddress('');
  }
  return (
    <Modal title={`Share ${name}`} onClose={onClose}>
      <p className="intro">{intro}</p>
      <form className="share-add" onSubmit={add}>
        <input aria-label="Address to share with" placeholder="colleague@example.com" value={address} onChange={(e) => setAddress(e.target.value)} />
        <select aria-label="Access" value={access} onChange={(e) => setAccess(e.target.value as 'read' | 'edit')}>
          <option value="read">{accessLabel.read}</option>
          <option value="edit">{accessLabel.edit}</option>
        </select>
        <button className="primary" disabled={busy || !address.trim()}>Share</button>
      </form>
      {error && <p className="error" role="alert">{error}</p>}
      {grants === null ? <p className="muted">Loading…</p> : grants.length === 0 ? <p className="muted">Not shared with anyone.</p> : (
        <ul className="item-list">
          {grants.map((grant) => (
            <li key={grant.address}>
              <span>{grant.address}</span>
              <select aria-label={`Access for ${grant.address}`} value={grant.access ?? ''} disabled={busy} onChange={(e) => change(grant.address, e.target.value)}>
                {!grant.access && <option value="">Custom ({grant.rights})</option>}
                <option value="read">{accessLabel.read}</option>
                <option value="edit">{accessLabel.edit}</option>
              </select>
              <IconButton label={`Stop sharing with ${grant.address}`} disabled={busy} onClick={() => change(grant.address, 'none')}><X size={14} /></IconButton>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}
