import React, { useMemo, useRef, useState } from 'react';
import { AlertTriangle, Dices, History, KeyRound, Pencil, Plus, ScrollText, Search, ShieldOff, Trash2 } from 'lucide-react';
import { Account, DavShare, DirectoryPolicy, FolderShare, JournalPolicy, RetentionPolicy, TwoFactorPolicy, api, ApiError, Discovery, MailEndpoint } from '../api';
import { AppLink, CopyButton, Empty, ErrorBanner, Field, formatBytes, generatePassword, IconButton, invalidate, Modal, Panel, SkeletonRows, SortHeader, useFeedback, useResource, useSort } from '../ui';

type Column = 'address' | 'storage' | 'folders' | 'messages';

/** Share of the quota in use, or null without a quota. */
function quotaPercent(account: Account): number | null {
  return account.quota_bytes ? Math.round((account.used_bytes / account.quota_bytes) * 100) : null;
}

type Editing = { mode: 'create' } | { mode: 'edit'; account: Account };

const security: Record<MailEndpoint['security'], string> = { tls: 'SSL/TLS', starttls: 'STARTTLS' };

/** The address and password an admin just set, and what the user needs to get started. */
function SignInSummary({ address, password, created, person, onClose }: { address: string; password: string; created: boolean; person: boolean; onClose: () => void }) {
  const discovery = useResource(() => api<Discovery>('/api/discovery'), []);
  const clients = discovery.data?.clients;
  const webmail = clients && `https://${clients.hostname}${clients.jmap_port === 443 ? '' : `:${clients.jmap_port}`}/`;
  const server = (endpoint: MailEndpoint) => `${clients?.hostname}, port ${endpoint.port}, ${security[endpoint.security]}`;
  const settings: [string, string][] = clients ? [
    ['Webmail', webmail!],
    ...(clients.imap ? [['Incoming (IMAP)', server(clients.imap)] as [string, string]] : []),
    ...(clients.smtp ? [['Outgoing (SMTP)', server(clients.smtp)] as [string, string]] : []),
    ['User name', address],
  ] : [];
  // Without the password: whoever sees this note should not be able to sign in.
  const note = [
    'Hello,',
    '',
    `your mailbox ${address} is ready. You get the password separately.`,
    '',
    `Read your mail in a browser: ${webmail}`,
    '',
    'To use a mail app, add an account with your address and password. If the app asks for more:',
    ...settings.slice(1).map(([label, value]) => `  ${label}: ${value}`),
  ].join('\n');
  return (
    <Modal title={created ? `${address} is ready` : `New password for ${address}`} onClose={onClose} footer={<button className="button primary" type="button" onClick={onClose}>Done</button>}>
      <div className="formStack">
        <p className="summaryIntro">Copy the password now. It is not shown again; if it gets lost, set a new one.</p>
        <Field label="Address">
          <div className="inputRow"><input aria-label="Address" readOnly value={address} /><CopyButton value={address} label="Copy the address" /></div>
        </Field>
        <Field label="Password">
          <div className="inputRow"><input aria-label="Password" readOnly value={password} autoComplete="off" spellCheck={false} /><CopyButton value={password} label="Copy the password" /></div>
        </Field>
        {created && (
          <>
            <ErrorBanner error={discovery.error && `The mail app settings could not be loaded: ${discovery.error}`} />
            {settings.length > 0 && <dl className="facts">{settings.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>}
            {settings.length > 0 && person && (
              <>
                <Field label="Welcome note" hint="It leaves out the password on purpose. Send that another way, by phone for example.">
                  <textarea readOnly rows={9} value={note} />
                </Field>
                <CopyButton value={note} label="Copy the welcome note" text="Copy welcome note" />
              </>
            )}
          </>
        )}
      </div>
    </Modal>
  );
}

function AccountModal({ editing, onClose, onSaved, onEditExisting }: { editing: Editing; onClose: () => void; onSaved: () => void; onEditExisting: (address: string) => void }) {
  const { run, notify } = useFeedback();
  // The mailbox was created, but a later step may have failed: saving again
  // then changes it rather than creating it a second time.
  const created = useRef(false);
  const [taken, setTaken] = useState('');
  const [summary, setSummary] = useState(false);
  const existing = editing.mode === 'edit' ? editing.account : null;
  const [address, setAddress] = useState(existing?.address || '');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [revoke, setRevoke] = useState(true);
  const [quota, setQuota] = useState(existing?.quota_bytes ? String(Math.round(existing.quota_bytes / 1024 / 1024)) : '');
  const [kind, setKind] = useState<string>(existing?.resource || 'person');
  const [approver, setApprover] = useState(existing?.approver || '');
  const [hold, setHold] = useState(Boolean(existing?.legal_hold));
  const [saving, setSaving] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    let saved = false;
    const body: Record<string, unknown> = { address: address.trim() };
    if (password) body.password = password;
    if (password && existing) body.keep_app_passwords = !revoke;
    // Zero removes the quota; an untouched empty field on edit keeps it.
    if (quota !== '') body.quota_mib = Number(quota);
    else if (existing?.quota_bytes) body.quota_mib = 0;
    setTaken('');
    const ok = await run(async () => {
      if (existing || created.current) {
        await api('/api/accounts', 'PATCH', body);
      } else {
        try {
          await api('/api/accounts', 'POST', body);
        } catch (err) {
          if (err instanceof ApiError && err.status === 409) {
            setTaken(address.trim());
            return;
          }
          throw err;
        }
        created.current = true;
      }
      saved = true;
      if (kind !== (existing?.resource || 'person') || (kind !== 'person' && approver.trim() !== (existing?.approver || ''))) {
        await api('/api/accounts/resource', 'POST', { address: address.trim(), kind: kind === 'person' ? null : kind, approver: approver.trim() || null });
      }
      if (hold !== Boolean(existing?.legal_hold)) {
        await api('/api/accounts/legal-hold', 'POST', { address: address.trim(), on: hold });
      }
    });
    setSaving(false);
    if (saved) onSaved();
    if (!ok || !saved) return;
    if (password) {
      setSummary(true);
    } else {
      notify('success', `Updated ${address}`);
      onClose();
    }
  }

  if (summary) return <SignInSummary address={address.trim()} password={password} created={!existing} person={kind === 'person'} onClose={onClose} />;

  return (
    <Modal title={existing ? `Edit ${existing.address}` : 'New mailbox'} onClose={onClose} footer={<>
      <button className="button" type="button" onClick={onClose}>Cancel</button>
      <button className="button primary" type="submit" form="accountForm" disabled={saving || !address.includes('@') || (!existing && !password)}>{saving ? 'Saving…' : existing ? 'Save changes' : 'Create mailbox'}</button>
    </>}>
      <form id="accountForm" className="formStack" onSubmit={submit}>
        <Field label="Address">
          <input value={address} onChange={(event) => { setAddress(event.target.value); setTaken(''); }} placeholder="user@example.com" disabled={!!existing || created.current} autoFocus={!existing} required />
        </Field>
        {taken && (
          <div className="notice warn" role="alert">
            <AlertTriangle size={18} />
            <div>
              <strong>{taken} already has a mailbox</strong>
              <p>Nothing was changed. Do you want to edit it instead?</p>
              <button type="button" className="button" onClick={() => onEditExisting(taken)}><Pencil size={15} />Edit it</button>
            </div>
          </div>
        )}
        <Field label={existing ? 'New password' : 'Password'} hint={existing ? 'Leave empty to keep the current password. Changing it signs the user out of webmail.' : 'Only a scrambled form is stored, so nobody can look it up later. You can copy it once more after saving.'}>
          <div className="inputRow">
            <input aria-label={existing ? 'New password' : 'Password'} type={showPassword ? 'text' : 'password'} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password" autoFocus={!!existing} />
            <IconButton label="Generate a password" onClick={() => { setPassword(generatePassword()); setShowPassword(true); }}><Dices size={15} /></IconButton>
            <CopyButton value={password} label="Copy the password" />
          </div>
        </Field>
        {existing && password && (
          <Field label="App passwords" hint={revoke ? 'Phones and mail apps set up with an app password must be set up again. Keep this on if someone else may have got in.' : 'Phones and mail apps with an app password stay signed in, including any that someone else may have added.'}>
            <label className="checkLabel"><input type="checkbox" checked={revoke} onChange={(event) => setRevoke(event.target.checked)} /> Remove app passwords</label>
          </Field>
        )}
        <Field label="Storage quota (MiB)" hint="Empty or 0 means unlimited.">
          <input type="number" min={0} value={quota} onChange={(event) => setQuota(event.target.value)} placeholder="Unlimited" />
        </Field>
        <Field label="Type" hint={kind === 'person' ? 'A person\'s mailbox.' : 'People in its domain book it by inviting it to a meeting: it accepts when its calendar is free and declines a clash. Invitations from elsewhere wait in its inbox.'}>
          <select value={kind} onChange={(event) => setKind(event.target.value)}>
            <option value="person">Person</option>
            <option value="room">Room</option>
            <option value="equipment">Equipment</option>
          </select>
        </Field>
        {kind !== 'person' && (
          <Field label="Approver (optional)" hint="A mailbox that approves bookings: those that fit are held as tentative until they approve or decline them in webmail. Clashes are still declined at once.">
            <input type="email" value={approver} onChange={(event) => setApprover(event.target.value)} placeholder="facilities@example.com" />
          </Field>
        )}
        <Field label="Legal hold" hint={hold ? 'Nothing in this mailbox can be permanently deleted, by the user, any mail app or retention, until the hold is lifted. Moving between folders still works.' : 'Keep everything in the mailbox, for an investigation or a lawsuit.'}>
          <label className="checkLabel"><input type="checkbox" checked={hold} onChange={(event) => setHold(event.target.checked)} /> On hold</label>
        </Field>
      </form>
    </Modal>
  );
}

/** What RFC 4314 rights amount to, in words. */
function describeRights(rights: string) {
  const changes = ['w', 'i', 't', 'e'].some((right) => rights.includes(right));
  const access = changes ? 'Read and change' : rights.includes('s') ? 'Read, marks as read' : 'Read only';
  return `${access}${rights.includes('a') ? ', can reshare' : ''}`;
}

function SharingPanel() {
  const { run, confirm } = useFeedback();
  const shares = useResource(() => api<FolderShare[]>('/api/sharing'), [], undefined, 'sharing');
  async function revoke(share: FolderShare) {
    const ok = await confirm({
      title: `Stop sharing ${share.folder}?`,
      message: <>{share.grantee} loses access to {share.owner}'s folder {share.folder}. Its messages are not changed.</>,
      confirmLabel: 'Stop sharing',
      danger: true,
    });
    if (ok && await run(() => api('/api/sharing', 'DELETE', { owner: share.owner, mailbox_id: share.mailbox_id, grantee: share.grantee }), `${share.folder} is no longer shared with ${share.grantee}`)) shares.reload();
  }
  return (
    <Panel title="Shared folders" subtitle="Folders users share from webmail or their mail app (IMAP ACL)">
      <ErrorBanner error={shares.error} />
      {shares.data && shares.data.length > 0 && (
        <div className="tableScroll">
          <table className="cardTable">
            <thead><tr><th>Folder</th><th>Shared with</th><th>Access</th><th><span className="visuallyHidden">Actions</span></th></tr></thead>
            <tbody>
              {shares.data.map((share) => (
                <tr key={`${share.owner} ${share.mailbox_id} ${share.grantee}`}>
                  <td className="cardTitle"><strong>{share.folder === 'INBOX' ? 'Inbox' : share.folder}</strong><small>{share.owner}</small></td>
                  <td data-label="Shared with">{share.grantee}</td>
                  <td><span className="pill" title={`RFC 4314 rights: ${share.rights}`}>{describeRights(share.rights)}</span></td>
                  <td className="rowActions"><IconButton danger label={`Stop sharing ${share.folder} with ${share.grantee}`} onClick={() => revoke(share)}><Trash2 size={15} /></IconButton></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {shares.data !== null && shares.data.length === 0 && <Empty>No folders are shared. Users share folders from webmail or with any IMAP client that supports ACL.</Empty>}
    </Panel>
  );
}

const davKind: Record<DavShare['kind'], string> = { calendar: 'Calendar', addressbook: 'Address book' };

function TwoFactorPanel() {
  const { run } = useFeedback();
  const policy = useResource(() => api<TwoFactorPolicy>('/api/two-factor-policy'), [], undefined, 'two-factor-policy');
  // Domains with a change on its way; their switch waits for it.
  const [pending, setPending] = useState<string[]>([]);
  async function toggle(domain: string, required: boolean) {
    setPending((list) => [...list, domain]);
    try {
      if (await run(() => api('/api/two-factor-policy', 'PUT', { domain, required }), required ? `${domain} now requires two-factor sign-in` : `${domain} no longer requires two-factor sign-in`)) await policy.reload();
    } finally {
      setPending((list) => list.filter((d) => d !== domain));
    }
  }
  return (
    <Panel title="Two-factor sign-in" subtitle="Users set it up under Security in webmail. Where a domain requires it, users without it must set it up at their next webmail sign-in; their mail apps keep working until they do, then need app passwords.">
      <ErrorBanner error={policy.error} />
      {policy.data && policy.data.domains.length > 0 && (
        <div className="tableScroll">
          <table>
            <thead><tr><th>Domain</th><th>Two-factor sign-in</th></tr></thead>
            <tbody>
              {policy.data.domains.map(({ domain, required }) => (
                <tr key={domain}>
                  <td><strong>{domain}</strong></td>
                  <td><label className="checkLabel"><input type="checkbox" checked={required} disabled={pending.includes(domain)} onChange={(event) => toggle(domain, event.target.checked)} /> Required</label></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {policy.data && policy.data.domains.length === 0 && <Empty>No domains yet.</Empty>}
    </Panel>
  );
}

function DirectoryPanel() {
  const { run } = useFeedback();
  const policy = useResource(() => api<DirectoryPolicy>('/api/directory-policy'), [], undefined, 'directory-policy');
  const [pending, setPending] = useState<string[]>([]);
  async function change(domain: string, setting: { enabled: boolean } | { freebusy_shared: boolean }, done: string) {
    setPending((list) => [...list, domain]);
    try {
      if (await run(() => api('/api/directory-policy', 'PUT', { domain, ...setting }), done)) await policy.reload();
    } finally {
      setPending((list) => list.filter((d) => d !== domain));
    }
  }
  return (
    <Panel title="Directory and free-busy" subtitle="The directory is a read-only address book of everyone (and every group address) in the domain, for the people in it: in webmail contacts, compose suggestions and their CardDAV apps. Free-busy times (when someone is busy, never what they do) are seen by calendar apps in the same domain; sharing them lets every domain on this server see them too. Both are off unless turned on, since not every domain's users know each other.">
      <ErrorBanner error={policy.error} />
      {policy.data && policy.data.domains.length > 0 && (
        <div className="tableScroll">
          <table>
            <thead><tr><th>Domain</th><th>Directory</th><th>Free-busy</th></tr></thead>
            <tbody>
              {policy.data.domains.map(({ domain, enabled, freebusy_shared }) => (
                <tr key={domain}>
                  <td><strong>{domain}</strong></td>
                  <td><label className="checkLabel"><input type="checkbox" checked={enabled} disabled={pending.includes(domain)}
                    onChange={(event) => { const on = event.target.checked; change(domain, { enabled: on }, on ? `${domain} now has a directory` : `${domain} no longer has a directory`); }} /> Shared with its people</label></td>
                  <td><label className="checkLabel"><input type="checkbox" checked={freebusy_shared} disabled={pending.includes(domain)}
                    onChange={(event) => { const on = event.target.checked; change(domain, { freebusy_shared: on }, on ? `${domain}'s free-busy times are visible server-wide` : `${domain}'s free-busy times stay within it`); }} /> Visible to every domain here</label></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {policy.data && policy.data.domains.length === 0 && <Empty>No domains yet.</Empty>}
    </Panel>
  );
}

const retentionFields: { key: 'trash_days' | 'junk_days' | 'max_age_days'; label: string }[] = [
  { key: 'trash_days', label: 'Trash' }, { key: 'junk_days', label: 'Junk' }, { key: 'max_age_days', label: 'All mail' },
];

function RetentionPanel() {
  const { run, confirm } = useFeedback();
  const policy = useResource(() => api<RetentionPolicy>('/api/retention'), [], undefined, 'retention');
  const [drafts, setDrafts] = useState<Record<string, Record<string, string>>>({});
  const value = (domain: string, key: string, saved: number | null) => drafts[domain]?.[key] ?? (saved == null ? '' : String(saved));
  async function save(domain: string, saved: RetentionPolicy['domains'][number]) {
    const days = (key: 'trash_days' | 'junk_days' | 'max_age_days') => { const text = value(domain, key, saved[key]).trim(); return text ? Number(text) : null; };
    const body = { domain, trash_days: days('trash_days'), junk_days: days('junk_days'), max_age_days: days('max_age_days') };
    // A new or shorter all-mail limit deletes old mail at the next sweep.
    if (body.max_age_days != null && (saved.max_age_days == null || body.max_age_days < saved.max_age_days)) {
      const ok = await confirm({
        title: `Delete old mail in ${domain}?`,
        message: <>Within the hour, every message older than {body.max_age_days} days is permanently deleted from every folder of {domain}'s mailboxes, except those on legal hold. This cannot be undone.</>,
        confirmLabel: 'Set the limit',
        danger: true,
      });
      if (!ok) return;
    }
    if (await run(() => api('/api/retention', 'PUT', body), `Retention for ${domain} saved`)) {
      setDrafts((all) => { const next = { ...all }; delete next[domain]; return next; });
      await policy.reload();
    }
  }
  return (
    <Panel title="Retention" subtitle="How long mail is kept, per domain, in days; empty keeps it for good. Trash and Junk are emptied of messages that have been there longer; All mail deletes anything older, in every folder. Webmail applies this hourly. Mailboxes on legal hold are left alone.">
      <ErrorBanner error={policy.error} />
      {policy.data && policy.data.domains.length > 0 && (
        <div className="tableScroll">
          <table className="cardTable">
            <thead><tr><th>Domain</th>{retentionFields.map((f) => <th key={f.key}>{f.label}</th>)}<th /></tr></thead>
            <tbody>
              {policy.data.domains.map((saved) => (
                <tr key={saved.domain}>
                  <td><strong>{saved.domain}</strong></td>
                  {retentionFields.map((f) => (
                    <td key={f.key} data-label={f.label}><input aria-label={`${f.label} days for ${saved.domain}`} type="number" min={1} max={36500} placeholder="Keep" style={{ width: '6.5em' }}
                      value={value(saved.domain, f.key, saved[f.key])}
                      onChange={(event) => setDrafts((all) => ({ ...all, [saved.domain]: { ...all[saved.domain], [f.key]: event.target.value } }))} /></td>
                  ))}
                  <td><button className="button" disabled={!drafts[saved.domain]} onClick={() => save(saved.domain, saved)}>Save</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {policy.data && policy.data.domains.length === 0 && <Empty>No domains yet.</Empty>}
    </Panel>
  );
}

function JournalPanel() {
  const { run } = useFeedback();
  const policy = useResource(() => api<JournalPolicy>('/api/journal'), [], undefined, 'journal');
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  async function save(domain: string) {
    const archive = (drafts[domain] ?? '').trim();
    if (await run(() => api('/api/journal', 'PUT', { domain, archive: archive || null }), archive ? `${domain}'s mail is now journaled to ${archive}` : `${domain}'s mail is no longer journaled`)) {
      setDrafts((all) => { const next = { ...all }; delete next[domain]; return next; });
      await policy.reload();
    }
  }
  return (
    <Panel title="Journaling" subtitle="A copy of every message a domain sends or receives, kept in an archive mailbox with headers naming the sender and every recipient, Bcc included. Use a mailbox of its own and put it on legal hold so nothing in it can be deleted.">
      <ErrorBanner error={policy.error} />
      {policy.data && policy.data.domains.length > 0 && (
        <div className="tableScroll">
          <table className="cardTable">
            <thead><tr><th>Domain</th><th>Archive mailbox</th><th /></tr></thead>
            <tbody>
              {policy.data.domains.map(({ domain, archive }) => (
                <tr key={domain}>
                  <td><strong>{domain}</strong></td>
                  <td><input aria-label={`Archive mailbox for ${domain}`} type="email" placeholder="Not journaled" value={drafts[domain] ?? archive ?? ''}
                    onChange={(event) => setDrafts((all) => ({ ...all, [domain]: event.target.value }))} /></td>
                  <td><button className="button" disabled={drafts[domain] === undefined} onClick={() => save(domain)}>Save</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {policy.data && policy.data.domains.length === 0 && <Empty>No domains yet.</Empty>}
    </Panel>
  );
}

function DavSharingPanel() {
  const { run, confirm } = useFeedback();
  const shares = useResource(() => api<DavShare[]>('/api/dav-sharing'), [], undefined, 'dav-sharing');
  async function revoke(share: DavShare) {
    const ok = await confirm({
      title: `Stop sharing ${share.name}?`,
      message: <>{share.grantee} loses access to {share.owner}'s {davKind[share.kind].toLowerCase()} {share.name}. Its contents are not changed.</>,
      confirmLabel: 'Stop sharing',
      danger: true,
    });
    if (ok && await run(() => api('/api/dav-sharing', 'DELETE', { owner: share.owner, collection_id: share.collection_id, grantee: share.grantee }), `${share.name} is no longer shared with ${share.grantee}`)) shares.reload();
  }
  return (
    <Panel title="Shared calendars and address books" subtitle="Calendars and address books users share from webmail or their calendar app (CalDAV/CardDAV)">
      <ErrorBanner error={shares.error} />
      {shares.data && shares.data.length > 0 && (
        <div className="tableScroll">
          <table className="cardTable">
            <thead><tr><th>Collection</th><th>Shared with</th><th>Access</th><th><span className="visuallyHidden">Actions</span></th></tr></thead>
            <tbody>
              {shares.data.map((share) => (
                <tr key={`${share.owner} ${share.collection_id} ${share.grantee}`}>
                  <td className="cardTitle"><strong>{share.name}</strong><small>{davKind[share.kind]} of {share.owner}</small></td>
                  <td data-label="Shared with">{share.grantee}</td>
                  <td><span className="pill">{share.access === 'read' ? 'Read only' : 'Read and change'}</span></td>
                  <td className="rowActions"><IconButton danger label={`Stop sharing ${share.name} with ${share.grantee}`} onClick={() => revoke(share)}><Trash2 size={15} /></IconButton></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {shares.data !== null && shares.data.length === 0 && <Empty>No calendars or address books are shared. Users share them from webmail, Apple Calendar or with rmail_ctl share calendar.</Empty>}
    </Panel>
  );
}

export function AccountsPage() {
  const { run, confirm } = useFeedback();
  const accounts = useResource(() => api<Account[]>('/api/accounts'), [], undefined, 'accounts');
  const [editing, setEditing] = useState<Editing | null>(null);
  const [filter, setFilter] = useState('');

  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return (accounts.data || []).filter((account) => !needle || account.address.toLowerCase().includes(needle));
  }, [accounts.data, filter]);
  const { sorted, sort, toggle } = useSort<Account, Column>(rows, { key: 'address', dir: 'asc' }, (account, key) => {
    if (key === 'address') return account.address;
    if (key === 'storage') return account.used_bytes;
    return account[key];
  });

  async function resetTwoFactor(account: Account) {
    const ok = await confirm({
      title: `Turn off two-factor sign-in for ${account.address}?`,
      message: <>For a user who lost their phone and recovery codes. They sign in to webmail with their password alone and can set it up again; their app passwords stay. If their domain requires it, they are asked to set it up at the next sign-in.</>,
      confirmLabel: 'Turn off',
      danger: true,
    });
    if (ok && await run(() => api('/api/accounts/two-factor-reset', 'POST', { address: account.address }), `Two-factor sign-in turned off for ${account.address}`)) accounts.reload();
  }

  async function remove(account: Account) {
    const ok = await confirm({
      title: `Delete ${account.address}?`,
      message: <>The mailbox can no longer sign in or receive mail. Its sharing, file links and scheduled messages end now. Stored data ({account.messages} messages) moves to <code>removed-accounts</code> under the mail root until you delete it there; a new mailbox with this address starts empty.</>,
      confirmLabel: 'Delete mailbox',
      danger: true,
    });
    if (ok && await run(() => api('/api/accounts', 'DELETE', { address: account.address }), `Deleted ${account.address}`)) accounts.reload();
  }

  /** From "New mailbox" to the mailbox that already has the address. */
  function editExisting(address: string) {
    const account = accounts.data?.find((item) => item.address.toLowerCase() === address.toLowerCase());
    if (account) {
      setEditing({ mode: 'edit', account });
    } else {
      // Created since the list was loaded.
      accounts.reload();
      setFilter(address);
      setEditing(null);
    }
  }

  const totalUsed = rows.reduce((sum, account) => sum + account.used_bytes, 0);

  return (
    <>
      <ErrorBanner error={accounts.error} />
      <Panel
        title="Mailboxes"
        subtitle={`${rows.length} of ${accounts.data?.length ?? 0} · ${formatBytes(totalUsed)} stored`}
        actions={<>
          <div className="searchBox"><Search size={16} /><input value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="Filter mailboxes" aria-label="Filter mailboxes" /></div>
          <button className="button primary" onClick={() => setEditing({ mode: 'create' })}><Plus size={16} />New mailbox</button>
        </>}
      >
        <div className="tableScroll">
        <table className="cardTable manyActions">
          <thead><tr>
            <SortHeader label="Mailbox" column="address" sort={sort} onSort={toggle} />
            <th>Sign-in</th>
            <SortHeader label="Storage" column="storage" sort={sort} onSort={toggle} numeric />
            <SortHeader label="Folders" column="folders" sort={sort} onSort={toggle} numeric />
            <SortHeader label="Messages" column="messages" sort={sort} onSort={toggle} numeric />
            <th><span className="visuallyHidden">Actions</span></th>
          </tr></thead>
          <tbody>
            {accounts.data === null && !accounts.error && <SkeletonRows cols={6} />}
            {sorted.map((account) => {
              const percent = quotaPercent(account);
              const level = percent === null ? '' : percent >= 90 ? 'high' : percent >= 75 ? 'warn' : '';
              return (
                <tr key={account.address}>
                  <td className="cardTitle"><strong>{account.address}</strong><small>{account.unseen ? `${account.unseen} unread` : 'No unread mail'}</small></td>
                  <td>
                    <span className={`pill ${account.auth === 'Unset' ? 'warn' : ''}`}>{account.auth === 'Unset' ? 'No password' : 'Password'}</span>
                    {account.resource && <span className="pill" title={account.approver ? `Bookings approved by ${account.approver}` : undefined}>{account.resource === 'room' ? 'Room' : 'Equipment'}{account.approver ? ' · needs approval' : ''}</span>}
                    {account.legal_hold && <span className="pill" title="Nothing can be permanently deleted">Legal hold</span>}
                    {account.two_factor && <span className="pill ok" title="Two-factor sign-in is on; mail apps use app passwords">2FA</span>}
                    {account.app_passwords > 0 && <small>{account.app_passwords} app password{account.app_passwords === 1 ? '' : 's'}</small>}
                  </td>
                  <td className="usage num" data-label="Storage">
                    <span>{formatBytes(account.used_bytes)} / {account.quota_bytes == null ? 'unlimited' : formatBytes(account.quota_bytes)}</span>
                    {percent !== null && <div className={`usageBar ${level}`} style={{ marginLeft: 'auto' }} title={`${percent}% of quota`}><i style={{ width: `${Math.min(100, percent)}%` }} /></div>}
                    {level === 'high' && <small className="errorText">{percent}% of quota</small>}
                  </td>
                  <td className="num" data-label="Folders">{account.folders}</td>
                  <td className="num" data-label="Messages">{account.messages}</td>
                  <td className="rowActions">
                    <AppLink className="iconButton" href={`/messages?${new URLSearchParams({ q: account.address })}`} aria-label={`What happened to the messages of ${account.address}`} title={`What happened to the messages of ${account.address}`}><History size={15} /></AppLink>
                    <AppLink className="iconButton" href={`/activity?${new URLSearchParams({ object: account.address })}`} aria-label={`Activity: who changed ${account.address}`} title={`Activity: who changed ${account.address}`}><ScrollText size={15} /></AppLink>
                    <IconButton label={account.auth === 'Unset' ? `Set a password for ${account.address}` : `Edit ${account.address}`} onClick={() => setEditing({ mode: 'edit', account })}>{account.auth === 'Unset' ? <KeyRound size={15} /> : <Pencil size={15} />}</IconButton>
                    {account.two_factor && <IconButton label={`Turn off two-factor sign-in for ${account.address}`} onClick={() => resetTwoFactor(account)}><ShieldOff size={15} /></IconButton>}
                    <IconButton danger label={`Delete ${account.address}`} onClick={() => remove(account)}><Trash2 size={15} /></IconButton>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        </div>
        {accounts.data !== null && rows.length === 0 && <Empty>{filter ? 'No mailboxes match the filter.' : 'No mailboxes yet. Create the first one to start receiving mail.'}</Empty>}
      </Panel>
      <TwoFactorPanel />
      <DirectoryPanel />
      <RetentionPanel />
      <JournalPanel />
      <SharingPanel />
      <DavSharingPanel />
      {editing && <AccountModal key={editing.mode === 'edit' ? editing.account.address : 'new'} editing={editing} onEditExisting={editExisting} onClose={() => setEditing(null)} onSaved={() => { accounts.reload(); invalidate('directory-policy'); }} />}
    </>
  );
}
