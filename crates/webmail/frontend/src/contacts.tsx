// Contacts: the user's CardDAV address books, so what is added here shows
// up on their phone and the other way round. Only the fields shown here are
// changed when a contact is edited; everything else on the card is kept.

import { useEffect, useMemo, useState } from 'react';
import { BookUser, Cake, ChevronLeft, Mail, MapPin, Pencil, Phone, Plus, Search, Trash2, X } from 'lucide-react';
import { confirmed, useUnsaved } from './ask';
import { useBusyTurn } from './connection';
import { nav } from './navigation';
import { formatRoute } from './routes';
import { same } from './settings/section';
import { Api } from './types';
import { plainClick, useBack } from './ui';

type Entry = { kind: string; value: string };
type PostalAddress = { kind: string; street: string; city: string; region: string; postcode: string; country: string };
export type ContactFields = {
  full_name: string; given: string; family: string;
  emails: Entry[]; phones: Entry[];
  org: string; title: string; birthday: string; note: string;
  addresses: PostalAddress[];
};
type Contact = ContactFields & { book: string; name: string; etag: string; has_photo: boolean };
type Book = { id: string; displayname: string; owner?: string; writable: boolean };
type Listing = { books: Book[]; contacts: Contact[] };

/** A new contact, optionally from a message's sender. */
export type ContactSeed = { name?: string; email?: string; phone?: string; org?: string; title?: string };

const emptyFields = (): ContactFields => ({
  full_name: '', given: '', family: '', emails: [], phones: [], org: '', title: '', birthday: '', note: '', addresses: [],
});

function displayName(contact: ContactFields): string {
  return contact.full_name || [contact.given, contact.family].filter(Boolean).join(' ') || contact.org || contact.emails[0]?.value || '(no name)';
}

function initials(contact: ContactFields): string {
  const name = displayName(contact).replace(/[^\p{L}\p{N} ]/gu, ' ').trim();
  const parts = name.split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? '?') + (parts.length > 1 ? parts[parts.length - 1][0] : '')).toUpperCase();
}

function matches(contact: Contact, query: string): boolean {
  if (!query) return true;
  const needle = query.toLowerCase();
  return [displayName(contact), contact.org, contact.title, ...contact.emails.map((e) => e.value), ...contact.phones.map((p) => p.value)]
    .some((value) => value.toLowerCase().includes(needle));
}

/** "12 April 1985", or "12 April" without a year. */
function readableBirthday(value: string): string {
  const yearless = value.startsWith('--');
  const [year, month, day] = yearless ? ['2000', value.slice(2, 4), value.slice(5, 7)] : value.split('-');
  const date = new Date(Number(year), Number(month) - 1, Number(day));
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleDateString(undefined, yearless ? { day: 'numeric', month: 'long' } : { day: 'numeric', month: 'long', year: 'numeric' });
}

const kindLabel = (kind: string) => (kind ? kind.charAt(0).toUpperCase() + kind.slice(1) : '');

function EntryList({ label, kinds, entries, type, onChange }: {
  label: string; kinds: string[]; entries: Entry[]; type: string; onChange: (entries: Entry[]) => void;
}) {
  const set = (index: number, entry: Entry) => onChange(entries.map((e, i) => (i === index ? entry : e)));
  return (
    <div className="contact-field">
      <span className="contact-label">{label}</span>
      {entries.map((entry, index) => (
        <div className="contact-row" key={index}>
          <select aria-label={`${label} type`} value={entry.kind} onChange={(e) => set(index, { ...entry, kind: e.target.value })}>
            <option value="">Other</option>
            {kinds.map((kind) => <option key={kind} value={kind}>{kindLabel(kind)}</option>)}
            {entry.kind && !kinds.includes(entry.kind) && <option value={entry.kind}>{kindLabel(entry.kind)}</option>}
          </select>
          <input type={type} aria-label={label} value={entry.value} onChange={(e) => set(index, { ...entry, value: e.target.value })} />
          <button type="button" className="icon" aria-label={`Remove ${label.toLowerCase()}`} title="Remove" onClick={() => onChange(entries.filter((_, i) => i !== index))}><X size={14} /></button>
        </div>
      ))}
      <button type="button" className="link add-link" onClick={() => onChange([...entries, { kind: kinds[0], value: '' }])}><Plus size={13} />Add {label.toLowerCase()}</button>
    </div>
  );
}

function ContactEditor({ initial, books, book: initialBook, onCancel, onSave, onDirty, busy }: {
  initial: ContactFields; books: Book[]; book: string | null;
  onCancel: () => void; onSave: (fields: ContactFields, book: string) => void; onDirty: (dirty: boolean) => void; busy: boolean;
}) {
  const [fields, setFields] = useState<ContactFields>(initial);
  const writable = books.filter((b) => b.writable);
  const [book, setBook] = useState(initialBook ?? writable[0]?.id ?? '');
  const set = (change: Partial<ContactFields>) => setFields({ ...fields, ...change });
  const dirty = !same(fields, initial);
  useEffect(() => { onDirty(dirty); return () => onDirty(false); }, [dirty]); // eslint-disable-line react-hooks/exhaustive-deps
  const setAddress = (index: number, change: Partial<PostalAddress>) => set({ addresses: fields.addresses.map((a, i) => (i === index ? { ...a, ...change } : a)) });
  return (
    <form className="contact-editor" onSubmit={(e) => { e.preventDefault(); onSave(fields, book); }}>
      <div className="contact-grid">
        <label className="field"><span>First name</span><input autoFocus value={fields.given} onChange={(e) => set({ given: e.target.value })} /></label>
        <label className="field"><span>Last name</span><input value={fields.family} onChange={(e) => set({ family: e.target.value })} /></label>
        <label className="field wide"><span>Display name</span><input value={fields.full_name} placeholder={[fields.given, fields.family].filter(Boolean).join(' ') || 'From the first and last name'} onChange={(e) => set({ full_name: e.target.value })} /></label>
        <label className="field"><span>Company</span><input value={fields.org} onChange={(e) => set({ org: e.target.value })} /></label>
        <label className="field"><span>Job title</span><input value={fields.title} onChange={(e) => set({ title: e.target.value })} /></label>
      </div>
      <EntryList label="Email" type="email" kinds={['home', 'work']} entries={fields.emails} onChange={(emails) => set({ emails })} />
      <EntryList label="Phone" type="tel" kinds={['cell', 'home', 'work']} entries={fields.phones} onChange={(phones) => set({ phones })} />
      <div className="contact-field">
        <span className="contact-label">Address</span>
        {fields.addresses.map((address, index) => (
          <div className="contact-address" key={index}>
            <div className="contact-row">
              <select aria-label="Address type" value={address.kind} onChange={(e) => setAddress(index, { kind: e.target.value })}>
                <option value="">Other</option><option value="home">Home</option><option value="work">Work</option>
              </select>
              <input aria-label="Street" placeholder="Street" value={address.street} onChange={(e) => setAddress(index, { street: e.target.value })} />
              <button type="button" className="icon" aria-label="Remove address" title="Remove" onClick={() => set({ addresses: fields.addresses.filter((_, i) => i !== index) })}><X size={14} /></button>
            </div>
            <div className="contact-row indent">
              <input aria-label="Postcode" placeholder="Postcode" className="narrow" value={address.postcode} onChange={(e) => setAddress(index, { postcode: e.target.value })} />
              <input aria-label="City" placeholder="City" value={address.city} onChange={(e) => setAddress(index, { city: e.target.value })} />
            </div>
            <div className="contact-row indent">
              <input aria-label="Region" placeholder="Region" value={address.region} onChange={(e) => setAddress(index, { region: e.target.value })} />
              <input aria-label="Country" placeholder="Country" value={address.country} onChange={(e) => setAddress(index, { country: e.target.value })} />
            </div>
          </div>
        ))}
        <button type="button" className="link add-link" onClick={() => set({ addresses: [...fields.addresses, { kind: 'home', street: '', city: '', region: '', postcode: '', country: '' }] })}><Plus size={13} />Add address</button>
      </div>
      <div className="contact-grid">
        <label className="field"><span>Birthday</span><input type="date" value={fields.birthday.startsWith('--') ? '' : fields.birthday} onChange={(e) => set({ birthday: e.target.value })} /></label>
        {initialBook === null && writable.length > 1 && (
          <label className="field"><span>Address book</span>
            <select value={book} onChange={(e) => setBook(e.target.value)}>
              {writable.map((b) => <option key={b.id} value={b.id}>{b.displayname}{b.owner ? ` (${b.owner})` : ''}</option>)}
            </select>
          </label>
        )}
      </div>
      <label className="field"><span>Notes</span><textarea rows={3} value={fields.note} onChange={(e) => set({ note: e.target.value })} /></label>
      <div className="contact-buttons">
        <button type="button" className="secondary" onClick={onCancel}>Cancel</button>
        <button className="primary" disabled={busy || !book}>{busy ? 'Saving…' : 'Save'}</button>
      </div>
    </form>
  );
}

function ContactDetails({ contact, book, onEdit, onDelete, onWrite }: {
  contact: Contact; book: Book | undefined; onEdit: () => void; onDelete: () => void; onWrite?: (address: string, name: string) => void;
}) {
  const name = displayName(contact);
  return (
    <div className="contact-details">
      <div className="contact-head">
        <div className="avatar large" aria-hidden="true">{initials(contact)}</div>
        <div>
          <h2>{name}</h2>
          {(contact.title || contact.org) && <p className="muted">{[contact.title, contact.org].filter(Boolean).join(', ')}</p>}
          {book?.owner && <p className="muted small">In {book.displayname}, shared by {book.owner}{book.writable ? '' : ' (read only)'}</p>}
        </div>
        {book?.writable && (
          <div className="contact-actions">
            <button className="secondary" onClick={onEdit}><Pencil size={14} />Edit</button>
            <button className="secondary danger-quiet" onClick={onDelete}><Trash2 size={14} />Delete</button>
          </div>
        )}
      </div>
      <dl className="contact-list">
        {contact.emails.map((email, i) => (
          <div key={`e${i}`}><dt><Mail size={16} />{kindLabel(email.kind) || 'Email'}</dt><dd>{onWrite ? <button className="link" title={`Write to ${name}`} onClick={() => onWrite(email.value, name)}>{email.value}</button> : email.value}</dd></div>
        ))}
        {contact.phones.map((phone, i) => (
          <div key={`p${i}`}><dt><Phone size={16} />{kindLabel(phone.kind) || 'Phone'}</dt><dd><a href={`tel:${phone.value.replace(/[^\d+]/g, '')}`}>{phone.value}</a></dd></div>
        ))}
        {contact.addresses.map((a, i) => (
          <div key={`a${i}`}><dt><MapPin size={16} />{kindLabel(a.kind) || 'Address'}</dt><dd className="pre">{[a.street, [a.postcode, a.city].filter(Boolean).join(' '), a.region, a.country].filter(Boolean).join('\n')}</dd></div>
        ))}
        {contact.birthday && <div><dt><Cake size={16} />Birthday</dt><dd>{readableBirthday(contact.birthday)}</dd></div>}
      </dl>
      {contact.note && <p className="contact-note pre">{contact.note}</p>}
    </div>
  );
}

const key = (c: { book: string; name: string }) => `${c.book}/${c.name}`;

/** The user's contacts: search, view, add, edit and delete. */
export function ContactsView({ api, seed, onSeedUsed, selected, onWrite }: {
  api: Api;
  /** A contact to add, from a message. */
  seed: ContactSeed | null; onSeedUsed: () => void;
  /** The one in the address. */
  selected?: { book: string; name: string };
  onWrite?: (address: string, name: string) => void;
}) {
  const [listing, setListing] = useState<Listing | null>(null);
  const [query, setQuery] = useState('');
  /** The form, for the contact that was in the address when it opened. */
  const [form, setForm] = useState<{ fields: ContactFields; contact: Contact | null; at: string } | null>(null);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const at = selected ? key(selected) : '';
  const editing = form?.at === at ? form : null;
  const is = (c: Contact) => c.book === selected?.book && c.name === selected?.name;
  const show = (c: Contact | null, replace = false) => nav().go({ view: 'contacts', ...(c ? { contact: { book: c.book, name: c.name } } : {}) }, { replace });

  const load = () => api<Listing>('/api/addressbook').then((next) => { setListing(next); return next; });
  const turn = useBusyTurn();
  useEffect(() => { load().then(() => setError(''), (err) => setError((err as Error).message)); }, [turn]); // eslint-disable-line react-hooks/exhaustive-deps
  // Another contact, or none: the form for the one before is done with.
  useEffect(() => { setForm((now) => (now?.at === at ? now : null)); setError(''); }, [at]);
  useEffect(() => {
    if (!seed) return;
    load().then((next) => {
      onSeedUsed();
      // An address already in the contacts opens that contact.
      const known = seed.email && next.contacts.find((c) => c.emails.some((e) => e.value.toLowerCase() === seed.email!.toLowerCase()));
      if (known) {
        show(known, true);
        // Details found elsewhere (a signature) that the contact lacks are offered as an edit.
        const phone = seed.phone && !known.phones.some((p) => p.value.replace(/\D/g, '') === seed.phone!.replace(/\D/g, '')) ? seed.phone : '';
        const org = !known.org && seed.org ? seed.org : '';
        const title = !known.title && seed.title ? seed.title : '';
        if (phone || org || title) {
          const fields = {
            ...known,
            phones: phone ? [...known.phones, { kind: '', value: phone }] : known.phones,
            org: known.org || org, title: known.title || title,
          };
          setForm({ contact: known, fields, at: key(known) });
        }
        return;
      }
      const [given, ...rest] = (seed.name || '').trim().split(/\s+/);
      setForm({ contact: null, at, fields: {
        ...emptyFields(), given: given || '', family: rest.join(' '),
        emails: seed.email ? [{ kind: '', value: seed.email }] : [],
        phones: seed.phone ? [{ kind: '', value: seed.phone }] : [],
        org: seed.org || '', title: seed.title || '',
      } });
    }).catch((err) => setError((err as Error).message));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seed]);

  const shown = useMemo(() => (listing?.contacts ?? []).filter((c) => matches(c, query.trim())), [listing, query]);
  const current = listing?.contacts.find(is) ?? null;
  const bookOf = (id: string) => listing?.books.find((b) => b.id === id);

  useUnsaved(dirty, 'this contact');
  /** Close the form; asks first when that loses something. */
  const stopEditing = async () => {
    if (dirty && !(await confirmed({ title: 'Discard your changes?', note: 'What you typed for this contact is not saved.', confirm: 'Discard', danger: true }))) return false;
    setForm(null);
    return true;
  };
  useBack(editing ? stopEditing : undefined);

  async function save(fields: ContactFields, book: string) {
    setBusy(true);
    setError('');
    try {
      const contact = editing?.contact;
      const saved = contact
        ? await api<Contact>(`/api/addressbook/${encodeURIComponent(contact.book)}/${encodeURIComponent(contact.name)}`, { method: 'PUT', body: JSON.stringify({ ...fields, etag: contact.etag }) })
        : await api<Contact>(`/api/addressbook/${encodeURIComponent(book)}`, { method: 'POST', body: JSON.stringify(fields) });
      await load();
      setForm(null);
      nav().settled();
      show(saved, true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function remove(contact: Contact) {
    if (!(await confirmed({ title: `Delete ${displayName(contact)}?`, note: 'It is removed from every device that syncs this address book.', confirm: 'Delete contact', danger: true }))) return;
    setError('');
    try {
      await api(`/api/addressbook/${encodeURIComponent(contact.book)}/${encodeURIComponent(contact.name)}`, { method: 'DELETE', body: JSON.stringify({ etag: contact.etag }) });
      show(null, true);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const detailOpen = editing !== null || current !== null;
  const canAdd = (listing?.books ?? []).some((b) => b.writable);
  return (
    <section className="page" aria-label="Contacts">
      <header className="page-bar">
        <h1>Contacts</h1>
        {listing && <span className="muted small">{listing.contacts.length}</span>}
        <span className="spacer" />
        {canAdd && <button className="primary" onClick={() => setForm({ contact: null, fields: emptyFields(), at })}><Plus size={16} />New contact</button>}
      </header>
      {error && <p className="error page-error" role="alert">{error}</p>}
      <div className={`split ${detailOpen ? 'detail' : ''}`}>
        <div className="split-list">
          <div className="split-tools"><label className="search-field"><Search size={16} /><input type="search" aria-label="Search contacts" placeholder="Search contacts" value={query} onChange={(e) => setQuery(e.target.value)} /></label></div>
          {listing === null ? !error && <p className="muted part-loading">Loading…</p> : shown.length === 0 ? (
            <p className="muted" role="status">{query ? 'No contacts match.' : 'No contacts yet. Add one here, or sync them from your phone (CardDAV).'}</p>
          ) : (
            <ul role="list">
              {/* Who it is is not in an address (routes.ts), so a new tab can only show them all. */}
              {shown.map((contact) => (
                <li key={key(contact)}>
                  <a className="split-item" href={formatRoute({ view: 'contacts' })} aria-current={is(contact) ? 'true' : undefined}
                    onClick={(event) => { if (plainClick(event)) { event.preventDefault(); show(contact); if (is(contact)) stopEditing(); } }}>
                    <span className="avatar" aria-hidden="true">{initials(contact)}</span>
                    <span><strong>{displayName(contact)}</strong><small>{contact.emails[0]?.value || contact.phones[0]?.value || contact.org}</small></span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
        <div className="split-detail">
          {detailOpen ? (
            <div className="contact-page">
              <button className="quiet only-narrow" onClick={async () => { if (editing) await stopEditing(); else show(null, true); }}><ChevronLeft size={18} />{editing ? 'Back' : 'All contacts'}</button>
              {editing && listing ? (
                <ContactEditor key={editing.contact ? key(editing.contact) : 'new'} initial={editing.fields} books={listing.books}
                  book={editing.contact ? editing.contact.book : null} busy={busy} onDirty={setDirty}
                  onCancel={stopEditing} onSave={save} />
              ) : current && (
                <ContactDetails contact={current} book={bookOf(current.book)} onWrite={onWrite}
                  onEdit={() => setForm({ contact: current, fields: { ...current }, at })} onDelete={() => remove(current)} />
              )}
            </div>
          ) : <div className="empty"><BookUser size={28} strokeWidth={1.5} /><p>{selected && listing ? 'This contact is no longer there' : 'No contact selected'}</p></div>}
        </div>
      </div>
    </section>
  );
}
