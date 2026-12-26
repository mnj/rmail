// What the server's AI can do with the open message, when it offers that and
// the user asks: a summary, labels, dates and contact details. One button in
// the toolbar; there is nothing on the message until something was asked.
import { useEffect, useRef, useState } from 'react';
import { BookUser, CalendarDays, FileText, Search, Sparkles, Tag, X } from 'lucide-react';
import { folderPath } from '../api';
import { ContactSeed } from '../contacts';
import { Api, ApiError, Label, LabelPreview, MessageDetail, Organize, providerName } from '../types';
import { isAddress, senderContact } from './sender';
import { IconButton, Menu } from '../ui';

type FoundEvent = { title: string; date: string; start: string | null; end: string | null; location: string | null };
type FoundContact = { name: string | null; email: string | null; phone: string | null; organization: string | null; title: string | null };
type Found = { events: FoundEvent[]; contact: FoundContact | null };

/** Unix seconds for a found event: its times in the user's zone, or the whole day. */
function eventTimes(event: FoundEvent): { start: number; end: number; all_day: boolean } {
  const [y, m, d] = event.date.split('-').map(Number);
  if (!event.start) {
    const start = Date.UTC(y, m - 1, d) / 1000;
    return { start, end: start + 86_400, all_day: true };
  }
  const at = (time: string) => { const [h, min] = time.split(':').map(Number); return new Date(y, m - 1, d, h, min).getTime() / 1000; };
  const start = at(event.start);
  const end = event.end ? at(event.end) : start + 3600;
  return { start, end: end > start ? end : start + 3600, all_day: false };
}

function describeEvent(event: FoundEvent): string {
  const [y, m, d] = event.date.split('-').map(Number);
  const day = new Date(y, m - 1, d).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' });
  return event.start ? `${day}, ${event.start}${event.end ? `–${event.end}` : ''}` : `${day}, all day`;
}

type Asked = 'summary' | 'labels' | 'extract';
const titles: Record<Asked, string> = { summary: 'Summary', labels: 'Suggested labels', extract: 'Dates and contacts' };

/** The toolbar's menu and the panel with the answer, each `null` without the feature. */
export function useInsights({ api, folder, message, organize, onLabelsChanged, onOpenSettings, onSaveContact }: {
  api: Api; folder: string; message: MessageDetail | null; organize: Organize | null;
  onLabelsChanged: () => void; onOpenSettings: () => void; onSaveContact: (seed: ContactSeed) => void;
}) {
  const [asked, setAsked] = useState<Asked | null>(null);
  const [busy, setBusy] = useState(false);
  const [summary, setSummary] = useState<string | null>(null);
  const [preview, setPreview] = useState<LabelPreview | null>(null);
  const [found, setFound] = useState<Found | null>(null);
  const [added, setAdded] = useState<number[]>([]);
  const [adding, setAdding] = useState<number | null>(null);
  const [error, setError] = useState('');
  const [consentNeeded, setConsentNeeded] = useState<string | null>(null);
  const uid = message?.uid;
  useEffect(() => { setAsked(null); setBusy(false); setSummary(null); setPreview(null); setFound(null); setAdded([]); setAdding(null); setError(''); setConsentNeeded(null); }, [folder, uid]);
  // The answer to a question about another message is dropped.
  const now = useRef(message);
  now.current = message;
  if (!message || !organize || (!organize.ai_labels && !organize.ai_summary)) return { menu: null, panel: null };
  const base = `${folderPath(folder)}/messages/${message.uid}`;
  // The fallback model's provider, when it is a cloud one.
  const cloud = organize.labels_cloud ? organize.cloud_providers[organize.cloud_providers.length - 1] : null;
  const shownStill = () => now.current?.uid === message.uid && now.current?.uidvalidity === message.uidvalidity;

  async function run(action: Asked) {
    setAsked(action);
    setBusy(true);
    setError('');
    setConsentNeeded(null);
    try {
      const result = await api<{ summary?: string } & LabelPreview & Found>(`${base}/ai`, { method: 'POST', body: JSON.stringify({ action }) });
      if (!shownStill()) return;
      if (action === 'summary') setSummary(result.summary || '');
      else if (action === 'extract') setFound({ events: result.events ?? [], contact: result.contact ?? null });
      else setPreview(result);
    } catch (err) {
      if (!shownStill()) return;
      const text = (err as Error).message;
      if (err instanceof ApiError && err.status === 403 && text.startsWith('consent:')) setConsentNeeded(text.slice('consent:'.length));
      else setError(text);
    } finally {
      if (shownStill()) setBusy(false);
    }
  }

  async function addEvent(event: FoundEvent, index: number) {
    if (!message) return;
    // One event per click, however fast the clicks come.
    if (adding !== null) return;
    setAdding(index);
    try {
      await api('/api/events/own:default', { method: 'POST', body: JSON.stringify({
        summary: event.title, location: event.location ?? '',
        description: `From the message "${message.subject}" from ${message.from}.`,
        ...eventTimes(event), timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, repeat: 'none', attendees: [],
      }) });
      setAdded((list) => [...list, index]);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setAdding(null);
    }
  }

  const setLabel = (keyword: string, present: boolean) => api(base, { method: 'PATCH', body: JSON.stringify({ keywords: { [keyword]: present }, uidvalidity: message.uidvalidity }) });

  async function apply(keyword: string, present: boolean) {
    try {
      await setLabel(keyword, present);
    } catch (err) {
      setError((err as Error).message);
      return;
    }
    setPreview((p) => p && { ...p, labels: p.labels.map((l) => (l.keyword === keyword ? { ...l, applied: present } : l)) });
    onLabelsChanged();
  }

  async function addProposed() {
    if (!preview?.proposed) return;
    try {
      const made = await api<Label>('/api/organize/labels', { method: 'POST', body: JSON.stringify(preview.proposed) });
      await setLabel(made.keyword, true);
      setPreview({ ...preview, proposed: null, labels: [{ name: made.name, keyword: made.keyword, probability: 1, applied: true }, ...preview.labels] });
      onLabelsChanged();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const kept = message.kept_from_ai;
  const sends = kept ? 'Not for this draft: it is, or may be, to be encrypted, so nothing of it goes to an AI model.' : cloud ? `Sends this message's sender, subject and start of the body to ${providerName(cloud)}.` : 'Runs on this server.';
  const shown = preview ? preview.labels.filter((l) => l.probability >= 0.15).slice(0, 6) : [];

  const menu = (
    <Menu label="Assist" icon={<Sparkles size={16} />} right>
      {(close) => {
        const ask = (action: Asked) => { close(); run(action); };
        return (
          <>
            {organize.ai_summary && <button role="menuitem" disabled={busy || kept} onClick={() => ask('summary')}><FileText size={16} />Summarize</button>}
            {organize.ai_labels && <button role="menuitem" disabled={busy || kept} onClick={() => ask('labels')}><Tag size={16} />Suggest labels</button>}
            {organize.ai_summary && <button role="menuitem" disabled={busy || kept} onClick={() => ask('extract')}><Search size={16} />Find dates and contacts</button>}
            <p className="menu-note">{sends}</p>
          </>
        );
      }}
    </Menu>
  );

  const panel = asked && (
    <section className="insights" aria-label={titles[asked]} aria-busy={busy} role="status">
      <header><span><Sparkles size={14} />{titles[asked]}</span><IconButton label="Close" className="tiny" onClick={() => setAsked(null)}><X size={14} /></IconButton></header>
      {busy && <p className="muted">Reading the message…</p>}
      {consentNeeded && (
        <p>This uses {providerName(consentNeeded)}, which only receives your mail if you agree. <button className="link" onClick={onOpenSettings}>Review in Settings</button></p>
      )}
      {error && <p className="error">{error}</p>}
      {asked === 'summary' && summary !== null && <p>{summary || 'The model returned no summary.'}</p>}
      {asked === 'extract' && found && (found.events.length === 0 && !found.contact ? <p>No dates or contact details found.</p> : (
        <ul>
          {found.events.map((event, index) => (
            <li key={index}>
              <CalendarDays size={16} />
              <span><strong>{event.title}</strong><small className="muted">{describeEvent(event)}{event.location ? ` · ${event.location}` : ''}</small></span>
              {added.includes(index)
                ? <span className="small">Added to your calendar</span>
                : <button className="secondary small-button" disabled={adding !== null} onClick={() => addEvent(event, index)}>{adding === index ? 'Adding…' : 'Add to calendar'}</button>}
            </li>
          ))}
          {found.contact && (
            <li>
              <BookUser size={16} />
              <span><strong>{found.contact.name || found.contact.email || found.contact.phone}</strong>
                <small className="muted">{[found.contact.title, found.contact.organization, found.contact.email, found.contact.phone].filter(Boolean).join(' · ')}</small></span>
              <button className="secondary small-button" onClick={() => onSaveContact({
                name: found.contact!.name ?? undefined, email: isAddress(found.contact!.email ?? '') ? found.contact!.email! : senderContact(message.from).email || undefined,
                phone: found.contact!.phone ?? undefined, org: found.contact!.organization ?? undefined, title: found.contact!.title ?? undefined,
              })}>Save contact</button>
            </li>
          )}
        </ul>
      ))}
      {asked === 'labels' && preview && (
        <div className="guesses">
          {shown.length === 0 && !preview.proposed && <p>No label fits this message.</p>}
          {shown.map((guess) => (
            <button key={guess.name} className="guess" aria-pressed={guess.applied} disabled={!guess.keyword} onClick={() => guess.keyword && apply(guess.keyword, !guess.applied)} title={guess.applied ? 'Remove this label' : 'Add this label'}>
              <Tag size={12} />{guess.name}<small>{Math.round(guess.probability * 100)}%</small>
            </button>
          ))}
          {preview.proposed && <button className="guess" onClick={addProposed} title={preview.proposed.description}><Sparkles size={12} />New label: {preview.proposed.name}</button>}
        </div>
      )}
    </section>
  );
  return { menu, panel };
}
