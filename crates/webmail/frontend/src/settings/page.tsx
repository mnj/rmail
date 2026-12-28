// The settings page: its sections with a search field, and the chosen one.
// On a phone, first the list and then the section.
import React, { useEffect, useRef, useState } from 'react';
import {
  CalendarClock, ChevronLeft, Filter, FolderTree, Keyboard, Lock, PenLine, Plane, Search, Settings, Share2, ShieldCheck, Signature,
} from 'lucide-react';
import { ShortcutList } from '../mail/view';
import { nav } from '../navigation';
import { setDensity, setTheme, useMedia, usePrefs } from '../prefs';
import { Section as SectionName, formatRoute } from '../routes';
import { Choice, Part, plainClick } from '../ui';
import { findSettings, sectionsFor } from './catalog';
import { Section, Setting } from './section';

const icons: Record<SectionName, typeof Settings> = {
  general: Settings, writing: PenLine, signatures: Signature, scheduled: CalendarClock, organize: FolderTree, filters: Filter,
  away: Plane, sharing: Share2, security: ShieldCheck, encryption: Lock, shortcuts: Keyboard,
};

function GeneralSettings({ conversations, onConversations }: { conversations: boolean; onConversations: (shown: boolean) => void }) {
  const { theme, density } = usePrefs();
  return (
    <Section title="General" intro="How webmail looks. The theme and the density are for this browser, the rest goes with your account.">
      <div>
        <Setting title="Theme" note="“System” follows your device, light by day and dark by night if that is how it is set.">
          <Choice label="Theme" value={theme} onChange={setTheme} options={[['system', 'System'], ['light', 'Light'], ['dark', 'Dark']]} />
        </Setting>
        <Setting title="Density of the message list" note="Compact fits about half as many messages again on the screen.">
          <Choice label="Density of the message list" value={density} onChange={setDensity} options={[['comfortable', 'Comfortable'], ['compact', 'Compact']]} />
        </Setting>
        <Setting title="Group messages into conversations" note="A message and the answers to it are one line in the list, and open together. Searches always show single messages.">
          <Choice label="Group messages into conversations" value={conversations ? 'on' : 'off'} onChange={(value) => onConversations(value === 'on')} options={[['on', 'On'], ['off', 'Off']]} />
        </Setting>
      </div>
    </Section>
  );
}

export function SettingsPage({ section, canSend, files, conversations, onConversations, sections }: {
  section?: SectionName; canSend: boolean; files: boolean; conversations: boolean; onConversations: (shown: boolean) => void;
  /** The ones that need more than this page has. */
  sections: Record<Exclude<SectionName, 'general' | 'shortcuts'>, React.ReactNode>;
}) {
  const [query, setQuery] = useState('');
  const narrow = useMedia('(max-width: 860px)');
  const available = sectionsFor({ canSend, files });
  const hits = findSettings(available, query);
  // Next to the list there is always one open.
  const shown = available.find((one) => one.section === section) ?? (narrow ? undefined : available[0]);
  const go = (to: SectionName) => nav().go({ view: 'settings', section: to });
  const detail = useRef<HTMLDivElement>(null);

  // On a phone the list makes way for the section: the focus goes along.
  const name = shown?.section;
  useEffect(() => {
    detail.current?.scrollTo(0, 0);
    if (narrow && section) detail.current?.querySelector('h2')?.focus({ preventScroll: true });
  }, [name]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <section className="page" aria-label="Settings">
      <header className="page-bar">
        {narrow && shown
          ? <button className="quiet" onClick={() => nav().go({ view: 'settings' }, { replace: true })}><ChevronLeft size={18} />Settings</button>
          : <h1>Settings</h1>}
      </header>
      <div className={`split settings-split ${shown ? 'detail' : ''}`}>
        <nav className="split-list settings-list" aria-label="Settings">
          <form className="split-tools" role="search" onSubmit={(event) => { event.preventDefault(); if (hits[0]) go(hits[0].info.section); }}>
            <label className="search-field"><Search size={16} /><input type="search" aria-label="Search settings" placeholder="Search settings" value={query} onChange={(e) => setQuery(e.target.value)} /></label>
          </form>
          <ul role="list">
            {hits.map(({ info, settings }) => {
              const Icon = icons[info.section];
              return (
                <li key={info.section}>
                  <a className="split-item" href={formatRoute({ view: 'settings', section: info.section })} aria-current={name === info.section ? 'page' : undefined}
                    onClick={(event) => { if (plainClick(event)) { event.preventDefault(); go(info.section); } }}>
                    <Icon size={16} />
                    <span>{info.title}{settings.length > 0 && <small>{settings.join(', ')}</small>}</span>
                  </a>
                </li>
              );
            })}
          </ul>
          <p className="sr-only" role="status">{query && `${hits.length} section${hits.length === 1 ? '' : 's'} found`}</p>
          {hits.length === 0 && <p className="muted">No settings match.</p>}
        </nav>
        <div className="split-detail" ref={detail}>
          {shown && (
            <Part key={shown.section} title={shown.title}>
              {shown.section === 'general' ? <GeneralSettings conversations={conversations} onConversations={onConversations} />
                : shown.section === 'shortcuts' ? <Section title="Keyboard shortcuts" intro="They work while nothing is being typed, and all but the one for a new message in your mail."><ShortcutList canSend={canSend} /></Section>
                : sections[shown.section]}
            </Part>
          )}
        </div>
      </div>
    </section>
  );
}
