// Everything once signed in: the apps and which is in front, the message
// being written, and what the views share. Mail itself is in mail/.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { folderPath, isPassing, isShownElsewhere } from './api';
import { ComposeHandle, ComposeSeed, ComposeWindow, Typed, Writing, draftSeed, forwardSeed, replySeed } from './compose';
import { useBusyTurn, useOffline } from './connection';
import type { ContactSeed } from './contacts';
import { useCrypto } from './crypto/hook';
import { Answer, Answered } from './mail/conversation';
import { ownAddresses } from './mail/sender';
import { useComposeKey } from './mail/shortcuts';
import { useMail } from './mail/state';
import { MailView } from './mail/view';
import { nav, useRoute } from './navigation';
import { Toast, useNotices } from './notices';
import { useMedia } from './prefs';
import { Rail } from './rail';
import { AwaySettings, FilterSettings, Vacation, vacationNote } from './rules';
import type { Section } from './routes';
import { SecuritySettings } from './security';
import { Api, ComposePrefs, Identity, MessageDetail, Organize, SendResult, formatFullDate } from './types';
import { SettingsPage } from './settings/page';
import { SharingSettings } from './sharing';
import { Guard, NotShown, Part, lazyPart, overlayOpen } from './ui';

const CalendarView = lazyPart(() => import('./calendar').then((m) => m.CalendarView));
const ContactsView = lazyPart(() => import('./contacts').then((m) => m.ContactsView));
const FilesView = lazyPart(() => import('./files').then((m) => m.FilesView));
const NotesView = lazyPart(() => import('./notes').then((m) => m.NotesView));
const TasksView = lazyPart(() => import('./tasks').then((m) => m.TasksView));
const EncryptionSettings = lazyPart(() => import('./crypto/settings').then((m) => m.EncryptionSettings));
const OrganizeSettings = lazyPart(() => import('./organize').then((m) => m.OrganizeSettings));
const WritingSettings = lazyPart(() => import('./settings/writing').then((m) => m.WritingSettings));
const SignatureSettings = lazyPart(() => import('./settings/writing').then((m) => m.SignatureSettings));
const ScheduledSettings = lazyPart(() => import('./settings/writing').then((m) => m.ScheduledSettings));

const viewTitles = { mail: 'Mail', calendar: 'Calendar', contacts: 'Contacts', tasks: 'Tasks', notes: 'Notes', files: 'Files', settings: 'Settings' };

/** What webmail knows of the user's settings; loaded again when the server is back after having been away. */
function useSettings(api: Api, offline: boolean, canSend: boolean) {
  // Known: forms that start from these wait for them.
  const [prefs, setPrefs] = useState<ComposePrefs | null>(null);
  const [identities, setIdentities] = useState<Identity[] | null>(null);
  const [vacation, setVacation] = useState<Vacation | null>(null);
  const [organize, setOrganize] = useState<Organize | null>(null);
  const loadCompose = useCallback(() => {
    if (!canSend) return;
    api<ComposePrefs>('/api/compose/settings').then(setPrefs).catch(() => undefined);
    api<Identity[]>('/api/identities').then(setIdentities).catch(() => undefined);
  }, [api, canSend]);
  const loadOrganize = useCallback(() => api<Organize>('/api/organize').then(setOrganize).catch((err) => { if (!isShownElsewhere(err) && !isPassing(err)) setOrganize(null); }), [api]);
  const turn = useBusyTurn();
  useEffect(() => {
    if (offline) return;
    loadCompose();
    loadOrganize();
    api<Vacation>('/api/vacation').then(setVacation).catch(() => undefined);
  }, [api, offline, loadCompose, loadOrganize, turn]);
  return { prefs, identities, vacation, setVacation, organize, loadCompose, loadOrganize };
}

export function Shell({ api, address, canSend, files, conversations: wanted, onLogout, resume, leaving }: {
  api: Api; address: string; canSend: boolean; files: boolean; /** Whether lists are to show conversations. */ conversations: boolean; onLogout: () => void;
  /** What was being written here when the session ended, to go on with. */
  resume?: Writing;
  /** Where to ask for that. */
  leaving: React.RefObject<(() => Writing | null) | null>;
}) {
  const route = useRoute();
  const offline = useOffline();
  const notices = useNotices();
  const { flash, tell, fail, dismiss } = notices;
  const [conversations, setConversations] = useState(wanted);
  const mail = useMail({ api, offline, conversations, notices });
  const [crypto, cryptoPrompt] = useCrypto(api, address);
  const { prefs, identities, vacation, setVacation, organize, loadCompose, loadOrganize } = useSettings(api, offline, canSend);
  const own = useMemo(() => ownAddresses(address, identities, mail.folders), [address, identities, mail.folders]);
  const names = useMemo(() => (identities ?? []).map((one) => one.name), [identities]);
  const phone = useMedia('(max-width: 860px)');
  const [contactSeed, setContactSeed] = useState<ContactSeed | null>(null);
  const inbox = mail.folders.find((f) => f.name === 'INBOX');
  const main = useRef<HTMLElement>(null);
  const toSettings = (section: Section) => nav().go({ view: 'settings', section });

  // No subjects or searches: titles end up in screen shares and window lists.
  const title = route.view === 'mail' ? (mail.current ? mail.nameOf(mail.current) : 'Mail') : viewTitles[route.view];
  const unread = route.view === 'mail' ? mail.current?.unread ?? 0 : 0;
  useEffect(() => { document.title = `${title}${unread ? ` (${unread})` : ''} - rMail`; }, [title, unread]);

  // -- Writing ---------------------------------------------------------------

  const [compose, setCompose] = useState<{ seed: ComposeSeed; id: number } | null>(resume ? { seed: resume.seed, id: 0 } : null);
  const [minimized, setMinimized] = useState(false);
  const writing = useRef<ComposeHandle>(null);
  /** What was typed in a window that then failed, and which one that was. */
  const kept = useRef<{ id: number; typed: Typed } | null>(resume ? { id: 0, typed: resume.typed } : null);
  // Taken back together with the window: another request that ends the session after that has nothing to say.
  useLayoutEffect(() => {
    leaving.current = () => (compose && writing.current ? { address, seed: compose.seed, typed: writing.current.typed() } : null);
    return () => { leaving.current = null; };
  }, [leaving, address, compose]);
  const composeCount = useRef(0);
  /** What had the focus before the window opened, to give it back. */
  const opener = useRef<Element | null>(null);

  /**
   * Open the compose window once its seed (which may fetch the original's
   * HTML) is ready. A message already being written goes to Drafts first.
   */
  async function startCompose(seed: ComposeSeed | Promise<ComposeSeed>) {
    const active = document.activeElement;
    try {
      const ready = await seed;
      // Asked for twice: what is typed in the window by now is newer.
      if (ready.draft_uid !== undefined && ready.draft_folder && alreadyWriting(ready.draft_folder, ready.draft_uid)) return;
      const before = writing.current;
      if (before) {
        // Shown again either way: what keeps it from being put away is said in it.
        const put = await before.putAway();
        if (put === 'stuck') { setMinimized(false); return; }
        if (put === 'saved') { flash('The message you were writing is in Drafts'); mail.mailWritten(); }
      }
      setMinimized(false);
      if (!active?.closest('.compose, .compose-bar')) opener.current = active;
      setCompose({ seed: ready, id: (composeCount.current += 1) });
    } catch (err) {
      fail(err);
    }
  }

  /** Bring the window forward if that draft is what is being written in it: what is in the folder is older. */
  function alreadyWriting(draftFolder: string, uid: number): boolean {
    if (!writing.current?.writes(draftFolder, uid)) return false;
    setMinimized(false);
    writing.current.focus();
    return true;
  }

  /** To the message or the list, or to the page of another view. */
  function takeFocus() {
    if (overlayOpen()) return;
    if (nav().route.view === 'mail') mail.takeFocus();
    else main.current?.focus();
  }

  // The window is gone: the focus returns to where it came from, if that is still there.
  useEffect(() => {
    const from = opener.current;
    if (compose || !from) return;
    opener.current = null;
    if (document.activeElement && document.activeElement !== document.body) return;
    if (from !== document.body && from instanceof HTMLElement && from.getClientRects().length && getComputedStyle(from).visibility === 'visible') from.focus();
    else takeFocus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [compose]);

  async function openDraft(draftFolder: string, uid: number) {
    if (alreadyWriting(draftFolder, uid)) return;
    try {
      const detail = await api<MessageDetail>(`${folderPath(draftFolder)}/messages/${uid}`);
      await startCompose(draftSeed(api, detail, draftFolder, crypto));
    } catch (err) {
      fail(err, 'The draft could not be opened');
    }
    mail.mailWritten();
  }

  /** After sending: offer to undo a message that waits (undo send, or send later). */
  function sent(result?: SendResult, replaced?: number, problem?: string) {
    if (!result?.draft_left) mail.draftGone(replaced);
    mail.mailWritten();
    const scheduled = result?.scheduled;
    if (!scheduled) {
      if (problem) tell(problem);
      return;
    }
    const undo = async () => {
      dismiss();
      try {
        const draft = await api<{ folder: string; uid: number }>(`/api/scheduled/${scheduled.id}/cancel`, { method: 'POST' });
        await openDraft(draft.folder, draft.uid);
      } catch (err) {
        fail(err, 'Sending could not be undone', undo);
      }
    };
    const wait = scheduled.send_at - Date.now() / 1000;
    if (problem) tell(problem, { label: 'Undo', run: undo });
    else if (wait <= 120) flash('Sending…', { label: 'Undo', run: undo }, Math.max(3, Math.ceil(wait)));
    else flash(`Scheduled for ${formatFullDate(scheduled.send_at)}`, { label: 'Undo', run: undo }, 8);
  }

  function answer(kind: Answer, { detail: selected, remote: remoteLoaded }: Answered) {
    startCompose(kind === 'forward' ? forwardSeed(api, selected, selected.folder, remoteLoaded) : replySeed(api, selected, selected.folder, address, kind === 'all', crypto, remoteLoaded));
  }

  /** Lists of conversations or of messages: kept with the account, and at once. */
  async function chooseConversations(shown: boolean) {
    setConversations(shown);
    try {
      await api('/api/conversations', { method: 'PUT', body: JSON.stringify({ shown }) });
    } catch (err) {
      setConversations(!shown);
      fail(err, 'The setting was not saved');
    }
  }

  async function signOut() {
    if ((await writing.current?.putAway()) === 'stuck') { setMinimized(false); return; }
    if (await nav().mayLeave()) onLogout();
  }

  const write = canSend ? () => { startCompose({}); } : undefined;
  useComposeKey(compose !== null && !minimized, write);

  const waiting = <p className="muted pane-status">Loading…</p>;
  const page = () => {
    switch (route.view) {
      case 'calendar': return <CalendarView api={api} mode={route.mode} date={route.date} flash={flash} />;
      case 'tasks': return <TasksView api={api} flash={flash} />;
      case 'notes': return <NotesView api={api} id={route.note} flash={flash} />;
      case 'files': return files ? <FilesView address={address} path={route.path} /> : <p className="muted pane-status">Files are not available for this account.</p>;
      case 'contacts': return (
        <ContactsView api={api} seed={contactSeed} onSeedUsed={() => setContactSeed(null)} selected={route.contact}
          onWrite={canSend ? (to, name) => startCompose({ to: name ? `${name} <${to}>` : to }) : undefined} />
      );
      case 'settings': return (
        <SettingsPage section={route.section} canSend={canSend} files={files} conversations={conversations} onConversations={chooseConversations} sections={{
          writing: prefs ? <WritingSettings api={api} prefs={prefs} onSaved={loadCompose} /> : waiting,
          signatures: prefs && identities ? <SignatureSettings api={api} prefs={prefs} identities={identities} onSaved={loadCompose} /> : waiting,
          scheduled: <ScheduledSettings api={api} onOpenDraft={openDraft} />,
          organize: <OrganizeSettings api={api} onSaved={() => { mail.refresh(); loadOrganize(); }} />,
          filters: <FilterSettings api={api} folders={mail.folders} labels={organize?.labels ?? []} />,
          away: vacation ? <AwaySettings api={api} initial={vacation} onSaved={setVacation} /> : waiting,
          sharing: <SharingSettings api={api} />,
          security: <SecuritySettings api={api} address={address} />,
          encryption: <EncryptionSettings crypto={crypto} />,
        }} />
      );
      default: return null;
    }
  };

  return (
    <div className={`shell ${route.view === 'mail' && mail.open ? 'reading' : ''}`}>
      <button className="skip primary" onClick={() => main.current?.focus()}>Skip to content</button>
      <Rail view={route.view} mail={mail.place} unread={inbox?.unread ?? 0} files={files} address={address} onSignOut={signOut} onCompose={write} />
      <main ref={main} tabIndex={-1}>
        <MailView api={api} mail={mail} address={address} own={own} names={names} canSend={canSend} offline={offline} hidden={route.view !== 'mail'} composing={compose !== null && !minimized}
          crypto={crypto} organize={organize} awayNote={vacationNote(vacation)} onAway={() => toSettings('away')} onAssistSettings={() => toSettings('organize')}
          onCompose={write} onAnswer={answer}
          onEditDraft={(draft) => { if (!alreadyWriting(draft.folder, draft.uid)) startCompose(draftSeed(api, draft, draft.folder, crypto)); }}
          onSaveContact={(seed) => { setContactSeed(seed); nav().go({ view: 'contacts' }); }} />
        {route.view !== 'mail' && <Part key={route.view} title={viewTitles[route.view]}>{page()}</Part>}
      </main>
      {compose && (
        <Guard key={compose.id} onFail={() => { if (writing.current) kept.current = { id: compose.id, typed: writing.current.typed() }; }} fallback={(again) => (
          <section className="compose" role="dialog" aria-label="Message">
            <NotShown what="This message"><button className="secondary" onClick={again}>Try again</button><button className="secondary" onClick={() => { setCompose(null); mail.mailWritten(); }}>Close</button></NotShown>
            <p className="muted small">What you wrote is kept for “Try again”. If you close this, only what was saved before is in Drafts.</p>
          </section>
        )}>{() => <ComposeWindow
          handle={writing}
          api={api}
          from={address}
          seed={compose.seed}
          typed={kept.current?.id === compose.id ? kept.current.typed : undefined}
          prefs={prefs ?? { format: 'html', language: '', undo_seconds: 10, ai_suggestions: false }}
          identities={identities}
          minimized={minimized}
          full={phone}
          onMinimize={setMinimized}
          onClose={(note) => { setCompose((now) => (now?.id === compose.id ? null : now)); if (note) { flash(note); mail.mailWritten(); } }}
          onSent={sent}
          crypto={crypto}
        />}</Guard>
      )}
      {cryptoPrompt}
      <Toast {...notices} onFocusLost={takeFocus} />
    </div>
  );
}
