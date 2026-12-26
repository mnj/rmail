import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Activity, Bell, DatabaseBackup, FolderTree, Gauge, Globe, History, ListChecks, LockKeyhole, LogOut, Menu, Monitor, Moon, Network, ScrollText, Send, Server, SlidersHorizontal, Sun, Users, X } from 'lucide-react';
import { Alerts, api, ApiError, DnsChecks, errorMessage, failingRequired, onUnauthorized, QueueSummary, Service, Session, SettingsView, SetupGuide, stoppedServices } from './api';
import { confirmLeave, FeedbackProvider, Field, ignoreHeldEnter, openPath, Resource, useResource } from './ui';
import { OverviewPage } from './pages/Overview';
import { AccountsPage } from './pages/Accounts';
import { RoutingPage } from './pages/Routing';
import { DomainsPage } from './pages/Domains';
import { DeliveryPage } from './pages/Delivery';
import { MessagesPage } from './pages/Messages';
import { SettingsPage } from './pages/Settings';
import { CertificatesPage } from './pages/Certificates';
import { AlertsPage } from './pages/Alerts';
import { BackupsPage } from './pages/Backups';
import { ActivityPage } from './pages/Activity';
import { OrganizationPage } from './pages/Organization';
import { ObservabilityPage } from './pages/Observability';
import { SetupGuidePage } from './pages/SetupGuide';
import { AdminCredentialsForm, SystemPage } from './pages/System';
import '../../../../design/tokens.css';
import './style.css';

export type Page = 'overview' | 'setup' | 'accounts' | 'routing' | 'domains' | 'delivery' | 'messages' | 'organization' | 'settings' | 'certificates' | 'alerts' | 'backups' | 'activity' | 'observability' | 'system';

const pageMeta: Record<Page, { path: string; label: string; description: string; icon: React.ElementType }> = {
  overview: { path: '/', label: 'Overview', description: 'Health, storage and delivery at a glance.', icon: Gauge },
  setup: { path: '/setup', label: 'Set up', description: 'From a new installation to a safe server that sends and receives, one step at a time.', icon: ListChecks },
  accounts: { path: '/accounts', label: 'Mailboxes', description: 'Create mailboxes, reset passwords and manage quotas.', icon: Users },
  routing: { path: '/routing', label: 'Routing', description: 'Aliases, catchalls and outbound delivery routes.', icon: Network },
  domains: { path: '/domains', label: 'Domains & DNS', description: 'DKIM signing keys and the DNS records to publish for each domain.', icon: Globe },
  delivery: { path: '/delivery', label: 'Delivery', description: 'Inspect and recover the outbound queue.', icon: Send },
  messages: { path: '/messages', label: 'Messages', description: 'Find out what happened to a message.', icon: History },
  organization: { path: '/organization', label: 'Organization', description: 'Choose, download and test the local or hosted models that suggest folders for new mail.', icon: FolderTree },
  settings: { path: '/settings', label: 'Settings', description: 'Listeners, TLS, authentication, limits and filtering. Stored in the database.', icon: SlidersHorizontal },
  certificates: { path: '/certificates', label: 'Certificates', description: 'Automatic certificates from Let\'s Encrypt or another ACME CA, renewed and reloaded without restarts.', icon: LockKeyhole },
  alerts: { path: '/alerts', label: 'Alerts', description: 'What needs your attention now, and who is told when something breaks.', icon: Bell },
  backups: { path: '/backups', label: 'Backups', description: 'When everything was last copied, a backup now, and one mailbox back out of it.', icon: DatabaseBackup },
  activity: { path: '/activity', label: 'Activity', description: 'Who changed what on this server, and who signed in to change it.', icon: ScrollText },
  observability: { path: '/observability', label: 'Logs & metrics', description: 'Daemon logs and Prometheus telemetry.', icon: Activity },
  system: { path: '/system', label: 'System', description: 'Dependency readiness, running services and the admin account.', icon: Server },
};

const navGroups: { label: string; pages: Page[] }[] = [
  { label: 'Workspace', pages: ['overview', 'setup'] },
  { label: 'Mail', pages: ['accounts', 'routing', 'domains', 'delivery', 'messages', 'organization'] },
  { label: 'Server', pages: ['settings', 'certificates', 'alerts', 'backups', 'activity', 'observability', 'system'] },
];

function pageFromPath(path: string): Page {
  return (Object.entries(pageMeta).find(([, value]) => value.path === path)?.[0] as Page | undefined) || 'overview';
}

// ---------------------------------------------------------------------------
// Theme: follows the OS unless the viewer picks one; the choice is per browser.

type Theme = 'system' | 'light' | 'dark';
const themeKey = 'rmail-admin-theme';

function storedTheme(): Theme {
  try {
    const value = localStorage.getItem(themeKey);
    return value === 'light' || value === 'dark' ? value : 'system';
  } catch {
    return 'system';
  }
}

const prefersDark = window.matchMedia('(prefers-color-scheme: dark)');

/** The style sheets only know light and dark, so that no colour is written down twice. */
function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme === 'system' ? (prefersDark.matches ? 'dark' : 'light') : theme;
}

let theme = storedTheme();
prefersDark.addEventListener('change', () => applyTheme(theme));
applyTheme(theme);

function ThemeSwitch() {
  const [chosen, setChosen] = useState<Theme>(theme);
  const choose = (next: Theme) => {
    theme = next;
    setChosen(next);
    applyTheme(next);
    try {
      if (next === 'system') localStorage.removeItem(themeKey);
      else localStorage.setItem(themeKey, next);
    } catch {
      // storage unavailable: the choice lasts for this page load
    }
  };
  const options: { id: Theme; label: string; icon: React.ElementType }[] = [
    { id: 'light', label: 'Light theme', icon: Sun },
    { id: 'system', label: 'Match system theme', icon: Monitor },
    { id: 'dark', label: 'Dark theme', icon: Moon },
  ];
  return (
    <div className="themeSwitch" role="group" aria-label="Theme">
      {options.map(({ id, label, icon: Icon }) => (
        <button key={id} type="button" aria-pressed={chosen === id} aria-label={label} title={label} onClick={() => choose(id)}><Icon size={15} /></button>
      ))}
    </div>
  );
}

/** Counts shown next to sidebar entries so problems are visible from any page. */
function useNavBadges(guide: Resource<SetupGuide>): Partial<Record<Page, { count: number; tone: 'warn' | 'error'; label: string }>> {
  const queue = useResource(() => api<QueueSummary>('/api/queue/summary'), [], 60000, 'queue');
  const settings = useResource(() => api<SettingsView>('/api/settings'), [], 60000, 'settings');
  // This asks other servers. A server that is still being set up only does so
  // when the guide is told to, and not knowing is no reason to.
  const mayAsk = !guide.error && guide.data?.offered === false;
  const dns = useResource(() => (mayAsk ? api<DnsChecks>('/api/dns-checks') : Promise.resolve(null)), [mayAsk], 300000, 'dns-checks');
  const services = useResource(() => api<Service[]>('/api/services'), [], 60000, 'services');
  const alerts = useResource(() => api<Alerts>('/api/alerts'), [], 60000, 'alerts');
  const badges: ReturnType<typeof useNavBadges> = {};
  const open = alerts.data?.open || [];
  if (open.length) badges.alerts = { count: open.length, tone: open.some((alert) => alert.level === 'problem') ? 'error' : 'warn', label: `${open.length} open alert${open.length === 1 ? '' : 's'}` };
  const stopped = stoppedServices(services.data || []);
  if (stopped.length) badges.system = { count: stopped.length, tone: stopped.some((service) => service.importance === 'required') ? 'error' : 'warn', label: `${stopped.length} service${stopped.length === 1 ? '' : 's'} not running` };
  if (queue.data?.failed) badges.delivery = { count: queue.data.failed, tone: 'error', label: `${queue.data.failed} failed` };
  const view = settings.data;
  const restarts = view ? view.services.filter((service) => service.restart_required).length : 0;
  if (restarts) badges.settings = { count: restarts, tone: 'warn', label: `${restarts} service${restarts === 1 ? '' : 's'} need a restart` };
  const failing = (dns.data?.domains || []).reduce((count, domain) => count + failingRequired(domain.records).length, 0);
  const steps = guide.data?.offered ? guide.data.steps.filter((step) => step.state !== 'done' && step.state !== 'skipped').length : 0;
  if (steps) badges.setup = { count: steps, tone: 'warn', label: `${steps} step${steps === 1 ? '' : 's'} left` };
  if (failing) badges.domains = { count: failing, tone: 'error', label: `${failing} required DNS record${failing === 1 ? '' : 's'} missing or wrong` };
  return badges;
}

function AuthScreen({ children, title, subtitle }: { children: React.ReactNode; title: string; subtitle: string }) {
  return (
    <main className="authShell">
      <div className="authCard">
        <div className="brand"><div className="logo">rM</div><div><strong>rMail</strong><span>Admin console</span></div></div>
        <h1>{title}</h1>
        <p>{subtitle}</p>
        {children}
      </div>
    </main>
  );
}

function LoginScreen({ onLogin }: { onLogin: (session: Session) => void }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  // Null until the server asks for a two-factor code.
  const [code, setCode] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      await api('/api/login', 'POST', { username, password, code: code ?? undefined });
      onLogin(await api<Session>('/api/session'));
    } catch (err) {
      if (err instanceof ApiError && err.twoFactor) {
        // The password was right; the first time round this is no error.
        if (code !== null) setError(errorMessage(err));
        setCode('');
      } else {
        setError(errorMessage(err));
        setPassword('');
        setCode(null);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthScreen title="Sign in" subtitle="Use the admin account for this server.">
      <form className="formStack" onSubmit={submit}>
        <Field label="Username"><input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" required /></Field>
        <Field label="Password"><input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" autoFocus required /></Field>
        {code !== null && (
          <Field label="Code" hint="From your authenticator app, or a recovery code.">
            <input value={code} onChange={(event) => setCode(event.target.value)} autoComplete="one-time-code" autoCapitalize="none" spellCheck={false} autoFocus required />
          </Field>
        )}
        {error && <div className="banner">{error}</div>}
        <button className="button primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </AuthScreen>
  );
}

function SetupScreen({ session, onDone }: { session: Session; onDone: (session: Session) => void }) {
  return (
    <AuthScreen title="Create the admin account" subtitle="No admin account exists yet. The setup code shows that you run this server.">
      <AdminCredentialsForm setup session={session} onChanged={(user) => onDone({ ...session, user, authenticated: true, setup_required: false })} />
    </AuthScreen>
  );
}

/** `fresh`: the admin account was made just now, so the guide is where to go on. */
function Console({ session, setSession, fresh }: { session: Session; setSession: (session: Session | null) => void; fresh: boolean }) {
  const [page, setPage] = useState<Page>(() => {
    if (fresh) window.history.replaceState({}, '', pageMeta.setup.path);
    return pageFromPath(window.location.pathname);
  });
  const [mobileNav, setMobileNav] = useState(false);

  // Often enough to see what somebody else did, or that a message came in.
  const guide = useResource(() => api<SetupGuide>('/api/setup-guide'), [], page === 'setup' ? 10000 : 300000, 'setup-guide');
  const badges = useNavBadges(guide);
  const pageRef = React.useRef(page);
  const menuButton = React.useRef<HTMLButtonElement>(null);
  const closeButton = React.useRef<HTMLButtonElement>(null);
  pageRef.current = page;

  useEffect(() => {
    const onPopState = async () => {
      const next = pageFromPath(window.location.pathname);
      if (next === pageRef.current) return;
      // The URL already changed; put it back unless the page agrees to leave.
      if (!await confirmLeave()) {
        window.history.pushState({}, '', pageMeta[pageRef.current].path);
        return;
      }
      setPage(next);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    document.title = `${pageMeta[page].label} · rMail Admin`;
  }, [page]);

  // The menu cannot hold the focus while it is closed, so it hands it back.
  useEffect(() => {
    if (!mobileNav) return;
    closeButton.current?.focus();
    return () => menuButton.current?.focus();
  }, [mobileNav]);

  /** `query` tells the page what to show first, and stays in its address. */
  const navigate = useCallback(async (next: Page, query?: Record<string, string>) => {
    setMobileNav(false);
    if (next === pageRef.current) {
      // Back to the start of a page that keeps its state in the address.
      if ((next === 'messages' || next === 'activity') && window.location.search) openPath(pageMeta[next].path);
      return;
    }
    if (!await confirmLeave()) return;
    window.history.pushState({}, '', pageMeta[next].path + (query ? `?${new URLSearchParams(query)}` : ''));
    setPage(next);
    setMobileNav(false);
    window.scrollTo({ top: 0 });
  }, []);

  async function logout() {
    if (!await confirmLeave()) return;
    await api('/api/logout', 'POST').catch(() => undefined);
    setSession(null);
  }

  const meta = pageMeta[page];
  return (
    <main className="shell">
      {mobileNav && <button className="navScrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
      <aside className={`sidebar ${mobileNav ? 'open' : ''}`}>
        <div className="brand"><div className="logo">rM</div><div><strong>rMail</strong><span>Admin console</span></div></div>
        <button className="closeNav" ref={closeButton} onClick={() => setMobileNav(false)} aria-label="Close navigation"><X size={20} /></button>
        <nav>
          {navGroups.map((group) => (
            <div className="navGroup" key={group.label}>
              <div className="navLabel">{group.label}</div>
              {group.pages.map((key) => {
                const item = pageMeta[key];
                const Icon = item.icon;
                const badge = badges[key];
                return (
                  <a key={key} href={item.path} className={page === key ? 'active' : ''} aria-current={page === key ? 'page' : undefined} onClick={(event) => { event.preventDefault(); navigate(key); }}>
                    <Icon size={18} /><span>{item.label}</span>
                    {badge ? <span className={`navBadge ${badge.tone}`} title={badge.label}>{badge.count}<span className="visuallyHidden">: {badge.label}</span></span> : <span />}
                  </a>
                );
              })}
            </div>
          ))}
        </nav>
        <div className="sidebarFoot">
          <ThemeSwitch />
          <div className="account">
            <div><strong>{session.user}</strong><span>Administrator</span></div>
            {session.user && <button className="iconButton ghost" aria-label="Sign out" title="Sign out" onClick={logout}><LogOut size={16} /></button>}
          </div>
        </div>
      </aside>
      <section className="content">
        <header className="topbar">
          <button className="menuButton" ref={menuButton} onClick={() => setMobileNav(true)} aria-label="Open navigation"><Menu size={20} /></button>
          <div className="pageTitle"><h1>{meta.label}</h1><p>{meta.description}</p></div>
        </header>
        {page === 'overview' && <OverviewPage navigate={navigate} guide={guide.data} />}
        {page === 'setup' && <SetupGuidePage guide={guide} navigate={navigate} />}
        {page === 'accounts' && <AccountsPage />}
        {page === 'routing' && <RoutingPage />}
        {page === 'domains' && <DomainsPage />}
        {page === 'delivery' && <DeliveryPage />}
        {page === 'messages' && <MessagesPage />}
        {page === 'organization' && <OrganizationPage />}
        {page === 'settings' && <SettingsPage />}
        {page === 'certificates' && <CertificatesPage />}
        {page === 'alerts' && <AlertsPage />}
        {page === 'backups' && <BackupsPage />}
        {page === 'activity' && <ActivityPage />}
        {page === 'observability' && <ObservabilityPage />}
        {page === 'system' && <SystemPage session={session} onSessionChange={setSession} />}
      </section>
    </main>
  );
}

function App() {
  const [session, setSession] = useState<Session | null | undefined>(undefined);
  const [error, setError] = useState('');
  const [fresh, setFresh] = useState(false);

  const loadSession = useCallback(() => {
    api<Session>('/api/session').then(setSession).catch((err) => setError(errorMessage(err)));
  }, []);

  useEffect(() => {
    loadSession();
    onUnauthorized(() => setSession((current) => (current ? { ...current, authenticated: false, user: null } : current)));
  }, [loadSession]);

  if (error) return <AuthScreen title="Admin console unavailable" subtitle={error}><button className="button" onClick={() => { setError(''); loadSession(); }}>Retry</button></AuthScreen>;
  if (session === undefined) return <div className="bootSplash">Loading…</div>;
  if (session === null || (!session.authenticated && !session.setup_required)) return <LoginScreen onLogin={setSession} />;
  if (session.setup_required) return <SetupScreen session={session} onDone={(next) => { setFresh(true); setSession(next); }} />;
  return <Console fresh={fresh} session={session} setSession={(next) => (next ? setSession(next) : setSession({ ...session, authenticated: false, user: null }))} />;
}

document.addEventListener('keydown', ignoreHeldEnter, true);
/*! rMail contains libraries by others: their notices are in /third-party-notices.txt */
createRoot(document.getElementById('root')!).render(<FeedbackProvider><App /></FeedbackProvider>);
