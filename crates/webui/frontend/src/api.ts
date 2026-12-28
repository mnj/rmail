import type { Page } from './main';
// Thin fetch wrapper for the admin API.
//
// Every request carries X-Rmail-Admin: the server rejects state-changing
// requests without it (CSRF protection) and omits the Basic-auth challenge
// for requests that have it, so the browser never shows its native dialog.

export class ApiError extends Error {
  constructor(message: string, public status: number, public twoFactor = false) {
    super(message);
  }
}

let unauthorizedHandler: () => void = () => undefined;

export function onUnauthorized(handler: () => void) {
  unauthorizedHandler = handler;
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

async function send(url: string, method: Method, body?: unknown): Promise<Response> {
  const headers: Record<string, string> = { 'X-Rmail-Admin': '1' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(url, {
    method,
    credentials: 'same-origin',
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    const text = await res.text();
    let message = text || `${res.status} ${res.statusText}`;
    let twoFactor = false;
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed.error === 'string') message = parsed.error;
      twoFactor = parsed?.two_factor === true;
    } catch {
      // plain-text error body
    }
    if (res.status === 401 && !url.startsWith('/api/login') && !url.startsWith('/api/session')) unauthorizedHandler();
    throw new ApiError(message, res.status, twoFactor);
  }
  return res;
}

export async function api<T>(url: string, method: Method = 'GET', body?: unknown): Promise<T> {
  const res = await send(url, method, body);
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export async function apiText(url: string): Promise<string> {
  return (await send(url, 'GET')).text();
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

// ---------------------------------------------------------------------------
// Types returned by the server

export type PasswordPolicy = {
  min_length: number;
  max_length: number;
  require_lowercase: boolean;
  require_uppercase: boolean;
  require_digit: boolean;
  require_symbol: boolean;
  forbid_username: boolean;
};
export type Session = { authenticated: boolean; user: string | null; setup_required: boolean; password_policy?: PasswordPolicy };
export type AppPassword = { id: number; name: string; created_at: number; last_used_at: number | null };
export type AdminTwoFactor = { enabled: boolean; since: number | null; recovery_left: number; app_passwords: AppPassword[] };
export type Stats = { mailboxes: number; total_messages: number; delivered_count: number; outbound_pending: number };
export type Account = { address: string; auth: string; folders: number; messages: number; unseen: number; used_bytes: number; quota_bytes: number | null; two_factor: boolean; app_passwords: number; resource: 'room' | 'equipment' | null; approver: string | null; legal_hold: boolean };
export type RetentionPolicy = { domains: { domain: string; trash_days: number | null; junk_days: number | null; max_age_days: number | null }[] };
export type TwoFactorPolicy = { domains: { domain: string; required: boolean }[] };
export type JournalPolicy = { domains: { domain: string; archive: string | null }[] };
export type DirectoryPolicy = { domains: { domain: string; enabled: boolean; freebusy_shared: boolean }[] };
/** A folder one account shares with another (IMAP ACL); rights are RFC 4314 letters. */
export type FolderShare = { owner: string; folder: string; mailbox_id: string; grantee: string; rights: string };
export type DavShare = { owner: string; kind: 'calendar' | 'addressbook'; name: string; collection_id: number; grantee: string; access: 'read' | 'read-write' };
export type QueueSummary = { queued: number; inflight: number; sent: number; failed: number };
export type Overview = {
  accounts: number;
  folders: number;
  total_messages: number;
  unseen_messages: number;
  aliases: number;
  catchalls: number;
  domains: { domain: string; accounts: number; messages: number; unseen: number }[];
  top_mailboxes: { address: string; messages: number; unseen: number; folders: number }[];
  queue: QueueSummary;
  used_bytes: number;
  /** How many mailboxes are nearly full; the setup check names them. */
  near_quota: number;
};
/** A relay refuses the route's stored credentials; its mail waits in the queue. */
export type RelayAuthFailure = { error: string; since: number };
export type QueueControl = { attempts?: number; priority?: number; next_try?: number | null; last_error?: string | null; tracking_id?: string };
/** One spooled message; `name` identifies it in an action, `problem` is the last error in plain words, `gives_up_at` when a waiting one is returned to its sender. */
export type QueueItem = { name: string; sender: string | null; recipient: string | null; subject: string | null; size: number; queued_at: number | null; control: QueueControl | null; problem: string | null; gives_up_at: number | null };
/** `total` ignores the filter; `next` goes into `before` for the page after this one. */
export type QueuePage = { entries: QueueItem[]; total: number; next: string | null };
export type QueueSelection = {
  names: string[];
  /** How many could not be opened, so may match without being named. */
  unreadable: number;
  /** Pass as `before` for the older ones; null when all have been looked at. */
  next: string | null;
};
export type QueueOutcome = { affected: number; skipped: { name: string; reason: string }[] };
export type Spool = 'queue' | 'inflight' | 'failed' | 'sent';
export type DmarcRow = { domain: string; events: number };
export type FeedbackReport = {
  id: number;
  received_at: number;
  recipient: string;
  reporter: string | null;
  feedback_type: string;
  user_agent: string | null;
  incidents: number;
  source_ip: string | null;
  arrival_date: string | null;
  original_mail_from: string | null;
  original_rcpt_to: string | null;
  reported_domain: string | null;
  auth_failure: string | null;
  original_from: string | null;
  original_subject: string | null;
  original_message_id: string | null;
  account: string | null;
  domain: string | null;
  attributed_by: string | null;
  authenticated: boolean;
};
export type FeedbackSender = { sender: string; complaints: number; unverified: number; last_received_at: number };
export type FeedbackOverview = { addresses: string[]; threshold: number; days: number; senders: FeedbackSender[]; reports: FeedbackReport[] };
export type DnsRecord = { name: string; type: string; value: string; purpose: string };
export type DkimKey = { domain: string; selector: string; algorithm: 'rsa' | 'ed25519'; arc: boolean; created_at: number; dns_record: string };
export type MailEndpoint = { port: number; security: 'tls' | 'starttls' };
/** What a mail app connects to. */
export type MailClients = { hostname: string; imap: MailEndpoint | null; smtp: MailEndpoint | null; jmap_port: number };
export type Discovery = { hostname: string; clients: MailClients; domains: { domain: string; records: DnsRecord[]; dkim: DkimKey[] }[] };
export type DnsStatus = 'ok' | 'improve' | 'missing' | 'different' | 'problem' | 'unknown';
export type Need = 'required' | 'recommended' | 'optional';
/** The live verdict on one suggested record; name, type and value match its DnsRecord. */
export type DnsCheck = { name: string; type: string; value: string; need: Need; status: DnsStatus; published: string[]; detail: string | null };
/** Whether other mail servers answer on port 25 over one address family. */
export type Reach = { state: 'open'; target: string } | { state: 'blocked'; error: string } | { state: 'unavailable' } | { state: 'unknown'; error: string };
export type BlocklistResult = { zone: string; name: string; status: 'clean' | 'listed' | 'unknown'; code: string | null; detail: string | null };
/** An address the server sends from: reported by the probed server, read from the interface, or taken from the host's DNS record. */
export type OutboundAddress = { address: string; source: 'seen' | 'local' | 'dns'; reverse: { status: DnsStatus; names: string[]; detail: string | null }; blocklists: BlocklistResult[] };
export type Deliverability = { port25: { v4: Reach; v6: Reach }; addresses: OutboundAddress[] };
/** Totals of the DMARC aggregate reports other mail systems sent about a domain. */
export type DmarcReportSummary = { domain: string; reports: number; reporters: string[]; messages: number; passed: number; begin: number; end: number; failing: { source_ip: string; messages: number; dkim: string; spf: string }[] };
/** A DNS host whose control panel has quirks the console can warn about. */
export type DnsProvider = 'cloudflare' | 'route53';
/** How a signed test message from a domain fared when verified like inbound mail. */
export type AuthTest = { domain: string; address: string | null; checks: { name: string; result: string; ok: boolean; detail: string }[] };
/** What `GET /api/alerts` answers: rmail_common::alerts::Status. */
export type Alerts = {
  /** When the console last looked; `current` says whether that is recent. */
  looked_at: number | null;
  current: boolean;
  open: { key: string; title: string; detail: string; level: 'warning' | 'problem'; since: number; told: boolean }[];
  messages: { made_at: number; recipient: string; subject: string; sent_at: number | null; error: string | null; next_attempt: number | null; tracking_id: string | null }[];
};
/** One recipient of a test: an address, or `webhook`. */
export type AlertsSent = { recipient: string; error: string | null; tracking_id: string | null };
/** What is running now; the total is that of the last backup, or not known. */
export type BackupProgress = { phase: 'copying' | 'checking' | 'uploading' | 'restoring'; started_at: number; done: number; total: number | null };
export type BackupOutcome = { place: string; last_success: number | null; last_failure: number | null; reason: string | null; name: string | null; bytes: number | null };
/** What there is of a mailbox, and when its newest message arrived. */
export type Held = { messages: number; newest: number | null; files: number; bytes: number };
/** One mailbox on its way back out of a backup, from the first look to the end. */
export type RestoreJob = { id: string; backup: string; address: string } & (
  | { state: 'looking' | 'restoring'; done: number; total: number | null }
  | { state: 'ready'; made_at: number; in_backup: Held; now: Held; free: number; enough: boolean }
  | { state: 'done'; messages: number; aside: string[] }
  | { state: 'failed'; error: string }
);
export type Backups = {
  folder: string;
  unreadable: string | null;
  last: BackupOutcome | null;
  offsite: BackupOutcome | null;
  uploads: boolean;
  nightly: boolean;
  can_start: boolean;
  running: BackupProgress | null;
  backups: { name: string; made_at: number; bytes: number }[];
  restore: RestoreJob | null;
  /** What restores have moved aside and is still there; `account` is null for the whole server. */
  moved_aside: { account: string | null; path: string; at: number }[];
  full_restore: string[] | null;
};
export type CheckResult = 'problem' | 'warning' | 'advice' | 'not_checked' | 'ok';
/** One line of the security and setup check; only advice can be dismissed. */
export type Check = {
  id: string;
  title: string;
  result: CheckResult;
  detail: string;
  /** `setting` is the one to show on the settings page. */
  fix?: { text: string; page?: Page; setting?: string; commands?: string[] };
  dismissed: boolean;
};
/** The same report as `rmail_ctl doctor --json`, the worst first. */
export type Checkup = {
  version: string;
  hostname: string;
  checked_at: number;
  looked_up_at: number | null;
  summary: { problems: number; warnings: number; advice: number; not_checked: number; ok: number; dismissed: number };
  checks: Check[];
};
export type GuideStepId = 'two_factor' | 'name' | 'services' | 'certificate' | 'domain' | 'dkim' | 'dns' | 'filter' | 'backup' | 'test';
/** `waiting` for another step; `unknown` when nothing is known to be missing but nobody could tell yet. */
export type GuideStepState = 'done' | 'open' | 'unknown' | 'waiting' | 'skipped';
export type GuideStep = {
  step: GuideStepId;
  title: string;
  why: string;
  without: string;
  state: GuideStepState;
  waiting_for?: GuideStepId;
  checks: Check[];
  /** Does not hold the step up. */
  better: Check[];
  /** The way back from the last change of settings, null for a default. */
  undo?: { before: Record<string, unknown>; after: Record<string, unknown>; at: number };
};
export type GuidePort = { port: number; what: string };
export type GuidePreset = {
  preset: 'apps' | 'webmail' | 'older_apps';
  title: string;
  text: string;
  recommended: boolean;
  ports: GuidePort[];
  opens: number[];
  closes: GuidePort[];
  left_out: string[];
  dismisses: string[];
  /** Empty when the server is set this way. */
  changes: Record<string, string[]>;
};
export type GuideDomain = { name: string; records: DnsCheck[]; looked_up: boolean; has_key: boolean; mailboxes: string[]; missing_roles: string[] };
/** The setup guide: which steps are done, going by the setup check. */
export type SetupGuide = {
  offered: boolean;
  put_away: boolean;
  finished: boolean;
  next: GuideStepId | null;
  restart: Check | null;
  /** Problems and warnings that belong to no step. */
  besides: Check[];
  revision: number;
  steps: GuideStep[];
  hostname: string;
  /** When DNS was last asked, be it before a restart of the console. */
  looked_up_at: number | null;
  /** When others were last asked about port 25 and blocklists. */
  tested_at: number | null;
  domains: GuideDomain[];
  presets: GuidePreset[];
};
export type DnsChecks = {
  checked_at: number;
  hostname: string;
  addresses: string[];
  domains: { domain: string; records: DnsCheck[]; dmarc_reports: DmarcReportSummary | null; provider: DnsProvider | null }[];
  /** Null when a smarthost sends the mail, so the server's own address does not matter. */
  outbound: Deliverability | null;
  /** That it is null because nobody was asked: there is no domain yet. */
  outbound_not_asked: boolean;
};
/** Required records that are published wrongly or not at all. */
export function failingRequired(records: DnsCheck[]): DnsCheck[] {
  return records.filter((record) => record.need === 'required' && ['missing', 'different', 'problem'].includes(record.status));
}
export type Route =
  | { domain: string; action: 'relay'; host: string; port: number; implicit_tls: boolean; username: string | null; has_password: boolean; auth_failure?: RelayAuthFailure }
  | { domain: string; action: 'reject'; reply: string; has_password: boolean };
export type Routing = { aliases: { address: string; targets: string[] }[]; catchalls: { domain: string; target: string }[]; routes: Route[] };
export type ReadinessCheck = { status: 'ok' | 'error' | 'skipped'; error?: string };
export type Readiness = { ready: boolean; checks: Record<string, ReadinessCheck> };

export type SettingKind =
  | { type: 'bool' }
  | { type: 'integer'; min: number; max: number }
  | { type: 'text' }
  | { type: 'secret' }
  | { type: 'list' }
  | { type: 'address_list' }
  | { type: 'choice'; options: string[] }
  | { type: 'multi_choice'; options: string[] };

export type Setting = {
  key: string;
  group: string;
  label: string;
  help: string;
  kind: SettingKind;
  services: string[];
  value: unknown;
  default: unknown;
  is_set: boolean;
  /** Whether the feature is worth turning on for most servers, or is clearly optional. */
  advice: { level: 'recommended' | 'optional'; why: string } | null;
};

export type ServiceState = {
  service: string;
  pid: number;
  host: string | null;
  started_at: number;
  settings_revision: number;
  restart_required: boolean;
  pending_changes: string[];
};

/** Whether a daemon runs, from its heartbeat; `required` ones make the server unready when they stop. */
export type Service = {
  service: string;
  status: 'running' | 'stopped' | 'unknown' | 'never_started';
  importance: 'required' | 'optional' | 'unused';
  last_seen: number | null;
  started_at: number | null;
  pid: number | null;
  host: string | null;
};
/** Services that should be running and are not. */
export function stoppedServices(services: Service[]): Service[] {
  return services.filter((service) => service.status === 'stopped' && service.importance !== 'unused');
}
export const serviceLabels: Record<string, string> = {
  smtpd: 'SMTP ingress & submission',
  imapd: 'IMAP access',
  outbound: 'Outbound delivery',
  web: 'Admin console',
  webmail: 'Webmail',
  classifier: 'Mail organization',
};

export type SettingsView = {
      revision: number;
      groups: { id: string; label: string; description: string }[];
      settings: Setting[];
      services: ServiceState[];
      restart_available?: boolean;
    };

/** Two services that would want the same address; the keys are of their settings. */
export type Clash = { setting: string; other: string; address: string; other_address: string };

export type CertificateInfo = { subject: string; names: string[]; issuer: string; not_before: number; not_after: number; serial: string; self_signed: boolean };
export type AcmeRun = { trigger: string; dry_run: boolean; started_at: number; finished_at: number | null; ok: boolean | null; error: string | null; names: string[]; log: { at: number; message: string }[] };
export type Certificates = {
  enabled: boolean;
  names: string[];
  names_error: string | null;
  challenge: 'http-01' | 'dns-01';
  directory: string | null;
  cert_path: string;
  key_path: string;
  certificate: CertificateInfo | null;
  certificate_error: string | null;
  renewal: { due: boolean; reason: string; due_at: number | null } | null;
  running: boolean;
  status: {
    last_run: AcmeRun | null;
    last_success_at: number | null;
    issued_by: string | null;
    consecutive_failures: number;
    retry_after: number | null;
    renewal_window: [number, number] | null;
  };
  http_listeners: string[];
  warnings: string[];
};

export type ModelKind = 'embedding' | 'chat';
export type CatalogModel = { id: string; name: string; kind: ModelKind; file: string; url: string; sha256: string | null; size_mb: number; ram_mb: number; license: string; prefix: string; notes: string };
export type InstalledModel = { file: string; size: number; meta: { kind: ModelKind; url: string; sha256: string; size: number; downloaded_at: number } | null };
export type ModelDownload = { file: string; received: number; total: number; status: { state: 'running' } | { state: 'done'; sha256: string } | { state: 'failed'; error: string } };
export type LoadedModel = { file: string; load_ms: number; cloud: string | null };
export type EmbedProvider = 'local' | 'openrouter' | 'openai';
export type ChatProvider = 'local' | 'openrouter' | 'openai' | 'anthropic' | 'jev';
export type BackgroundTier = 'standard' | 'flex' | 'batch';
export type ClassifierStatus = {
  enabled: boolean;
  local_models: boolean;
  embed_model: LoadedModel | null;
  chat_model: LoadedModel | null;
  errors: string[];
  accounts: { opted_in?: number; opted_out?: number; cloud_consented?: number };
  cloud_providers?: string[];
  loaded_at: number;
  last_cycle: { finished_at: number; duration_ms: number; report: { accounts: number; learned: number; classified: number; suggested: number; moved: number; labeled?: number; awaiting_consent?: number; errors: string[] } } | null;
};
export type Organization = {
  models_dir: string;
  catalog: CatalogModel[];
  installed: InstalledModel[];
  downloads: ModelDownload[];
  settings: Record<string, unknown>;
  daemon: { running: true; status: ClassifierStatus } | { running: false; error: string };
};

export async function readiness(): Promise<Readiness> {
  // /readyz answers 503 with a full report when a dependency is down.
  const res = await fetch('/readyz', { credentials: 'same-origin' });
  const report = (await res.json()) as Readiness;
  if (!report.checks) throw new Error('/readyz returned an invalid readiness report');
  return report;
}
