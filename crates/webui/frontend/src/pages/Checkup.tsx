import { useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, HelpCircle, Lightbulb, OctagonAlert, RefreshCw } from 'lucide-react';
import { api, Check, CheckResult, Checkup } from '../api';
import { Action, CopyButton, Empty, ErrorBanner, formatDate, formatRelative, invalidate, Panel, plural, useFeedback, useResource } from '../ui';
import type { Page } from '../main';

type Navigate = (page: Page, query?: Record<string, string>) => void;

const looks: Record<CheckResult, { icon: React.ElementType; label: string; tone: string }> = {
  problem: { icon: OctagonAlert, label: 'Problem', tone: 'error' },
  warning: { icon: AlertTriangle, label: 'Warning', tone: 'warn' },
  advice: { icon: Lightbulb, label: 'Advice', tone: 'advice' },
  not_checked: { icon: HelpCircle, label: 'Not checked', tone: 'unknown' },
  ok: { icon: CheckCircle2, label: 'In order', tone: 'ok' },
};

const pageLabels: Partial<Record<Page, string>> = {
  accounts: 'Open Mailboxes',
  routing: 'Open Routing',
  domains: 'Open Domains & DNS',
  delivery: 'Open Delivery',
  settings: 'Open Settings',
  certificates: 'Open Certificates',
  alerts: 'Open Alerts',
  backups: 'Open Backups',
  system: 'Open System',
  setup: 'Open the setup guide',
};

/** A server with many domains can have a long list; the start is enough to begin with. */
const SHOWN = 10;

export function Row({ check, busy, navigate, onChange }: { check: Check; busy: boolean; navigate: Navigate; onChange: (action: 'dismiss' | 'restore', check: Check) => void }) {
  const { icon: Icon, label, tone } = looks[check.result];
  const fix = check.fix;
  const go = fix?.page && (
    <button type="button" className="button small" onClick={() => navigate(fix.page!, fix.setting ? { find: fix.setting } : undefined)}>
      {fix.setting ? 'Change this setting' : pageLabels[fix.page]}<span className="visuallyHidden"> for {check.title}</span>
    </button>
  );
  const choice = check.dismissed
    ? <Action className="linkButton" off={busy} onClick={() => onChange('restore', check)}>Show again<span className="visuallyHidden">: {check.title}</span></Action>
    : check.result === 'advice'
      ? <Action className="linkButton" off={busy} onClick={() => onChange('dismiss', check)}>Dismiss<span className="visuallyHidden">: {check.title}</span></Action>
      : null;
  return (
    <li className={tone}>
      <Icon size={18} aria-label={label} />
      <div className="findingText">
        <strong>{check.title}</strong>
        <p>{check.detail}</p>
        {fix && check.result !== 'ok' && <p className="findingFix"><b>What to do:</b> {fix.text}</p>}
        {check.result !== 'ok' && fix?.commands?.map((command) => (
          <div className="findingCommand" key={command}><code>{command}</code><CopyButton value={command} label="Copy command" /></div>
        ))}
        {(go || choice) && <div className="findingActions">{check.result !== 'ok' && go}{choice}</div>}
      </div>
    </li>
  );
}

function Rows({ checks, ...rest }: { checks: Check[] } & Omit<Parameters<typeof Row>[0], 'check'>) {
  const [all, setAll] = useState(false);
  // Hiding one or two behind a button saves nothing.
  const shown = all || checks.length <= SHOWN + 2 ? checks : checks.slice(0, SHOWN);
  return (
    <>
      <ul className="findings">{shown.map((check) => <Row key={check.id} check={check} {...rest} />)}</ul>
      {shown.length < checks.length && <button type="button" className="linkButton findingsMore" onClick={() => setAll(true)}>Show {checks.length - shown.length} more</button>}
    </>
  );
}

function verdict({ summary }: Checkup): string {
  const parts = [
    summary.problems && plural(summary.problems, 'problem'),
    summary.warnings && plural(summary.warnings, 'warning'),
    summary.advice && plural(summary.advice, 'suggestion'),
  ].filter(Boolean);
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}` : parts[0];
  if (summary.problems) return `${list}. Start with the first one.`;
  if (summary.warnings) return `Nothing is broken. ${list} to look at.`;
  if (summary.advice) return `Your server is in good shape. ${list} could make it better.`;
  if (summary.not_checked) return `Nothing to do in what could be checked. ${plural(summary.not_checked, 'check')} had no answer.`;
  return 'Your server is in good shape. There is nothing to do.';
}

/** The security and setup check: the list `rmail_ctl doctor` prints, with links to where each thing is fixed. */
export function CheckupPanel({ navigate }: { navigate: Navigate }) {
  const { run } = useFeedback();
  const checkup = useResource(() => api<Checkup>('/api/checkup'), [], 300000, 'checkup');
  const [busy, setBusy] = useState(false);
  const heading = useRef<HTMLParagraphElement>(null);
  const report = checkup.data;

  async function again() {
    setBusy(true);
    await run(async () => checkup.setData(await api<Checkup>('/api/checkup', 'POST')), 'Checked again');
    setBusy(false);
    invalidate('dns-checks');
  }

  async function change(action: 'dismiss' | 'restore', check: Check) {
    setBusy(true);
    const done = await run(async () => checkup.setData(await api<Checkup>(`/api/checkup/${action}`, 'POST', { id: check.id })), action === 'dismiss' ? 'Dismissed. You find it at the end of the list.' : 'Shown again');
    setBusy(false);
    // The button that had the focus is gone.
    if (done) heading.current?.focus();
  }

  const pick = (wanted: (check: Check) => boolean) => (report?.checks || []).filter(wanted);
  const open = pick((check) => !check.dismissed && ['problem', 'warning', 'advice'].includes(check.result));
  const folded = [
    { key: 'not_checked', title: 'Could not be checked', checks: pick((check) => check.result === 'not_checked') },
    { key: 'ok', title: 'In order', checks: pick((check) => check.result === 'ok') },
    { key: 'dismissed', title: 'Dismissed', checks: pick((check) => check.dismissed) },
  ].filter((group) => group.checks.length);
  const rows = { busy, navigate, onChange: change };
  const working = busy || checkup.loading;
  const tone = !report ? '' : report.summary.problems ? 'error' : report.summary.warnings ? 'warn' : 'ok';
  const Icon = tone === 'error' ? OctagonAlert : tone === 'warn' ? AlertTriangle : CheckCircle2;
  const checkedAt = report?.looked_up_at ?? report?.checked_at;

  return (
    <Panel
      title="Security and setup check"
      subtitle={checkedAt ? <>Checked <time dateTime={new Date(checkedAt * 1000).toISOString()} title={formatDate(checkedAt)}>{formatRelative(checkedAt)}</time></> : 'Is this server safe, reachable and backed up?'}
      actions={<button type="button" className="button" onClick={again} disabled={working}><RefreshCw size={16} className={working ? 'spin' : ''} />{working ? 'Checking…' : 'Check again'}</button>}
      className="checkup"
    >
      {checkup.error && <ErrorBanner error={checkup.error} />}
      {report ? (
        <>
          <p className={`verdict ${tone}`} ref={heading} tabIndex={-1} role="status"><Icon size={20} aria-hidden="true" /> {verdict(report)}</p>
          {open.length > 0 && <Rows checks={open} {...rows} />}
          {folded.map((group) => (
            <details key={group.key} className="findingsGroup">
              <summary>{group.title} <span className="pill">{group.checks.length}</span></summary>
              <Rows checks={group.checks} {...rows} />
            </details>
          ))}
        </>
      ) : !checkup.error && <Empty>Checking the server, its ports and its DNS records. This can take half a minute.</Empty>}
    </Panel>
  );
}
