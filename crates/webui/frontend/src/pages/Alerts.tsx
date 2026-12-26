import { useState } from 'react';
import { AlertTriangle, CheckCircle2, OctagonAlert, Send, WifiOff } from 'lucide-react';
import { Alerts, AlertsSent, api, Setting } from '../api';
import { Action, AppLink, Empty, ErrorBanner, formatDate, formatRelative, Panel, plural, useFeedback, useResource } from '../ui';
import { messagePath } from './Messages';
import { SaveBar, SettingRows, useGroupSettings } from './SettingRows';

const labels = { 'alerts.about': { important: 'What is important', all: 'Every warning as well' } };

/** The help in the registry speaks of the values as rmail_ctl takes them. */
const help = (setting: Setting) => (setting.key === 'alerts.about'
  ? 'Important are stopped services, a full disk, the certificate, backups, mail that waits, and every problem the security check finds.'
  : setting.help);

/** Errors come as part of a sentence, or as a whole one. */
const sentence = (text: string) => `${text.charAt(0).toUpperCase()}${text.slice(1)}${/[.!?]$/.test(text) ? '' : '.'}`;

const named = (recipient: string) => (recipient === 'webhook' ? 'The webhook' : recipient);

function OpenAlerts({ view }: { view: Alerts }) {
  if (!view.open.length) return <Empty>{view.current ? 'Nothing needs your attention.' : 'Nothing is known yet. The console looks a minute after it starts, and then every five minutes.'}</Empty>;
  return (
    <ul className="findings">
      {view.open.map((alert) => (
        <li key={alert.key} className={alert.level === 'problem' ? 'error' : 'warn'}>
          {alert.level === 'problem' ? <OctagonAlert size={18} aria-label="Problem" /> : <AlertTriangle size={18} aria-label="Warning" />}
          <div className="findingText">
            <strong>{alert.title}</strong>
            <p>{alert.detail}</p>
            <p><small className="muted" title={formatDate(alert.since)}>Began {formatRelative(alert.since)}{alert.told ? '' : ', and you have not been sent a message about it'}</small></p>
          </div>
        </li>
      ))}
    </ul>
  );
}

function Messages({ view }: { view: Alerts }) {
  if (!view.messages.length) return <Empty>No alert has been sent yet.</Empty>;
  return (
    <div className="tableScroll">
      <table className="cardTable">
        <thead><tr><th>About</th><th>To</th><th>When</th><th>Result</th></tr></thead>
        <tbody>
          {view.messages.map((message, index) => (
            <tr key={index}>
              <td className="cardTitle"><strong>{message.subject}</strong></td>
              <td data-label="To">{named(message.recipient)}</td>
              <td data-label="When" title={formatDate(message.made_at)}>{formatRelative(message.made_at)}</td>
              <td>
                {message.sent_at
                  ? message.tracking_id ? <><span className="pill">Queued</span> <AppLink href={messagePath(message.tracking_id)}>What became of it</AppLink></> : <span className="pill ok">Arrived</span>
                  : message.error ? <><span className="pill error">Not sent</span><small>{sentence(message.error)}{message.next_attempt ? ` The next try is ${formatRelative(message.next_attempt)}.` : ''}</small></>
                    : <span className="pill">Waiting</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function TestResult({ sent }: { sent: AlertsSent[] }) {
  return (
    <ul className="findings" role="status">
      {sent.map((one) => (
        <li key={one.recipient} className={one.error ? 'error' : 'ok'}>
          {one.error ? <OctagonAlert size={18} aria-label="Not sent" /> : <CheckCircle2 size={18} aria-label="Sent" />}
          <div className="findingText">
            <strong>{named(one.recipient)}</strong>
            <p>{one.error ? `Not sent. ${sentence(one.error)}` : one.tracking_id ? <>On its way to another server. <AppLink href={messagePath(one.tracking_id)}>What became of it</AppLink></> : 'The test message arrived.'}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function AlertsPage() {
  const { run } = useFeedback();
  const alerts = useResource(() => api<Alerts>('/api/alerts'), [], 30000, 'alerts');
  const settings = useGroupSettings('alerts', 'Alert settings saved');
  const [testing, setTesting] = useState(false);
  const [tested, setTested] = useState<AlertsSent[] | null>(null);
  const view = alerts.data;

  async function test() {
    setTesting(true);
    setTested(null);
    await run(async () => setTested((await api<{ sent: AlertsSent[] }>('/api/alerts/test', 'POST', {})).sent));
    setTesting(false);
  }

  async function save() {
    if (await settings.save()) setTested(null);
  }

  if (alerts.error && !view) return <ErrorBanner error={alerts.error} />;
  if (!view || !settings.view.data) return settings.view.error ? <ErrorBanner error={settings.view.error} /> : <Empty>Loading alerts…</Empty>;

  const stored = (key: string) => settings.byKey.get(key);
  const enabled = stored('alerts.enabled')?.value === true;
  const emails = stored('alerts.email')?.value;
  const addresses = Array.isArray(emails) ? (emails as string[]) : [];
  const webhook = Boolean(stored('alerts.webhook_url')?.is_set);
  const nobody = !addresses.length && !webhook;
  const to = [...addresses, ...(webhook ? ['the webhook'] : [])].join(', ');
  const problems = view.open.some((alert) => alert.level === 'problem');
  const looked = view.looked_at ? `Last looked ${formatRelative(view.looked_at)}.` : '';

  return (
    <div className="certificatesPage">
      <div className="systemHero">
        <div>
          <span className={`statusDot ${!view.current ? 'off' : problems ? 'error' : view.open.length ? 'warn' : 'ok'}`} />
          <strong>{view.open.length ? `${plural(view.open.length, 'alert')} open` : 'No open alerts'}</strong>
          <p>{enabled ? `Messages go to ${to}.` : 'Nobody is sent a message. You only see alerts here.'} {looked}</p>
        </div>
        <div className="heroActions">
          <Action className="button" off={testing || nobody || settings.dirty > 0} title={settings.dirty ? 'Save your changes first' : nobody ? 'Enter where to send alerts first' : undefined} onClick={test}><Send size={16} />{testing ? 'Sending…' : 'Send a test'}</Action>
        </div>
      </div>

      {view.looked_at !== null && !view.current && (
        <div className="notice warn"><WifiOff size={18} /><p>The console has not been able to look at the server since {formatDate(view.looked_at)}, so this may no longer be true. Its log says why.</p></div>
      )}
      {tested && <Panel title="Test"><TestResult sent={tested} /></Panel>}

      <Panel title="Open now" subtitle="Something shows up here once it has lasted ten minutes, and is over once it has been gone for fifteen.">
        <OpenAlerts view={view} />
      </Panel>

      <Panel title="Where to send them" subtitle="When mail itself is broken, a message to another provider cannot leave this server. A webhook still works then, and so does this page.">
        <SettingRows settings={settings} keys={['alerts.enabled', 'alerts.email', 'alerts.webhook_url', 'alerts.about']} labels={labels} help={help} />
      </Panel>

      <Panel title="Sent messages" subtitle="The console sends them. If it is stopped, or the whole server is, no message comes; only something outside this server can notice that.">
        <Messages view={view} />
      </Panel>

      <SaveBar settings={settings} onSave={save} />
    </div>
  );
}
