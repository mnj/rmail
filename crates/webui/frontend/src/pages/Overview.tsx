import React from 'react';
import { HardDrive, ListChecks, LockKeyhole, Send, Users } from 'lucide-react';
import { api, Certificates, Overview, SetupGuide, Stats } from '../api';
import { Empty, ErrorBanner, formatBytes, invalidate, numberFmt, Panel, plural, useFeedback, useResource } from '../ui';
import { CheckupPanel } from './Checkup';
import { progress } from './SetupGuide';
import type { Page } from '../main';

type Tone = 'ok' | 'warn' | 'error';

function Kpi({ label, value, detail, icon: Icon, tone, onClick }: { label: string; value: string; detail: string; icon: React.ElementType; tone?: Tone; onClick: () => void }) {
  return (
    <button type="button" className={`kpi ${tone && tone !== 'ok' ? tone : ''}`} onClick={onClick}>
      <div><span>{label}</span><strong>{value}</strong></div>
      <Icon size={22} aria-hidden="true" />
      <small>{detail}</small>
    </button>
  );
}

export function BarRow({ label, value, max, detail, tone }: { label: string; value: number; max: number; detail: string; tone?: Tone }) {
  const width = max > 0 && value > 0 ? Math.max(4, Math.round((value / max) * 100)) : 0;
  return <div className={`barRow ${tone || ''}`}><div><span title={label}>{label}</span><strong>{numberFmt.format(value)}</strong></div><div className="barTrack"><i style={{ width: `${width}%` }} /></div><small>{detail}</small></div>;
}

function daysLeft(epochSeconds: number): number {
  return Math.floor((epochSeconds - Date.now() / 1000) / 86400);
}

/** The way into the setup guide while it is not finished or put away. */
function SetupCard({ guide, navigate }: { guide: SetupGuide; navigate: (page: Page) => void }) {
  const { run } = useFeedback();
  const begun = guide.steps.some((step) => step.state === 'done' || step.state === 'skipped');
  const next = guide.steps.find((step) => step.step === guide.next);
  return (
    <article className="panel callout">
      <ListChecks size={24} aria-hidden="true" />
      <div>
        <h2>Set up your server</h2>
        <p>{progress(guide.steps)}.{next && <> Next: {next.title}.</>}</p>
        <div className="buttonRow setupCardActions">
          <button className="button primary" onClick={() => navigate('setup')}>{begun ? 'Go on' : 'Begin'}</button>
          <button className="button" onClick={() => run(async () => { await api('/api/setup-guide/put-away', 'POST', { away: true }); invalidate('setup-guide'); }, 'Put away. You find it under Set up.')}>Put away</button>
        </div>
      </div>
    </article>
  );
}

export function OverviewPage({ navigate, guide }: { navigate: (page: Page, query?: Record<string, string>) => void; guide: SetupGuide | null }) {
  const overview = useResource(() => api<Overview>('/api/overview'), [], 30000);
  const stats = useResource(() => api<Stats>('/stats'), [], 30000);
  const certs = useResource(() => api<Certificates>('/api/certificates').catch(() => null), [], 300000);

  const data = overview.data;
  const queue = data?.queue;
  const cert = certs.data?.certificate ?? null;
  const certDays = cert ? daysLeft(cert.not_after) : null;

  const domainMax = Math.max(0, ...(data?.domains.map((domain) => domain.messages) || []));
  const mailboxMax = Math.max(0, ...(data?.top_mailboxes.map((mailbox) => mailbox.messages) || []));
  const queueMax = Math.max(1, ...(queue ? [queue.queued, queue.inflight, queue.sent, queue.failed] : [0]));
  const loading = (value: number | undefined, format: (n: number) => string = numberFmt.format) => (value === undefined ? '—' : format(value));

  return (
    <>
      <ErrorBanner error={overview.error} />
      {guide?.offered && <SetupCard guide={guide} navigate={navigate} />}
      <section className="kpis">
        <Kpi label="Mailboxes" value={loading(data?.accounts ?? stats.data?.mailboxes)} detail={data ? `${plural(data.total_messages, 'message')}, ${numberFmt.format(data.unseen_messages)} unseen` : 'Loading…'} icon={Users} onClick={() => navigate('accounts')} />
        <Kpi label="Storage used" value={loading(data?.used_bytes, formatBytes)} detail={data ? (data.near_quota ? `${plural(data.near_quota, 'mailbox', 'mailboxes')} near quota` : `${plural(data.folders, 'folder')} across all mailboxes`) : 'Loading…'} tone={data?.near_quota ? 'warn' : undefined} icon={HardDrive} onClick={() => navigate('accounts')} />
        <Kpi label="Outbound pending" value={loading(queue?.queued ?? stats.data?.outbound_pending)} detail={queue ? `${numberFmt.format(queue.inflight)} in flight, ${numberFmt.format(queue.failed)} failed · ${numberFmt.format(stats.data?.delivered_count || 0)} delivered` : 'Loading…'} tone={queue?.failed ? 'error' : undefined} icon={Send} onClick={() => navigate('delivery')} />
        <Kpi
          label="TLS certificate"
          value={!certs.data ? '—' : certDays === null ? 'None' : certDays < 0 ? 'Expired' : `${certDays} days`}
          detail={!certs.data ? (certs.loading ? 'Loading…' : 'Unavailable') : !cert ? 'Clients connect without encryption' : cert.self_signed ? 'Self-signed' : certs.data.enabled ? 'Renews automatically' : `Issued by ${cert.issuer}`}
          tone={!certs.data ? undefined : certDays === null || certDays < 7 ? 'error' : certDays < 21 || cert?.self_signed ? 'warn' : 'ok'}
          icon={LockKeyhole}
          onClick={() => navigate('certificates')}
        />
      </section>

      <CheckupPanel navigate={navigate} />

      <section className="grid">
        <Panel title="Domains" subtitle={data ? `${plural(data.domains.length, 'domain')} by stored messages` : 'Loading'}>
          <div className="barList">{data?.domains.length ? data.domains.slice(0, 8).map((domain) => <BarRow key={domain.domain} label={domain.domain} value={domain.messages} max={domainMax} detail={`${plural(domain.accounts, 'mailbox', 'mailboxes')}, ${numberFmt.format(domain.unseen)} unseen`} />) : data ? <Empty>No domain activity yet.</Empty> : null}</div>
        </Panel>
        <Panel title="Outbound queue" subtitle="Messages in each spool">
          <div className="barList">
            {queue && <>
              <BarRow label="Queued" value={queue.queued} max={queueMax} detail="Waiting for delivery" tone={queue.queued > 25 ? 'warn' : undefined} />
              <BarRow label="In flight" value={queue.inflight} max={queueMax} detail="Owned by a worker" />
              <BarRow label="Failed" value={queue.failed} max={queueMax} detail={queue.failed ? 'Needs action' : 'Nothing has failed'} tone={queue.failed ? 'error' : undefined} />
              <BarRow label="Sent" value={queue.sent} max={queueMax} detail="Retained sent spool" />
            </>}
          </div>
          {data && (
            <div className="panelLinks">
              <span><strong>{numberFmt.format(data.aliases)}</strong> {data.aliases === 1 ? 'alias' : 'aliases'}</span>
              <span><strong>{numberFmt.format(data.catchalls)}</strong> {data.catchalls === 1 ? 'catchall' : 'catchalls'}</span>
              <button className="linkButton" onClick={() => navigate('routing')}>Manage routing</button>
            </div>
          )}
        </Panel>
        <Panel title="Busiest mailboxes" subtitle={data ? `Top ${data.top_mailboxes.length} by stored messages` : 'Loading'} className="wide">
          <div className="barList twoCol">{data?.top_mailboxes.length ? data.top_mailboxes.map((mailbox) => <BarRow key={mailbox.address} label={mailbox.address} value={mailbox.messages} max={mailboxMax} detail={`${plural(mailbox.folders, 'folder')}, ${numberFmt.format(mailbox.unseen)} unseen`} />) : data ? <Empty>No mailbox messages found.</Empty> : null}</div>
        </Panel>
      </section>
    </>
  );
}
