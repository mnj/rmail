import React, { useEffect, useId, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, DatabaseBackup, OctagonAlert, Undo2 } from 'lucide-react';
import { Account, api, BackupProgress, Backups, Held, RestoreJob } from '../api';
import { Action, AppLink, CopyButton, Empty, ErrorBanner, Field, formatBytes, formatDate, formatRelative, invalidate, Panel, plural, useFeedback, useResource } from '../ui';

const phases: Record<BackupProgress['phase'], string> = {
  copying: 'Copying mail, accounts and settings',
  checking: 'Reading the backup back',
  uploading: 'Uploading the copy',
  restoring: 'Restoring an account',
};
/** How long the unit may take to begin before the page says that something is wrong. */
const STARTS_WITHIN = 30_000;

function Commands({ commands }: { commands: string[] }) {
  return <>{commands.map((command) => <div className="findingCommand" key={command}><code>{command}</code><CopyButton value={command} label="Copy command" /></div>)}</>;
}

/** A bar as far as the end is known; how much is done in words in any case. */
function Progress({ label, done, total }: { label: string; done: number; total: number | null }) {
  // The size of the last backup is only about that of this one.
  const share = total ? Math.min(99, Math.floor((done / total) * 100)) : null;
  return (
    <div className="backupProgress">
      <p>{label}{done > 0 && `: ${formatBytes(done)}${total ? ` of about ${formatBytes(total)}` : ''}`}…</p>
      {share !== null && <div className="usageBar" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100} aria-valuenow={share}><i style={{ width: `${share}%` }} /></div>}
    </div>
  );
}

function Standing({ view }: { view: Backups }) {
  const { last, offsite } = view;
  return (
    <dl className="certFacts padded">
      <div><dt>Last backup</dt><dd>{last?.last_success ? <span title={formatDate(last.last_success)}>{formatRelative(last.last_success)}{last.bytes !== null && `, ${formatBytes(last.bytes)}`}</span> : 'None that is known'}</dd></div>
      <div><dt>Checked</dt><dd>{last?.name ? <><span className="pill ok">In order</span> It was read back in full after it was made.</> : last?.last_success ? 'No. An earlier version made it; the next one is read back in full.' : '—'}</dd></div>
      <div><dt>Next one</dt><dd>{view.nightly ? 'Every night at about 03:15. The newest of each of the last seven days is kept.' : <><span className="pill warn">Not planned</span> The nightly backup is off.</>}</dd></div>
      <div><dt>Folder</dt><dd><code>{view.folder}</code></dd></div>
      <div>
        <dt>Copy elsewhere</dt>
        <dd>
          {!view.uploads ? <>None. Fire, theft or a broken disk can take the backups along with the mail. <AppLink href="/settings?find=backup_upload.target">Set up a copy</AppLink></>
            : offsite?.last_failure ? <><span className="pill error">Failed</span> {formatRelative(offsite.last_failure)}. {offsite.reason} {offsite.last_success ? `The last one that worked was ${formatRelative(offsite.last_success)}.` : 'None has worked so far.'}</>
              : offsite?.last_success ? <><span className="pill ok">Uploaded</span> {formatRelative(offsite.last_success)}, to {offsite.place}</>
                : 'Set up, and nothing was uploaded yet.'}
        </dd>
      </div>
    </dl>
  );
}

function Holds({ label, held }: { label: string; held: Held }) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {held.messages ? plural(held.messages, 'message') : 'No messages'}, {formatBytes(held.bytes)} with calendars, contacts and files.
        {held.newest !== null && <> The newest message arrived on {formatDate(held.newest)}.</>}
      </dd>
    </div>
  );
}

function RestoreState({ job, onChanged }: { job: RestoreJob; onChanged: () => void }) {
  const { confirm, run } = useFeedback();
  const heading = useRef<HTMLHeadingElement>(null);
  // Who pressed the button that is gone now goes on reading here.
  useEffect(() => heading.current?.focus(), [job.id, job.state]);
  const close = (label: string) => <button type="button" className="button" onClick={async () => { await run(() => api('/api/backups/close', 'POST', { id: job.id })); onChanged(); }}>{label}</button>;

  async function restore() {
    if (job.state !== 'ready') return;
    const go = await confirm({
      title: `Restore ${job.address}?`,
      message: <>The mailbox will be as it was on {formatDate(job.made_at)}. Mail that came later is moved aside with everything else that is there now, and the person no longer sees it.</>,
      confirmLabel: 'Restore this mailbox',
      danger: true,
    });
    if (!go) return;
    await run(() => api('/api/backups/restore', 'POST', { id: job.id }));
    onChanged();
  }

  return (
    <div className="restoreState">
      <h3 ref={heading} tabIndex={-1}>{job.state === 'done' ? `${job.address} is restored` : job.state === 'failed' ? `${job.address} was not restored` : job.state === 'restoring' ? `Restoring ${job.address}` : `${job.address} from ${job.backup}`}</h3>
      {job.state === 'looking' && <><Progress label="Looking into the backup" done={job.done} total={job.total} /><p className="muted">Nothing is changed yet.</p>{close('Stop')}</>}
      {job.state === 'restoring' && <><Progress label="Putting the mailbox back" done={job.done} total={job.total} /><p className="muted">Mail goes on arriving, and people can go on working. You can leave this page.</p></>}
      {job.state === 'ready' && (
        <>
          <dl className="certFacts">
            <div><dt>Backup of</dt><dd>{formatDate(job.made_at)} ({formatRelative(job.made_at)})</dd></div>
            <Holds label="It holds" held={job.in_backup} />
            <Holds label="There now" held={job.now} />
          </dl>
          <div><strong>What will happen</strong>
            <ul className="plainList">
              <li>All mail, folders, calendars, contacts and files of this mailbox become those of the backup.</li>
              <li>What is there now is not deleted. It is moved into a folder beside the mailbox on this server, and you are told which. Mail that came after the backup is only there then, and backups leave that folder out.</li>
              <li>The password, aliases, quota and other mailboxes stay as they are.</li>
              <li>Mail programs load the mailbox again, which can take a while.</li>
            </ul>
          </div>
          {!job.enough && <div className="notice warn"><AlertTriangle size={18} /><p>There is not enough room: only {formatBytes(job.free)} are free on the disk with the mail. Make room, then look again.</p></div>}
          <div className="heroActions">
            <Action className="button dangerSolid" off={!job.enough} onClick={restore}><Undo2 size={16} />Restore this mailbox</Action>
            {close('Cancel')}
          </div>
        </>
      )}
      {job.state === 'done' && (
        <>
          <p><CheckCircle2 size={16} className="okText" aria-hidden="true" /> {job.messages ? `It is as it was in the backup, with ${plural(job.messages, 'message')}.` : 'It is as it was in the backup, which has no messages in it.'}</p>
          {job.aside.length > 0 && <><p>What was there before is in this folder. Mail that came after the backup is only there, and backups leave the folder out. Delete it when nobody needs anything from it.</p><Commands commands={job.aside} /></>}
          {close('Close')}
        </>
      )}
      {job.state === 'failed' && (
        <>
          <p className="errorText"><OctagonAlert size={16} aria-hidden="true" /> {job.error}</p>
          {close('Close')}
        </>
      )}
    </div>
  );
}

function RestoreAccount({ view, chosen, onChoose, onChanged }: { view: Backups; chosen: string; onChoose: (backup: string) => void; onChanged: () => void }) {
  const { run } = useFeedback();
  const accounts = useResource(() => api<Account[]>('/api/accounts').catch(() => [] as Account[]), [], undefined, 'accounts');
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState(false);
  const listId = useId();
  if (view.restore) return <RestoreState job={view.restore} onChanged={onChanged} />;
  if (!view.backups.length) return <Empty>There is no backup to restore from yet.</Empty>;
  const backup = view.backups.some((one) => one.name === chosen) ? chosen : view.backups[0].name;

  async function look(event: React.FormEvent) {
    event.preventDefault();
    if (busy || !address.trim()) return;
    setBusy(true);
    if (await run(() => api('/api/backups/look', 'POST', { backup, address: address.trim() }))) setAddress('');
    setBusy(false);
    onChanged();
  }

  return (
    <form className="formStack padded" onSubmit={look}>
      <Field label="Backup">
        <select value={backup} onChange={(event) => onChoose(event.target.value)}>
          {view.backups.map((one) => <option key={one.name} value={one.name}>{formatDate(one.made_at)} ({formatBytes(one.bytes)})</option>)}
        </select>
      </Field>
      <Field label="Mailbox" hint="It must exist here. Create a deleted one again first, with the same address.">
        <input value={address} onChange={(event) => setAddress(event.target.value)} list={listId} type="email" autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="ann@example.com" required />
      </Field>
      <datalist id={listId}>{(accounts.data || []).map((account) => <option key={account.address} value={account.address} />)}</datalist>
      <Action className="button" type="submit" off={busy}>{busy ? 'Looking…' : 'Show what would happen'}</Action>
    </form>
  );
}

export function BackupsPage() {
  const { run } = useFeedback();
  const backups = useResource(() => api<Backups>('/api/backups'), [], 30000, 'backups');
  const [chosen, setChosen] = useState('');
  // Since when a backup was asked for, and how the last one had gone then.
  const [asked, setAsked] = useState<{ at: number; before: string } | null>(null);
  const view = backups.data;
  const outcome = JSON.stringify([view?.last?.last_success, view?.last?.last_failure]);
  const begun = Boolean(view?.running) || (asked !== null && asked.before !== outcome);
  const late = asked !== null && !begun && Date.now() - asked.at > STARTS_WITHIN;
  const restoring = view?.restore?.state === 'looking' || view?.restore?.state === 'restoring';
  const follow = Boolean(view?.running) || (asked !== null && !late) || restoring;

  useEffect(() => {
    if (begun) setAsked(null);
  }, [begun]);
  useEffect(() => {
    if (!follow) return;
    const id = window.setInterval(() => backups.reload(), 1500);
    return () => {
      window.clearInterval(id);
      // What other pages say about backups.
      invalidate('checkup');
      invalidate('alerts');
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [follow]);

  async function start() {
    const before = outcome;
    if (await run(() => api('/api/backups/run', 'POST', {}))) setAsked({ at: Date.now(), before });
    backups.reload();
  }

  if (backups.error && !view) return <ErrorBanner error={backups.error} />;
  if (!view) return <Empty>Loading backups…</Empty>;

  const { last, running } = view;
  const failed = Boolean(last?.last_failure);
  const waiting = asked !== null && !late;
  return (
    <div className="certificatesPage">
      <div className="systemHero">
        <div>
          <span className={`statusDot ${failed ? 'error' : !last?.last_success ? 'off' : view.nightly ? 'ok' : 'warn'}`} />
          <strong>{failed ? 'The last backup failed' : last?.last_success ? `Last backup ${formatRelative(last.last_success)}` : 'No backup is known'}</strong>
          <p>
            {failed ? <>{last!.reason} {last!.last_success ? `The last one that worked was ${formatRelative(last!.last_success)}.` : 'None has worked so far.'}</>
              : last?.last_success ? 'It holds all mail, accounts and settings of this server.'
                : 'If the disk fails, all mail, accounts and settings are lost.'}
          </p>
        </div>
        {view.can_start && (
          <div className="heroActions">
            <Action className="button primary" off={Boolean(running) || waiting} onClick={start}><DatabaseBackup size={16} />{running && running.phase !== 'restoring' ? 'Backing up…' : waiting ? 'Starting…' : 'Back up now'}</Action>
          </div>
        )}
      </div>

      <ErrorBanner error={backups.error} />
      {running && running.phase !== 'restoring' && <Panel title="Backup under way" subtitle={`Started ${formatRelative(running.started_at)}. Everything goes on working meanwhile, and you can leave this page.`}><div role="status"><Progress label={phases[running.phase]} done={running.done} total={running.total} /></div></Panel>}
      {late && <div className="notice warn"><AlertTriangle size={18} /><div><p>The backup has not started yet. While services are being restarted, it waits for that. Otherwise, this says why, on the server:</p><Commands commands={['sudo systemctl status rmail_restart.path rmail_backup.service']} /></div></div>}
      {view.unreadable && <div className="notice warn"><AlertTriangle size={18} /><p>The console cannot look into the folder. {view.unreadable}</p></div>}

      <section className="grid even">
        <Panel title="How it stands"><Standing view={view} /></Panel>
        <Panel title="Restore one mailbox" subtitle="You see what would happen before anything is changed.">
          <RestoreAccount view={view} chosen={chosen} onChoose={setChosen} onChanged={backups.reload} />
        </Panel>
      </section>

      {(!view.nightly || !view.can_start || failed) && (
        <Panel title="At the command line" subtitle="The console has no right to do this itself.">
          <div className="backupCommands">
            {!view.nightly && <div><p>Turn on the nightly backup. One of each of the last seven days is kept, so there has to be room for them.</p><Commands commands={['sudo systemctl enable --now rmail_backup.timer']} /></div>}
            {!view.can_start && <div><p>Make a backup now.</p><Commands commands={['sudo systemctl start rmail_backup.service']} /></div>}
            {failed && <div><p>Read why the last one failed.</p><Commands commands={['sudo journalctl -u rmail_backup -n 50']} /></div>}
          </div>
        </Panel>
      )}

      <Panel title="Backups on this server" subtitle="They hold all mail, password hashes and keys, so the console does not offer them for download.">
        {!view.backups.length ? <Empty>There is none in this folder yet.</Empty> : (
          <div className="tableScroll">
            <table className="cardTable">
              <thead><tr><th>Made</th><th>File</th><th className="num">Size</th></tr></thead>
              <tbody>
                {view.backups.map((one) => (
                  <tr key={one.name}>
                    <td className="cardTitle nowrap" title={formatDate(one.made_at)}><strong>{formatRelative(one.made_at)}</strong></td>
                    <td><code>{one.name}</code></td>
                    <td className="num nowrap" data-label="Size">{formatBytes(one.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {view.moved_aside.length > 0 && (
        <Panel title="Moved aside by restores" subtitle="What was there before a restore. No backup contains these folders. Delete one on the server when nobody needs anything from it.">
          <div className="tableScroll">
            <table className="cardTable">
              <thead><tr><th>Restored</th><th>Mailbox</th><th>Folder</th></tr></thead>
              <tbody>
                {view.moved_aside.map((one) => (
                  <tr key={one.path}>
                    <td className="cardTitle nowrap" title={formatDate(one.at)}><strong>{formatRelative(one.at)}</strong></td>
                    <td data-label="Mailbox">{one.account ?? 'The whole server'}</td>
                    <td><Commands commands={[one.path]} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      <Panel title="Restore the whole server" subtitle="Only at the command line, with the services stopped.">
        <div className="backupCommands">
          <p>What is there now is moved aside, not deleted, so there has to be room for both. Nobody can read or receive mail until the services run again.</p>
          {view.full_restore ? <Commands commands={view.full_restore} /> : <p className="muted">The commands are shown here once there is a backup.</p>}
        </div>
      </Panel>
    </div>
  );
}
