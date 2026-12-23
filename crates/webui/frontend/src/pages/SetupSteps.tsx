import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, CircleDashed, Dices, Download, FlaskConical, HelpCircle, LockKeyhole, Mail, RefreshCw, Save, Search, Send, XCircle } from 'lucide-react';
import { api, ApiError, Certificates, Check, DnsCheck, errorMessage, GuideDomain, SettingsView } from '../api';
import { messageHistory, Recipient } from '../api/messages';
import { Action, AppLink, CopyButton, Empty, ErrorBanner, Field, formatRelative, generatePassword, IconButton, invalidate, plural, useFeedback, useResource } from '../ui';
import { AdminTwoFactorPanel } from './AdminTwoFactor';
import { RunLog } from './Certificates';
import { messagePath } from './Messages';
import { Command, shown, StepProps } from './SetupGuide';

/** What the settings are, with the default for those that are not set. */
function valueOf(settings: SettingsView | null, key: string): unknown {
  const setting = settings?.settings.find((it) => it.key === key);
  return setting?.value ?? setting?.default ?? null;
}

const wellFormed = (address: string) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(address.trim());

/** The part of a step where something is done. The checks below it say the rest. */
export function StepBody(props: StepProps) {
  switch (props.step.step) {
    case 'two_factor': return <div className="setupBody"><AdminTwoFactorPanel onChange={props.reload} /></div>;
    case 'name': return <NameStep {...props} />;
    case 'services': return <ServicesStep {...props} />;
    case 'certificate': return <CertificateStep {...props} />;
    case 'domain': return <DomainStep {...props} />;
    case 'dkim': return <DkimStep {...props} />;
    case 'dns': return <DnsStep {...props} />;
    case 'filter': return <FilterStep {...props} />;
    case 'backup': return <BackupStep {...props} />;
    case 'test': return <TestStep {...props} />;
  }
}

/** What is said after asking again, which the server does only when the last answer is not from just now. */
function asked(done: string, before: number | null, after: number | null): string {
  const recent = after !== null && after === before && Date.now() / 1000 - after < 20;
  return recent ? `That was done ${formatRelative(after)}, and the answer is the one from then. You can ask again after 15 seconds.` : done;
}

function LookUp({ act, busy, guide, what }: Pick<StepProps, 'act' | 'busy' | 'guide'> & { what: string }) {
  return (
    <div className="setupAsk">
      <Action className="button" off={busy} onClick={() => act('check', { ask: 'dns' }, (after) => asked('Looked up', guide.looked_up_at, after.looked_up_at))}><RefreshCw size={16} className={busy ? 'spin' : ''} />Look it up now</Action>
      <small>{what} {guide.looked_up_at ? `Last asked ${formatRelative(guide.looked_up_at)}.` : 'Not asked yet.'}</small>
    </div>
  );
}

function NameStep({ guide, settings, busy, act }: StepProps) {
  const set = valueOf(settings, 'global.hostname');
  const [draft, setDraft] = useState<string | null>(null);
  const name = draft ?? (typeof set === 'string' ? set : guide.hostname.includes('.') ? guide.hostname : '');
  // As the server takes it; what else is wrong with it, it says itself.
  const trimmed = name.trim().toLowerCase().replace(/\.$/, '');
  const full = /^[^\s.:/@]+(\.[^\s.:/@]+)+$/.test(trimmed) && !/^[\d.]+$/.test(trimmed);
  const [trouble, setTrouble] = useState('');
  const input = useRef<HTMLInputElement>(null);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setTrouble('');
    const refused = (why: string) => {
      setTrouble(why);
      input.current?.focus();
    };
    if (await act('settings', { step: 'name', revision: settings!.revision, changes: { 'global.hostname': name } }, 'Name saved', refused)) setDraft(null);
  }

  return (
    <div className="setupBody">
      <form className="formStack" onSubmit={save}>
        <Field label="The server's full name" hint="A name under a domain of yours that only this server has, usually mail.your-domain. It does not change how you open this console." error={trouble}>
          <input ref={input} value={name} onChange={(event) => { setDraft(event.target.value); setTrouble(''); }} placeholder="mail.example.com" autoCapitalize="none" autoComplete="off" spellCheck={false} maxLength={300} />
        </Field>
        {guide.domains.length > 0 && trimmed !== guide.hostname && <p className="setupNote">The MX and other records of your domains lead to {guide.hostname}. They have to be changed to the new name too, and the certificate has to be requested again.</p>}
        <Action type="submit" className="button primary" off={busy || !settings || !trimmed || trimmed === set}><Save size={16} />Save the name</Action>
      </form>
      <h3>In DNS</h3>
      <ol className="setupList">
        <li>Where you manage the domain, add an <b>A</b> record for <code>{full ? trimmed : 'the name'}</code> with this server's IPv4 address, and an <b>AAAA</b> record if it has an IPv6 address.</li>
        <li>Where you rent the server, set the <b>reverse DNS</b> (PTR) of the address to the same name. Some providers do this in their panel, others when you write to them, so ask early.</li>
      </ol>
      <LookUp act={act} busy={busy} guide={guide} what="Asks the DNS server this machine is set to use for the name and its addresses." />
      <h3>Sending mail out</h3>
      <p>Many providers block outgoing port 25 until you ask them to open it. Without it nothing can be delivered to others.</p>
      <div className="setupAsk">
        <Action className="button" off={busy} onClick={() => act('check', { ask: 'others' }, (after) => asked('Tested', guide.tested_at, after.tested_at))}><Search size={16} />Test port 25 and blocklists</Action>
        <small>Connects to the mail servers of gmail.com and outlook.com on port 25 and hangs up without sending anything, and asks Spamhaus, SpamCop, Barracuda and PSBL over DNS whether they list this server's address. Once there is a domain, the console repeats this every half hour. {guide.tested_at ? `Last tested ${formatRelative(guide.tested_at)}.` : 'Not tested yet.'}</small>
      </div>
    </div>
  );
}

function ServicesStep({ guide, busy, act }: StepProps) {
  const { confirm } = useFeedback();
  const now = guide.presets.find((preset) => !Object.keys(preset.changes).length);
  const [picked, setPicked] = useState<string | null>(null);
  const preset = guide.presets.find((it) => it.preset === (picked ?? now?.preset ?? 'apps'))!;
  const same = !Object.keys(preset.changes).length;
  const ports = preset.ports.map((it) => it.port).join(',');

  async function apply() {
    const ok = !preset.closes.length || await confirm({
      title: 'Close ports?',
      message: <><p>Whoever uses these now can no longer connect once the services are restarted:</p><ul className="setupList">{preset.closes.map((it) => <li key={it.port}>{it.port}: {it.what}</li>)}</ul></>,
      confirmLabel: 'Set it this way',
    });
    if (ok) await act('preset', { preset: preset.preset, revision: guide.revision }, 'Saved. Restart the services to use it.');
  }

  return (
    <div className="setupBody">
      <fieldset className="setupChoices">
        <legend>How do people read their mail?</legend>
        {guide.presets.map((it) => (
          <label key={it.preset} className={it.preset === preset.preset ? 'active' : ''}>
            <input type="radio" name="preset" checked={it.preset === preset.preset} onChange={() => setPicked(it.preset)} />
            <span><b>{it.title}</b>{it.recommended && <span className="badge recommended">Recommended</span>}{it === now && <span className="badge">Set now</span>}<small>{it.text}</small></span>
          </label>
        ))}
      </fieldset>
      <div aria-live="polite">
        <h3>{same ? 'Others can connect to' : 'Others can then connect to'}</h3>
        <ul className="setupPorts">
          {preset.ports.map((it) => <li key={it.port}><code>{it.port}</code> {it.what}{preset.opens.includes(it.port) && <span className="badge">New</span>}</li>)}
        </ul>
        {preset.closes.length > 0 && <p><b>Closed:</b> {preset.closes.map((it) => `${it.port} (${it.what})`).join(', ')}</p>}
        {preset.left_out.map((why) => <div className="notice warn" key={why}><AlertTriangle size={18} /><p>{why}</p></div>)}
        {!same && preset.dismisses.length > 0 && <p className="setupNote">The advice to open ports for mail apps is set aside with it.</p>}
      </div>
      <Action className="button primary" off={busy || same} onClick={apply}>{same ? 'The server is set this way' : 'Set it this way'}</Action>
      <p className="setupNote">The console stays where it is: no choice here changes its address. Nothing opens or closes until the services are restarted.</p>
      {preset.ports.length > 0 && (
        <>
          <h3>Open the same ports in the firewall</h3>
          <p>rMail cannot do that. If your provider has a firewall of its own, open them there too. With <code>ufw</code> on this server:</p>
          <Command value={`sudo ufw allow ${ports}/tcp`} />
        </>
      )}
    </div>
  );
}

function CertificateStep({ guide, settings, busy, act, reload, go, navigate }: StepProps) {
  const { run } = useFeedback();
  const overview = useResource(() => api<Certificates>('/api/certificates'), [], 10000);
  const [email, setEmail] = useState<string | null>(null);
  const [agreed, setAgreed] = useState(false);
  const [asking, setAsking] = useState(false);
  const view = overview.data;
  const running = Boolean(view?.running) || asking;
  const { reload: look } = overview;

  useEffect(() => {
    if (!running) return;
    const id = window.setInterval(() => { look().then(() => setAsking(false)); }, 2000);
    return () => {
      window.clearInterval(id);
      invalidate('settings');
      reload();
    };
  }, [running, look, reload]);

  if (!view || !settings) return <ErrorBanner error={overview.error} />;
  const stored = valueOf(settings, 'acme.email');
  const address = email ?? (typeof stored === 'string' ? stored : '');
  const ca = valueOf(settings, 'acme.ca');
  const staging = ca === 'letsencrypt-staging';
  const letsEncrypt = ca === 'letsencrypt' || staging;
  const authority = staging ? "Let's Encrypt's test system" : letsEncrypt ? "Let's Encrypt" : view.directory ?? 'the certificate authority';
  const overHttp = view.challenge === 'http-01';
  const no80 = overHttp && !view.http_listeners.some((it) => it.endsWith(':80'));

  async function request(dryRun: boolean) {
    const changes: Record<string, unknown> = {};
    if (address.trim() !== (stored ?? '')) changes['acme.email'] = address.trim() || null;
    if (!dryRun && !view!.enabled) changes['acme.enabled'] = true;
    if (Object.keys(changes).length && !await act('settings', { step: 'certificate', revision: settings!.revision, changes })) return;
    if (await run(() => api('/api/certificates/issue', 'POST', { dry_run: dryRun }), dryRun ? 'Test started' : 'Request started')) setAsking(true);
    else look();
  }

  return (
    <div className="setupBody">
      <p>rMail gets a certificate for <b>{view.names.join(', ') || guide.hostname}</b> free of charge from {letsEncrypt ? authority : <code>{authority}</code>} and renews it by itself. If another program looks after your certificates, enter its files under Settings instead.</p>
      {staging && <div className="notice warn"><AlertTriangle size={18} /><div><p>The test system of Let's Encrypt (staging) is chosen as the authority. Its certificates are for trying out only: browsers and mail apps do not accept them.</p><button type="button" className="button" onClick={() => navigate('certificates')}>Choose another authority</button></div></div>}
      {view.names_error && <ErrorBanner error={view.names_error} />}
      {no80 && <div className="notice warn"><AlertTriangle size={18} /><div><p>To see that the name is yours, {authority} connects to port 80 of this server, and nothing is set to answer there yet.</p><button type="button" className="button" onClick={() => go('services')}>Choose the services first</button></div></div>}
      <div className="formStack">
        <Field label="E-mail address for the authority (optional)" hint="It is told to the authority, which may write to it about problems with your certificates.">
          <input type="email" value={address} onChange={(event) => setEmail(event.target.value)} placeholder="you@example.com" maxLength={254} />
        </Field>
        <label className="checkLabel"><input type="checkbox" checked={agreed} onChange={(event) => setAgreed(event.target.checked)} /> I accept the terms of {letsEncrypt ? <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">Let's Encrypt</a> : 'the authority'}</label>
        <div className="buttonRow">
          <Action className="button" off={busy || running || !agreed} onClick={() => request(true)}><FlaskConical size={16} />Try it first</Action>
          <Action className="button primary" off={busy || running || !agreed} onClick={() => request(false)}><LockKeyhole size={16} />{running ? 'Asking…' : 'Get the certificate'}</Action>
        </div>
      </div>
      <p className="setupNote">Both contact {authority}{letsEncrypt && !staging && ' (the trial its test system)'}{overHttp ? ', which then connects to port 80 here' : ', and your DNS provider for the proof that the name is yours'}. The trial installs nothing. “Get the certificate” also turns on renewal, which asks again by itself when the certificate runs out; you can turn that off on the Certificates page. After the first certificate the services need one restart.</p>
      {view.status.last_run && <div className="setupLog" aria-live="polite"><RunLog view={view} /></div>}
    </div>
  );
}

function DomainStep({ guide, busy, act, reload, navigate }: StepProps) {
  const { run } = useFeedback();
  const suggestion = guide.hostname.split('.').slice(1).join('.');
  const [address, setAddress] = useState('');
  const [password, setPassword] = useState('');
  const [visible, setVisible] = useState(false);
  const [roles, setRoles] = useState(true);
  const [saving, setSaving] = useState(false);
  const [made, setMade] = useState<{ address: string; password: string } | null>(null);
  const [another, setAnother] = useState(false);
  const domain = address.trim().toLowerCase().split('@')[1] ?? '';
  const first = guide.domains.length === 0;

  async function create(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    const mailbox = address.trim().toLowerCase();
    if (await run(() => api('/api/accounts', 'POST', { address: mailbox, password }), 'Mailbox created')) {
      setMade({ address: mailbox, password });
      setAnother(false);
      setAddress('');
      setPassword('');
      setVisible(false);
      invalidate('accounts');
      if (roles) await act('role-addresses', { domain, mailbox });
    }
    reload();
    setSaving(false);
  }

  return (
    <div className="setupBody">
      {guide.domains.map((it) => <Roles key={it.name} domain={it} busy={busy} act={act} />)}
      {made && (
        <div className="setupItem" role="status">
          <p><b>{made.address} is ready.</b> Sign in with the whole address. The password can be copied until you leave this step.</p>
          <CopyButton value={made.password} label="Copy the password" text="Copy the password" />
        </div>
      )}
      {(first && !made) || another ? (
        <form className="formStack" onSubmit={create}>
          <Field label="Address" hint={domain ? `Mail for ${domain} is then handled here.` : 'The first one is usually your own.'}>
            <input type="email" value={address} onChange={(event) => setAddress(event.target.value)} placeholder={`you@${suggestion.includes('.') ? suggestion : 'example.com'}`} autoCapitalize="none" autoComplete="off" spellCheck={false} maxLength={254} required />
          </Field>
          <Field label="Password" hint="Only a scrambled form is stored. You can copy it now.">
            <div className="inputRow">
              <input aria-label="Password" type={visible ? 'text' : 'password'} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="new-password" required />
              <IconButton label="Generate a password" onClick={() => { setPassword(generatePassword()); setVisible(true); }}><Dices size={15} /></IconButton>
              <CopyButton value={password} label="Copy the password" />
            </div>
          </Field>
          <label className="checkLabel"><input type="checkbox" checked={roles} onChange={(event) => setRoles(event.target.checked)} /> Have postmaster@ and abuse@ delivered there too, as every domain needs them</label>
          <Action type="submit" className="button primary" off={busy || saving || !wellFormed(address) || password.length < 8}><Mail size={16} />{first ? 'Add the domain and mailbox' : 'Add another mailbox'}</Action>
        </form>
      ) : (
        <div className="buttonRow">
          <button type="button" className="button" onClick={() => setAnother(true)}><Mail size={16} />Add another mailbox</button>
          <button type="button" className="button" onClick={() => navigate('accounts')}>All mailboxes</button>
        </div>
      )}
      <p className="setupNote">To take it back, delete the mailbox under Mailboxes and the aliases under Routing.</p>
    </div>
  );
}

function Roles({ domain, busy, act }: { domain: GuideDomain; busy: boolean; act: StepProps['act'] }) {
  const [mailbox, setMailbox] = useState('');
  const to = mailbox || domain.mailboxes[0] || '';
  return (
    <div className="setupItem">
      <span><b>{domain.name}</b> <span className="muted">{plural(domain.mailboxes.length, 'mailbox', 'mailboxes')}</span></span>
      {domain.missing_roles.length > 0 && domain.mailboxes.length > 0 && (
        <div className="formStack">
          <Field label={`Deliver ${domain.missing_roles.join(' and ')} to`}>
            <select value={to} onChange={(event) => setMailbox(event.target.value)}>{domain.mailboxes.map((it) => <option key={it}>{it}</option>)}</select>
          </Field>
          <Action className="button primary" off={busy} onClick={() => act('role-addresses', { domain: domain.name, mailbox: to }, 'Added')}>Add {domain.missing_roles.length === 1 ? 'the alias' : 'both aliases'}</Action>
        </div>
      )}
    </div>
  );
}

function DkimStep({ guide, busy, reload, navigate }: StepProps) {
  const { run } = useFeedback();
  const [name, setName] = useState('rmail');
  const [making, setMaking] = useState('');

  async function make(domain: string) {
    setMaking(domain);
    if (await run(() => api('/api/dkim', 'POST', { domain, selector: name.trim(), algorithm: 'rsa' }), 'Key created. Mail is signed from now on.')) invalidate('discovery');
    setMaking('');
    reload();
  }

  const without = guide.domains.filter((domain) => !domain.has_key);
  return (
    <div className="setupBody">
      <p>rMail makes the key and keeps the secret half to itself. The other half goes into DNS with the records of the next step; until it is there, others cannot verify the signature, which does no harm.</p>
      {without.length > 0 && (
        <Field label="Name of the key" hint="Any short name. Take another one if you have a DKIM key called “rmail” in DNS already, which belongs to another server.">
          <input value={name} onChange={(event) => setName(event.target.value)} pattern="[A-Za-z0-9][A-Za-z0-9.\-]*" autoCapitalize="none" spellCheck={false} maxLength={63} required />
        </Field>
      )}
      {guide.domains.map((domain) => (
        <div className="setupItem row" key={domain.name}>
          <span><b>{domain.name}</b> <span className="muted">{domain.has_key ? 'is signed' : 'is not signed'}</span></span>
          {domain.has_key
            ? <CheckCircle2 size={18} className="ok" aria-hidden="true" />
            : <Action className="button primary" off={busy || making !== '' || !/^[a-z0-9][a-z0-9.-]*$/i.test(name.trim())} onClick={() => make(domain.name)}>{making === domain.name ? 'Creating…' : 'Create the key'}<span className="visuallyHidden"> for {domain.name}</span></Action>}
        </div>
      ))}
      <p className="setupNote">Keys can be deleted or replaced under <button type="button" className="linkButton" onClick={() => navigate('domains')}>Domains &amp; DNS</button>.</p>
    </div>
  );
}

const recordLooks = {
  ok: { icon: CheckCircle2, tone: 'ok', label: 'Found' },
  improve: { icon: CheckCircle2, tone: 'ok', label: 'Found, can be better' },
  missing: { icon: CircleDashed, tone: 'warn', label: 'Not visible yet' },
  different: { icon: AlertTriangle, tone: 'error', label: 'Something else is there' },
  problem: { icon: XCircle, tone: 'error', label: 'Wrong' },
  unknown: { icon: HelpCircle, tone: '', label: 'Not known' },
};

function DnsRecordCard({ record, asked }: { record: DnsCheck; asked: boolean }) {
  const { icon: Icon, tone, label } = recordLooks[record.status];
  return (
    <li>
      <div className="setupRecordHead"><Icon size={18} className={tone} aria-hidden="true" /><b>{record.type}</b><span className="muted">{asked ? label : 'Not looked up yet'}</span></div>
      <dl>
        <div><dt>Name</dt><dd><code>{record.name}</code><CopyButton value={record.name} label={`Copy the name of the ${record.type} record`} /></dd></div>
        <div><dt>Value</dt><dd><code>{record.value}</code><CopyButton value={record.value} label={`Copy the value of the ${record.type} record`} /></dd></div>
      </dl>
      {asked && record.status !== 'ok' && record.status !== 'missing' && record.detail && <p>{record.detail}</p>}
      {asked && record.published.length > 0 && !['ok', 'improve'].includes(record.status) && <p>In DNS now: <code>{record.published.join(' · ')}</code></p>}
    </li>
  );
}

function DnsStep({ guide, busy, act, go }: StepProps) {
  return (
    <div className="setupBody">
      <p>Enter these where you manage the domain, usually where you registered it. Some providers want the name without the domain at its end, and only <code>@</code> for the domain itself. The number at the beginning of an MX record is its priority, which may have a field of its own.</p>
      <LookUp act={act} busy={busy} guide={guide} what="Asks the DNS server this machine is set to use for every record below." />
      {guide.domains.map((domain) => {
        const needed = domain.records.filter((record) => record.need === 'required');
        const later = domain.records.filter((record) => record.need !== 'required');
        const missing = domain.looked_up && needed.some((record) => record.status === 'missing');
        return (
          <section key={domain.name} className="setupDomain" aria-label={domain.name}>
            <div className="setupItem row">
              <h3>{domain.name}</h3>
              <a className="button small" href={`/api/discovery/zone?domain=${encodeURIComponent(domain.name)}`} download={`${domain.name}.zone`}><Download size={15} />All as a zone file</a>
            </div>
            {missing && <p className="banner info">A record is not visible yet. If you just added it, that is normal: it can take from a few minutes to a day until everyone sees it. You can go on with the next step and look again later.</p>}
            {!domain.has_key && <p className="setupNote">There is no signing key for this domain yet, so its record is not in the list. <button type="button" className="linkButton" onClick={() => go('dkim')}>Create one</button></p>}
            <ul className="setupRecords">{needed.map((record) => <DnsRecordCard key={`${record.type} ${record.name} ${record.value}`} record={record} asked={domain.looked_up} />)}</ul>
            {later.length > 0 && (
              <details>
                <summary>{plural(later.length, 'record')} that can wait: encryption reports and automatic setup of apps</summary>
                <ul className="setupRecords">{later.map((record) => <DnsRecordCard key={`${record.type} ${record.name} ${record.value}`} record={record} asked={domain.looked_up} />)}</ul>
              </details>
            )}
          </section>
        );
      })}
    </div>
  );
}

type Scanner = { address: string; error: string | null };
const SPAMHAUS = 'zen.spamhaus.org';
const DAILY = 'security.submission_max_messages_per_user_per_day';

function FilterStep({ settings, busy, act }: StepProps) {
  const { run } = useFeedback();
  const [scanners, setScanners] = useState<{ rspamd: Scanner; clamav: Scanner } | null>(null);
  const [looking, setLooking] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, boolean>>({});
  const [limit, setLimit] = useState('');
  if (!settings) return <Empty>Loading settings…</Empty>;
  const zones = (valueOf(settings, 'security.dnsbl_zones') as string[] | null) ?? [];
  const daily = Number(valueOf(settings, DAILY) ?? 0);
  const on = (key: string) => (key === 'security.dnsbl_zones' ? zones.length > 0 : key === DAILY ? daily > 0 : valueOf(settings, key) === true);
  // What does not depend on anything else is suggested; what asks others or
  // delays mail is left to choose.
  const suggested = ['global.enforce_dmarc', 'security.submission_require_from_alignment', DAILY];
  const wants = (key: string) => drafts[key] ?? (on(key) || suggested.includes(key));
  const count = Math.max(1, Math.floor(Number(limit || daily || 500)) || 1);

  const choices: { key: string; label: string; text: string; scanner?: Scanner }[] = [
    { key: 'security.rspamd_enabled', label: 'Score mail with rspamd', text: 'Spam goes to the Junk folder. rspamd is a program of its own that has to be installed on this server.', scanner: scanners?.rspamd },
    { key: 'security.clamav_enabled', label: 'Look for viruses with ClamAV', text: 'Also a program of its own, which needs about 2 GB of memory.', scanner: scanners?.clamav },
    { key: 'security.dnsbl_zones', label: 'Refuse mail from known spam senders', text: `Needs no program. For every server that connects, ${SPAMHAUS} is asked over DNS about its address. Free for small, non-commercial servers, and it does not answer the large public DNS servers.` },
    { key: 'security.greylist_enabled', label: 'Let unknown senders try twice', text: 'Needs no program and asks nobody. The first message from somebody new arrives some minutes late; most spam programs never come back.' },
    { key: 'global.enforce_dmarc', label: 'Act on forged mail', text: 'Mail that pretends to be from a domain is refused or put in Junk when that domain asks for it. Mail that a mailing list changed on the way can be hit too.' },
    { key: 'security.submission_require_from_alignment', label: 'Nobody can write as somebody else', text: 'The sender address has to be the account\'s own or one of its aliases.' },
    { key: DAILY, label: 'Limit how much one account sends', text: 'So that a stolen password cannot send spam all day. Plenty for people; more is needed for newsletters.' },
  ];
  const changes: Record<string, unknown> = {};
  for (const { key } of choices) {
    if (key === DAILY) {
      const next = wants(key) ? count : 0;
      if (next !== daily) changes[key] = next || null;
    } else if (wants(key) !== on(key)) {
      changes[key] = key === 'security.dnsbl_zones' ? (wants(key) ? [SPAMHAUS] : []) : wants(key);
    }
  }
  const changed = Object.keys(changes);

  async function look() {
    setLooking(true);
    await run(async () => setScanners(await api('/api/setup-guide/scanners', 'POST', {})));
    setLooking(false);
  }

  async function save() {
    if (await act('settings', { step: 'filter', revision: settings!.revision, changes }, 'Saved. Restart smtpd to use it.')) {
      setDrafts({});
      setLimit('');
    }
  }

  return (
    <div className="setupBody">
      <div className="setupAsk">
        <Action className="button" off={looking} onClick={look}><Search size={16} />{looking ? 'Looking…' : 'Look for rspamd and ClamAV'}</Action>
        <small>Connects to the addresses they are set to, normally on this server. To install rspamd: <code>sudo apt install rspamd redis-server</code></small>
      </div>
      <fieldset className="setupChoices">
        <legend>Choose at least one of the first four against spam</legend>
        {choices.map(({ key, label, text, scanner }) => {
          // Mail is put off while a scanner that is on does not answer.
          const needsLook = (key.includes('rspamd') || key.includes('clamav')) && !on(key) && (!scanner || scanner.error !== null);
          return (
            <label key={key} className={wants(key) ? 'active' : ''}>
              <input type="checkbox" checked={wants(key)} disabled={needsLook && !wants(key)} onChange={(event) => setDrafts((all) => ({ ...all, [key]: event.target.checked }))} />
              <span>
                <b>{label}</b>{on(key) && <span className="badge">On</span>}
                <small>{text}</small>
                {scanner && <small className={scanner.error ? 'errorText' : ''}>{scanner.error ? `Does not answer at ${scanner.address}: ${scanner.error}` : `Answers at ${scanner.address}`}</small>}
                {key === DAILY && wants(key) && <span className="inputRow"><input type="number" min={1} max={1000000} aria-label="Messages a day" value={limit || String(daily || 500)} onChange={(event) => setLimit(event.target.value)} /> messages a day</span>}
              </span>
            </label>
          );
        })}
      </fieldset>
      {changed.length > 0 && (
        <div>
          <b>This will change:</b>
          <ul className="setupList">{changed.map((key) => <li key={key}>{choices.find((it) => it.key === key)!.label}: {shown(changes[key] ?? false)}</li>)}</ul>
        </div>
      )}
      <Action className="button primary" off={busy || !changed.length} onClick={save}><Save size={16} />{changed.length ? `Save ${plural(changed.length, 'change')}` : 'Nothing to change'}</Action>
    </div>
  );
}

function BackupStep({ step, busy, act, navigate }: StepProps) {
  const check = step.checks.find((it) => it.id === 'backup');
  const elsewhere = check?.result === 'advice' && !check.dismissed;
  return (
    <div className="setupBody">
      <p>Backups are made by the system's own timer, which the console may not turn on. Run this on the server; the first line turns on the nightly backup, the second makes one now:</p>
      <Command value="sudo systemctl enable --now rmail_backup.timer" />
      <Command value="sudo systemctl start rmail_backup.service" />
      <p className="setupNote">They are kept in <code>/var/backups/rmail</code>, on the same machine as the mail. To send a copy elsewhere as well, set up <button type="button" className="linkButton" onClick={() => navigate('settings', { find: 'backup_upload' })}>Backup upload</button>. To turn it off again: <code>sudo systemctl disable --now rmail_backup.timer</code></p>
      {elsewhere && <p><Action className="button" off={busy} onClick={() => act('dismiss', { id: 'backup', dismissed: true }, 'Noted')}>I back up this server in another way</Action></p>}
    </div>
  );
}

function TestStep({ step, guide, settings, reload, go }: StepProps) {
  const { run } = useFeedback();
  const mailboxes = guide.domains.flatMap((domain) => domain.mailboxes);
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [sent, setSent] = useState<{ id: string; to: string; signed: boolean } | null>(null);
  const [refused, setRefused] = useState('');
  const [state, setState] = useState<Recipient | null>(null);
  const [trouble, setTrouble] = useState('');
  const [sending, setSending] = useState(false);
  const sender = from || mailboxes[0] || '';
  const received = step.checks.find((check) => check.id === 'inbound_received');
  const delivered = step.checks.find((check) => check.id === 'outbound_delivered');
  // Done, but by a message from longer ago than the check looks back.
  const before = (check?: Check) => step.state === 'done' && check?.result === 'not_checked';
  const reached = step.better.find((check) => check.id === 'inbound_reachable');
  const over = state !== null && state.outcome !== 'waiting';
  const taken = state?.outcome === 'delivered';

  useEffect(() => {
    if (!sent || over) return;
    const look = () => messageHistory(sent.id)
      .then(({ message }) => {
        const next = message?.recipients[0] ?? null;
        setState(next);
        setTrouble('');
        if (next?.outcome === 'delivered') reload();
      })
      // Not in the history yet.
      .catch((error) => { if (!(error instanceof ApiError && error.status === 404)) setTrouble(errorMessage(error)); });
    const id = window.setInterval(look, 2000);
    return () => window.clearInterval(id);
  }, [sent, over, reload]);

  async function send(event: React.FormEvent) {
    event.preventDefault();
    const recipient = to.trim();
    setSending(true);
    setRefused('');
    await run(async () => {
      try {
        const made = await api<{ id: string; signed: boolean }>('/api/setup-guide/test-message', 'POST', { from: sender, to: recipient });
        setState(null);
        setTrouble('');
        setSent({ ...made, to: recipient });
      } catch (error) {
        if (!(error instanceof ApiError) || error.status >= 500) throw error;
        setRefused(error.message);
      }
    });
    setSending(false);
  }

  if (!mailboxes.length) return <div className="setupBody"><p className="banner info">There is no mailbox to send from yet.</p></div>;
  return (
    <div className="setupBody">
      <h3>1. Out</h3>
      {!sent && delivered?.result === 'ok' && <p><CheckCircle2 size={16} className="ok" aria-hidden="true" /> {delivered.detail}</p>}
      {!sent && before(delivered) && <p>{delivered?.detail} To see that it still works, send another one.</p>}
      <form className="formStack" onSubmit={send} noValidate>
        <Field label="From"><select value={sender} onChange={(event) => setFrom(event.target.value)}>{mailboxes.map((it) => <option key={it}>{it}</option>)}</select></Field>
        <Field label="To" hint="An address of yours at another provider. One short message goes there, from this server to theirs." error={refused}>
          <input type="email" value={to} onChange={(event) => { setTo(event.target.value); setRefused(''); }} placeholder="you@another-provider.example" autoCapitalize="none" maxLength={254} required />
        </Field>
        <Action type="submit" className="button primary" off={!wellFormed(to) || sending}><Send size={16} />Send a test message</Action>
      </form>
      {sent && (
        <div role="status" className={`setupDelivery ${taken ? 'ok' : over || state?.reason ? 'error' : ''}`}>
          {trouble ? <p>{trouble}</p>
            : taken ? <p><b>The other server took it.</b> Look for it at {sent.to}, also in the spam folder.</p>
              : over ? <p><b>It could not be delivered.</b></p>
                : state?.reason ? <p><b>Not delivered yet.</b> {state.due_at ? `It is tried again ${formatRelative(state.due_at)}.` : 'It is tried again.'}</p>
                  : <p>On its way to {sent.to}…</p>}
          {!taken && state?.reason && <p>{state.reason}</p>}
          {!sent.signed && <p>It has no signature, as the domain has no key yet. <button type="button" className="linkButton" onClick={() => go('dkim')}>Create one</button></p>}
          {state && <p><AppLink href={messagePath(sent.id)}>Everything that happened to it</AppLink></p>}
        </div>
      )}
      <h3>2. In</h3>
      <p>Now answer that message, or write to this address from the other provider:</p>
      <div className="findingCommand"><code>{sender}</code><CopyButton value={sender} label="Copy the address" /></div>
      <p role="status">{received?.result === 'ok' ? <><CheckCircle2 size={16} className="ok" aria-hidden="true" /> {received.detail}</>
        : before(received) ? <>{received?.detail} To see that it still works, send another one.</>
        : reached?.result === 'ok' ? <>{reached.detail} No message has arrived yet; this page looks every few seconds.</>
          : 'Waiting for a message from another server. This page looks every few seconds.'}</p>
      <p><AppLink href={`/messages?${new URLSearchParams({ q: sender, role: 'recipient' })}`}>What arrived for {sender}, or was turned away</AppLink></p>
      {received?.result !== 'ok' && !before(received) && valueOf(settings, 'security.greylist_enabled') === true && <p className="setupNote">Unknown senders have to try twice, as you chose, so the message itself takes some minutes to arrive.</p>}
    </div>
  );
}
