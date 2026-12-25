import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, RefreshCw, RotateCcw, Save, Search } from 'lucide-react';
import { api, Clash, Setting, SettingsView } from '../api';
import { Action, Empty, ErrorBanner, invalidate, Toggle, useFeedback, useResource, useUnsavedChanges } from '../ui';

/** Groups that are managed on a page of their own. */
const ownPage = ['acme', 'alerts'];

/** Draft edits keyed by setting key. `null` means "reset to default". */
type Drafts = Record<string, unknown>;

const isEqual = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

function listToText(value: unknown): string {
  return Array.isArray(value) ? value.join('\n') : '';
}

function textToList(text: string): string[] {
  return text.split(/[\n,]/).map((item) => item.trim()).filter(Boolean);
}

function describe(value: unknown): string {
  if (value === null || value === undefined) return 'none';
  if (Array.isArray(value)) return value.length ? value.join(', ') : 'empty';
  if (typeof value === 'boolean') return value ? 'on' : 'off';
  return String(value);
}

/** Ids that tie a setting's label and help text to its control, wherever the two are laid out. */
export function settingIds(setting: Setting) {
  return { label: `setting-label-${setting.key}`, help: `setting-help-${setting.key}`, warning: `setting-warning-${setting.key}` };
}

/** Keeps what was typed until it means something else, or a new line would be gone before there is anything in it. */
function ListInput({ value, onChange, ...rest }: { value: unknown; onChange: (value: string[]) => void } & Omit<React.TextareaHTMLAttributes<HTMLTextAreaElement>, 'value' | 'onChange'>) {
  const list = Array.isArray(value) ? (value as string[]) : [];
  const [text, setText] = useState('');
  return (
    <textarea
      {...rest}
      rows={Math.max(2, Math.min(6, list.length + 1))}
      value={isEqual(textToList(text), list) ? text : listToText(list)}
      onChange={(event) => { setText(event.target.value); onChange(textToList(event.target.value)); }}
      spellCheck={false}
    />
  );
}

/** The control alone; the page renders the label and help with the ids from `settingIds`. */
export function SettingControl({ setting, value, onChange, labels, warned }: { setting: Setting; value: unknown; onChange: (value: unknown) => void; labels?: Record<string, string>; warned?: boolean }) {
  const kind = setting.kind;
  const ids = settingIds(setting);
  const named = { 'aria-labelledby': ids.label, 'aria-describedby': warned ? `${ids.warning} ${ids.help}` : ids.help };
  const effective = value ?? setting.default;
  switch (kind.type) {
    case 'bool':
      return <Toggle label={setting.label} describedBy={ids.help} checked={Boolean(effective)} onChange={onChange} />;
    case 'integer':
      return (
        <input
          {...named}
          type="number"
          min={kind.min}
          max={kind.max}
          value={effective === null || effective === undefined ? '' : String(effective)}
          placeholder={describe(setting.default)}
          onChange={(event) => onChange(event.target.value === '' ? null : Number(event.target.value))}
        />
      );
    case 'choice':
      return (
        <select {...named} value={String(effective ?? '')} onChange={(event) => onChange(event.target.value)}>
          {effective === undefined || effective === null ? <option value="">Select…</option> : null}
          {kind.options.map((option) => <option key={option} value={option}>{labels?.[option] ?? option}</option>)}
        </select>
      );
    case 'multi_choice': {
      const selected = Array.isArray(effective) ? (effective as string[]) : [];
      return (
        <div className="chips" role="group" {...named}>
          {kind.options.map((option) => {
            const active = selected.includes(option);
            return (
              <button
                type="button"
                key={option}
                className={`chip ${active ? 'active' : ''}`}
                aria-pressed={active}
                onClick={() => onChange(active ? selected.filter((item) => item !== option) : kind.options.filter((item) => item === option || selected.includes(item)))}
              >
                {option}
              </button>
            );
          })}
        </div>
      );
    }
    case 'list':
    case 'address_list':
      return (
        <ListInput
          {...named}
          value={effective}
          placeholder={kind.type === 'address_list' ? 'One address per line, e.g. 0.0.0.0:25 and [::]:25' : 'One value per line'}
          onChange={onChange}
        />
      );
    case 'secret':
      return (
        <input
          {...named}
          type="password"
          autoComplete="new-password"
          value={typeof value === 'string' ? value : ''}
          placeholder={setting.is_set ? '•••••••• (set — type to replace)' : 'Not set'}
          onChange={(event) => onChange(event.target.value)}
        />
      );
    default:
      return (
        <input
          {...named}
          type="text"
          value={typeof effective === 'string' ? effective : ''}
          placeholder={setting.default ? describe(setting.default) : 'Not set'}
          onChange={(event) => onChange(event.target.value)}
          spellCheck={false}
        />
      );
  }
}

/** Banner listing services that must restart to apply saved settings, with a button to do it. */
export function RestartNotice({ view, onRestarted }: { view: SettingsView; onRestarted: () => void }) {
  const { run, confirm } = useFeedback();
  const [restarting, setRestarting] = useState(false);
  const restartNeeded = view.services.filter((service) => service.restart_required);
  if (restartNeeded.length === 0) return null;
  const names = restartNeeded.map((service) => service.service);

  async function restart() {
    const pending = (current: SettingsView) => current.services.some((service) => names.includes(service.service) && service.restart_required);
    const ok = await confirm({
      title: `Restart ${names.join(', ')}?`,
      message: names.includes('web')
        ? 'Active connections to these services are dropped. This console restarts too, so it is unavailable for a few seconds.'
        : 'Active connections to these services are dropped while they restart.',
      confirmLabel: 'Restart',
    });
    if (!ok) return;
    setRestarting(true);
    if (await run(() => api('/api/services/restart', 'POST'), 'Restart requested')) {
      // Services record their new revision as they come back up. Poll until
      // they all have (the console itself may be down for a moment), then
      // refresh every view that shows restart state.
      const deadline = Date.now() + 45000;
      while (Date.now() < deadline) {
        await new Promise((resolve) => window.setTimeout(resolve, 2500));
        try {
          if (!pending(await api<SettingsView>('/api/settings'))) break;
        } catch {
          // restarting; try again
        }
      }
      onRestarted();
      invalidate('settings');
    }
    setRestarting(false);
  }

  return (
    <div className="notice warn">
      <RefreshCw size={18} />
      <div>
        <strong>Restart needed to apply saved changes</strong>
        {restartNeeded.map((service) => (
          <p key={service.service}><code>{service.service}</code> — {service.pending_changes.join(', ')}</p>
        ))}
        {view.restart_available
          ? <Action className="button primary" onClick={restart} off={restarting}><RefreshCw size={16} />{restarting ? 'Restarting…' : `Restart ${names.join(', ')}`}</Action>
          : <p>Run <code>rmail_ctl service restart {names.map((name) => `--unit ${name}`).join(' ')}</code> or restart the systemd units.</p>}
      </div>
    </div>
  );
}

/** What services would be in each other's way if these drafts were saved, as the server sees it. */
function useClashes(drafts: Drafts): Clash[] {
  const [clashes, setClashes] = useState<Clash[]>([]);
  const changes = JSON.stringify(Object.fromEntries(Object.entries(drafts).filter(([key]) => /^global\.(listeners|tcp_listener)\./.test(key))));
  useEffect(() => {
    let current = true;
    const show = (found: Clash[]) => { if (current) setClashes(found); };
    // Once the typing stops; half an address is no answer to anything.
    const timer = window.setTimeout(() => api<Clash[]>('/api/settings/clashes', 'POST', { changes: JSON.parse(changes) }).then(show, () => show([])), 300);
    return () => { current = false; window.clearTimeout(timer); };
  }, [changes]);
  return clashes;
}

function ClashWarning({ clashes, id, labelOf }: { clashes: Clash[]; id: string; labelOf: (key: string) => string }) {
  if (!clashes.length) return null;
  return (
    <div className="fieldWarning" id={id} role="status">
      <AlertTriangle size={14} aria-hidden="true" />
      <div>
        {clashes.map(({ setting, address, other, other_address }) => (
          <div key={`${address} ${other} ${other_address}`}>
            {setting === other
              ? <>{address} and {other_address} take the same connections, so {labelOf(setting)} would not start with both.</>
              : address === other_address
                ? <>{labelOf(setting)} and {labelOf(other)} would both use {address}, and one of them would not start.</>
                : <>{labelOf(setting)} on {address} and {labelOf(other)} on {other_address} take the same connections, and one of them would not start.</>}
          </div>
        ))}
      </div>
    </div>
  );
}

export function SettingsPage() {
  const { run, confirm, notify } = useFeedback();
  const resource = useResource(() => api<SettingsView>('/api/settings'), [], undefined, 'settings');
  const [drafts, setDrafts] = useState<Drafts>({});
  // The setup check links here with the setting to change.
  const [filter, setFilter] = useState(() => new URLSearchParams(window.location.search).get('find') ?? '');
  const [group, setGroup] = useState<string>('all');
  const [saving, setSaving] = useState(false);
  const view = resource.data;

  // Certificate settings have their own page.
  const settings = view ? view.settings.filter((setting) => !ownPage.includes(setting.group)) : [];
  const dirtyKeys = Object.keys(drafts);
  const clashes = useClashes(drafts);
  const labelOf = (key: string) => settings.find((setting) => setting.key === key)?.label ?? key;
  useUnsavedChanges(dirtyKeys.length);

  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return settings.filter((setting) =>
      (group === 'all' || setting.group === group) &&
      (!needle || `${setting.label} ${setting.key} ${setting.help}`.toLowerCase().includes(needle)));
  }, [settings, filter, group]);

  if (resource.error) return <ErrorBanner error={resource.error} />;
  if (!view) return <Empty>Loading settings…</Empty>;

  const valueOf = (setting: Setting) => (setting.key in drafts ? drafts[setting.key] : setting.value);

  const change = (setting: Setting, value: unknown) => {
    setDrafts((current) => {
      const next = { ...current };
      const original = setting.kind.type === 'secret' ? undefined : setting.value;
      if (isEqual(value, original) || (setting.kind.type === 'secret' && value === '')) delete next[setting.key];
      else next[setting.key] = value;
      return next;
    });
  };

  async function save() {
    setSaving(true);
    const changes = Object.fromEntries(dirtyKeys.map((key) => [key, drafts[key]]));
    const needsRestart = settings.some((setting) => setting.key in drafts && setting.services.length > 0);
    const ok = await run(async () => {
      const updated = await api<SettingsView>('/api/settings', 'PUT', { changes });
      resource.setData(updated);
      setDrafts({});
    }, `Saved ${dirtyKeys.length} setting${dirtyKeys.length === 1 ? '' : 's'}`);
    setSaving(false);
    if (ok) {
      invalidate('settings');
      if (needsRestart) notify('info', 'Restart the affected services to apply the changes.');
    }
  }

  async function reset(setting: Setting) {
    const ok = await confirm({
      title: `Reset ${setting.label}?`,
      message: <>The stored value is removed and the built-in default ({describe(setting.default)}) applies.</>,
      confirmLabel: 'Reset',
    });
    if (ok) setDrafts((current) => ({ ...current, [setting.key]: null }));
  }


  const groupsWithSettings = view.groups.filter((item) => settings.some((setting) => setting.group === item.id));

  return (
    <div className="settingsPage">
      <RestartNotice view={view} onRestarted={resource.reload} />

      <div className="settingsLayout">
        <nav className="settingsNav" aria-label="Setting groups">
          <button className={group === 'all' ? 'active' : ''} onClick={() => setGroup('all')}>All settings <small>{settings.length}</small></button>
          {groupsWithSettings.map((item) => {
            const dirty = settings.filter((setting) => setting.group === item.id && setting.key in drafts).length;
            return (
              <button key={item.id} className={group === item.id ? 'active' : ''} onClick={() => setGroup(item.id)}>
                {item.label}{dirty > 0 && <i className="dirtyDot" aria-label={`${dirty} unsaved`} />}
              </button>
            );
          })}
        </nav>

        <div className="settingsMain">
          <div className="settingsToolbar">
            <div className="searchBox"><Search size={16} /><input value={filter} onChange={(event) => setFilter(event.target.value)} placeholder="Search settings" aria-label="Search settings" /></div>
            <span className="muted">Revision {view.revision}</span>
          </div>

          {(group === 'all' ? groupsWithSettings : groupsWithSettings.filter((item) => item.id === group)).map((item) => {
              const rows = visible.filter((setting) => setting.group === item.id);
              if (!rows.length) return null;
              return (
                <article className="panel settingsGroup" key={item.id}>
                  <div className="panelHead"><div><h2>{item.label}</h2><small>{item.description}</small></div></div>
                  <div className="settingRows">
                    {rows.map((setting) => {
                      const draft = setting.key in drafts;
                      const current = valueOf(setting);
                      const clashing = clashes.filter((clash) => clash.setting === setting.key);
                      const custom = draft ? drafts[setting.key] !== null : setting.is_set;
                      return (
                        <div className={`settingRow ${draft ? 'dirty' : ''}`} key={setting.key}>
                          <div className="settingInfo">
                            <strong><span id={settingIds(setting).label}>{setting.label}</span>{setting.advice && <span className={`badge ${setting.advice.level}`}>{setting.advice.level === 'recommended' ? 'Recommended' : 'Optional'}</span>}{custom && <span className="badge">custom</span>}{draft && <span className="badge dirty">unsaved</span>}</strong>
                            <div id={settingIds(setting).help}>
                              {setting.help && <p>{setting.help}</p>}
                              {setting.advice && <p className="settingAdvice">{setting.advice.why}</p>}
                            </div>
                            <small><code>{setting.key}</code> · {setting.services.length ? `applies to ${setting.services.join(', ')} on restart` : 'applies immediately'}{setting.kind.type !== 'secret' && setting.default !== null && setting.default !== undefined ? ` · default ${describe(setting.default)}` : ''}</small>
                          </div>
                          <div className="settingControl">
                            <SettingControl setting={setting} value={current === null ? undefined : current} onChange={(value) => change(setting, value)} warned={clashing.length > 0} />
                            <ClashWarning clashes={clashing} id={settingIds(setting).warning} labelOf={labelOf} />
                            {custom && !draft && <button className="linkButton" onClick={() => reset(setting)}><RotateCcw size={13} /> {setting.kind.type === 'secret' ? 'Clear' : 'Reset to default'}</button>}
                            {draft && <button className="linkButton" onClick={() => setDrafts((all) => { const next = { ...all }; delete next[setting.key]; return next; })}>Undo</button>}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </article>
              );
            })
          }
          {visible.length === 0 && <Empty>No settings match “{filter}”{group !== 'all' && <> in this group. <button className="linkButton" onClick={() => setGroup('all')}>Search all settings</button></>}.</Empty>}
        </div>
      </div>

      {dirtyKeys.length > 0 && (
        <div className="saveBar" role="region" aria-label="Unsaved changes">
          <span><strong>{dirtyKeys.length}</strong> unsaved change{dirtyKeys.length === 1 ? '' : 's'}</span>
          <button className="button" onClick={() => setDrafts({})} disabled={saving}>Discard</button>
          <button className="button primary" onClick={save} disabled={saving}><Save size={16} />{saving ? 'Saving…' : 'Save changes'}</button>
        </div>
      )}
    </div>
  );
}
