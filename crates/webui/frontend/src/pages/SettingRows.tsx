import { useState } from 'react';
import { Save } from 'lucide-react';
import { api, Setting, SettingsView } from '../api';
import { ErrorBanner, invalidate, useFeedback, useResource, useUnsavedChanges } from '../ui';
import { SettingControl, settingIds } from './Settings';

/** The settings of one group with the changes made to them on a page of their own. */
export function useGroupSettings(group: string, savedText: string) {
  const { run } = useFeedback();
  const view = useResource(() => api<SettingsView>('/api/settings'), [], undefined, 'settings');
  const [drafts, setDrafts] = useState<Record<string, unknown>>({});
  const [saving, setSaving] = useState(false);
  const dirty = Object.keys(drafts).length;
  useUnsavedChanges(dirty);

  const byKey = new Map((view.data?.settings || []).filter((setting) => setting.group === group).map((setting) => [setting.key, setting]));
  const value = (key: string) => {
    const setting = byKey.get(key);
    if (key in drafts) return drafts[key] ?? setting?.default;
    return setting?.value ?? setting?.default;
  };

  function change(setting: Setting, next: unknown) {
    setDrafts((current) => {
      const updated = { ...current };
      const original = setting.kind.type === 'secret' ? undefined : setting.value;
      if (JSON.stringify(next) === JSON.stringify(original) || (setting.kind.type === 'secret' && next === '')) delete updated[setting.key];
      else updated[setting.key] = next;
      return updated;
    });
  }

  function undo(key: string) {
    setDrafts((current) => {
      const updated = { ...current };
      delete updated[key];
      return updated;
    });
  }

  async function save(): Promise<boolean> {
    setSaving(true);
    const ok = await run(async () => {
      view.setData(await api<SettingsView>('/api/settings', 'PUT', { changes: drafts }));
      setDrafts({});
    }, savedText);
    setSaving(false);
    if (ok) invalidate('settings');
    return ok;
  }

  return { view, byKey, value, drafts, dirty, saving, change, undo, discard: () => setDrafts({}), save };
}

type GroupSettings = ReturnType<typeof useGroupSettings>;

export function SettingRows({ settings, keys, help, labels = {} }: { settings: GroupSettings; keys: string[]; help?: (setting: Setting) => string; labels?: Record<string, Record<string, string>> }) {
  const { drafts, change, undo } = settings;
  const shown = keys.map((key) => settings.byKey.get(key)).filter((setting): setting is Setting => Boolean(setting));
  return (
    <>
      <ErrorBanner error={settings.view.error} />
      <div className="settingRows">
        {shown.map((setting) => {
          const draft = setting.key in drafts;
          const text = help ? help(setting) : setting.help;
          return (
            <div className={`settingRow ${draft ? 'dirty' : ''}`} key={setting.key}>
              <div className="settingInfo">
                <strong><span id={settingIds(setting).label}>{setting.label}</span>{draft && <span className="badge dirty">unsaved</span>}</strong>
                <div id={settingIds(setting).help}>{text && <p>{text}</p>}</div>
              </div>
              <div className="settingControl">
                <SettingControl setting={setting} value={draft ? (drafts[setting.key] ?? undefined) : (setting.value ?? undefined)} onChange={(next) => change(setting, next)} labels={labels[setting.key]} />
                {draft && <button className="linkButton" onClick={() => undo(setting.key)}>Undo</button>}
                {!draft && setting.kind.type === 'secret' && setting.is_set && <button className="linkButton" onClick={() => change(setting, null)}>Remove</button>}
                {draft && setting.kind.type === 'secret' && drafts[setting.key] === null && <small className="muted">It is removed when you save.</small>}
              </div>
            </div>
          );
        })}
      </div>
    </>
  );
}

export function SaveBar({ settings, onSave }: { settings: GroupSettings; onSave: () => void }) {
  const { dirty, saving, discard } = settings;
  if (!dirty) return null;
  return (
    <div className="saveBar" role="region" aria-label="Unsaved changes">
      <span><strong>{dirty}</strong> unsaved change{dirty === 1 ? '' : 's'}</span>
      <button className="button" onClick={discard} disabled={saving}>Discard</button>
      <button className="button primary" onClick={onSave} disabled={saving}><Save size={16} />{saving ? 'Saving…' : 'Save changes'}</button>
    </div>
  );
}
