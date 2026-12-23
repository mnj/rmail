import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowLeft, ArrowRight, CheckCircle2, CircleDashed, HelpCircle, Hourglass, SkipForward, Undo2, WifiOff } from 'lucide-react';
import { api, ApiError, Check, GuideStep, GuideStepId, GuideStepState, SettingsView, SetupGuide } from '../api';
import { Action, CopyButton, Empty, ErrorBanner, formatRelative, invalidate, Resource, useFeedback, useResource } from '../ui';
import { Row } from './Checkup';
import { RestartNotice } from './Settings';
import { StepBody } from './SetupSteps';
import type { Page } from '../main';

export type Navigate = (page: Page, query?: Record<string, string>) => void;
/**
 * Posts to the guide, shows its answer, and says how it went. `refused` gets
 * what is wrong with the values themselves, to show it beside them.
 */
export type Act = (path: string, body: unknown, success?: string | ((after: SetupGuide) => string), refused?: (why: string) => void) => Promise<boolean>;
export type StepProps = { step: GuideStep; guide: SetupGuide; settings: SettingsView | null; busy: boolean; act: Act; reload: () => void; navigate: Navigate; go: (step: GuideStepId) => void };

const looks: Record<GuideStepState, { icon: React.ElementType; label: string; tone: string }> = {
  done: { icon: CheckCircle2, label: 'Done', tone: 'ok' },
  open: { icon: CircleDashed, label: 'To do', tone: 'warn' },
  unknown: { icon: HelpCircle, label: 'Not known yet', tone: '' },
  waiting: { icon: Hourglass, label: 'Comes later', tone: '' },
  skipped: { icon: SkipForward, label: 'Skipped', tone: '' },
};

/** Skipped steps are not passed off as done. */
export function progress(steps: GuideStep[]): string {
  const count = (state: GuideStepState) => steps.filter((step) => step.state === state).length;
  return `${count('done')} of ${steps.length} steps done${count('skipped') ? `, ${count('skipped')} skipped` : ''}`;
}

function stepFromUrl(guide: SetupGuide): GuideStepId | null {
  const wanted = new URLSearchParams(window.location.search).get('step');
  return guide.steps.find((step) => step.step === wanted)?.step ?? null;
}

/** A setting as people read it. */
export function shown(value: unknown): string {
  if (value === null || value === undefined) return 'as installed';
  if (typeof value === 'boolean') return value ? 'on' : 'off';
  if (Array.isArray(value)) return value.length ? value.join(', ') : 'nothing';
  return String(value);
}

function UndoNote({ step, settings, busy, act }: { step: GuideStep; settings: SettingsView | null; busy: boolean; act: Act }) {
  const { confirm } = useFeedback();
  const undo = step.undo;
  if (!undo) return null;
  const label = (key: string) => settings?.settings.find((setting) => setting.key === key)?.label ?? key;
  const changed = Object.keys(undo.after).filter((key) => JSON.stringify(undo.after[key]) !== JSON.stringify(undo.before[key]));
  async function back() {
    const ok = await confirm({
      title: 'Undo the last change?',
      message: <><p>These settings go back to what they were. The services need a restart to use them.</p><ul className="setupList">{changed.map((key) => <li key={key}>{label(key)}: {shown(undo!.before[key])}</li>)}</ul></>,
      confirmLabel: 'Undo',
    });
    if (ok) await act('undo', { step: step.step }, 'Undone');
  }
  return (
    <p className="setupUndo">
      Changed here {formatRelative(undo.at)}: {changed.map(label).join(', ')}.{' '}
      <Action className="linkButton" off={busy} onClick={back}><Undo2 size={13} />Undo</Action>
    </p>
  );
}

function Findings({ title, checks, open, ...rest }: { title: string; checks: Check[]; open: boolean; busy: boolean; navigate: Navigate; onChange: (action: 'dismiss' | 'restore', check: Check) => void }) {
  if (!checks.length) return null;
  return (
    <details className="findingsGroup" open={open}>
      <summary>{title} <span className="pill">{checks.length}</span></summary>
      <ul className="findings">{checks.map((check) => <Row key={check.id} check={check.fix?.page === 'setup' ? { ...check, fix: { ...check.fix, page: undefined } } : check} {...rest} />)}</ul>
    </details>
  );
}

export function SetupGuidePage({ guide: resource, navigate }: { guide: Resource<SetupGuide>; navigate: Navigate }) {
  const guide = resource.data;
  const { run, notify } = useFeedback();
  const settings = useResource(() => api<SettingsView>('/api/settings'), [], undefined, 'settings');
  const [busy, setBusy] = useState(false);
  const [chosen, setChosen] = useState<GuideStepId | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);

  // The step in the address wins, then the first one that is left. It stays
  // where it is when the step is done, so nobody loses their place.
  useEffect(() => {
    if (guide && !chosen) setChosen(stepFromUrl(guide) ?? guide.next ?? guide.steps[0].step);
  }, [guide, chosen]);

  useEffect(() => {
    const onPopState = () => {
      if (guide && window.location.pathname === '/setup') setChosen(stepFromUrl(guide) ?? guide.next ?? guide.steps[0].step);
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [guide]);

  useEffect(() => {
    if (!moved.current) return;
    moved.current = false;
    heading.current?.focus();
    window.scrollTo({ top: 0 });
  }, [chosen]);

  // A button that is gone once its work is done takes the focus with it, to
  // the top of the page. It goes to the step instead.
  useEffect(() => {
    let last: Element | null = null;
    const note = (event: FocusEvent) => { last = event.target as Element; };
    const watch = new MutationObserver(() => {
      if (document.activeElement !== document.body || !last || (last.isConnected && !last.matches(':disabled'))) return;
      last = null;
      heading.current?.focus({ preventScroll: true });
    });
    document.addEventListener('focusin', note);
    watch.observe(document.body, { childList: true, subtree: true, attributes: true, attributeFilter: ['disabled'] });
    return () => {
      document.removeEventListener('focusin', note);
      watch.disconnect();
    };
  }, []);

  // In a narrow window the steps are a strip that has to be scrolled.
  useEffect(() => {
    const follow = () => {
      const strip = document.querySelector('.setupSteps');
      const current = strip?.querySelector('[aria-current]');
      if (strip && current) strip.scrollLeft += current.getBoundingClientRect().left - strip.getBoundingClientRect().left - strip.clientWidth / 5;
    };
    follow();
    window.addEventListener('resize', follow);
    return () => window.removeEventListener('resize', follow);
  }, [chosen, guide === null]);

  const go = useCallback((step: GuideStepId) => {
    moved.current = true;
    window.history.pushState({}, '', `/setup?step=${step}`);
    setChosen(step);
  }, []);

  const { setData, reload } = resource;
  const act: Act = useCallback(async (path, body, success, refused) => {
    setBusy(true);
    let done = false;
    const ok = await run(async () => {
      try {
        const after = await api<SetupGuide>(`/api/setup-guide/${path}`, 'POST', body);
        setData(after);
        done = true;
        if (success) notify('success', typeof success === 'string' ? success : success(after));
      } catch (error) {
        if (!refused || !(error instanceof ApiError) || error.status !== 422) throw error;
        refused(error.message);
      }
    }) && done;
    // Also after a refusal: it may be because somebody else was faster.
    if (!ok) await reload();
    setBusy(false);
    invalidate('settings');
    return ok;
  }, [run, notify, setData, reload]);

  if (!guide) return resource.error ? <ErrorBanner error={resource.error} /> : <Empty>Looking at the server…</Empty>;
  const at = Math.max(0, guide.steps.findIndex((step) => step.step === chosen));
  const step = guide.steps[at];
  const done = guide.steps.filter((it) => it.state === 'done').length;
  const look = looks[step.state];
  const Icon = look.icon;
  const change = (action: 'dismiss' | 'restore', check: Check) => act('dismiss', { id: check.id, dismissed: action === 'dismiss' });
  const rows = { busy, navigate, onChange: change };
  // Until then the ports and the certificate are looked at as they were.
  const outdated = Boolean(guide.restart) && ['services', 'certificate', 'filter'].includes(step.step);
  // Here the step itself shows what is missing, or offers all of it.
  const said = ['two_factor', 'dkim', 'dns', 'filter', 'backup'].includes(step.step);
  const waiting = guide.steps.find((it) => it.step === step.waiting_for);

  async function restarted() {
    settings.reload();
    await act('check', { ask: 'itself' });
  }

  async function close() {
    if (await act('put-away', { away: true }, 'Put away. You find it under Set up.')) navigate('overview');
  }

  return (
    <div className="setupPage">
      <div className="setupHead">
        <div>
          <strong>{guide.finished ? (guide.besides.length ? `${progress(guide.steps)}, but something else needs attention.` : done === guide.steps.length ? 'Everything is set up.' : `Nothing is left to do: ${progress(guide.steps)}.`) : progress(guide.steps)}</strong>
          <div className="usageBar" role="progressbar" aria-label="Steps done" aria-valuemin={0} aria-valuemax={guide.steps.length} aria-valuenow={done}><i style={{ width: `${(done / guide.steps.length) * 100}%` }} /></div>
          <small>What is done comes from the server itself, so you can stop at any time and go on later, here or on the other pages.</small>
        </div>
        {guide.put_away
          ? <span className="muted">Not shown on the overview. <Action className="linkButton" off={busy} onClick={() => act('put-away', { away: false })}>Show it there</Action></span>
          : <Action className={`button ${guide.finished ? 'primary' : ''}`} off={busy} onClick={close}>{guide.finished ? 'Finish' : 'Put away'}</Action>}
      </div>

      {resource.error && (
        <div className="notice warn" role="alert">
          <WifiOff size={18} />
          <div><strong>The console does not answer at the moment</strong><p>What was done is kept. This page goes on by itself when it is back; if it is not in a minute, look at the <code>rmail_web</code> service on the server.</p></div>
        </div>
      )}
      {settings.data && <RestartNotice view={settings.data} onRestarted={restarted} />}

      {guide.besides.length > 0 && (
        <article className="panel">
          <Findings title="Besides these steps" checks={guide.besides} open={guide.finished} {...rows} />
        </article>
      )}

      <div className="setupLayout">
        <nav className="setupSteps" aria-label="Steps">
          <ol>
            {guide.steps.map((it, index) => {
              const { icon: StepIcon, label, tone } = looks[it.state];
              return (
                <li key={it.step}>
                  <button type="button" className={it.step === step.step ? 'active' : ''} aria-current={it.step === step.step ? 'step' : undefined} onClick={() => go(it.step)}>
                    <StepIcon size={18} className={tone} aria-hidden="true" />
                    <span><b>{index + 1}. {it.title}</b><small>{label}</small></span>
                  </button>
                </li>
              );
            })}
          </ol>
        </nav>

        <article className="panel setupStep" aria-labelledby="setup-step">
          <header>
            <small>Step {at + 1} of {guide.steps.length}</small>
            <h2 id="setup-step" ref={heading} tabIndex={-1}>{step.title}</h2>
            <span className={`pill ${look.tone}`} role="status"><Icon size={14} aria-hidden="true" />{look.label}</span>
            <p>{step.why}</p>
            <p><b>Without it:</b> {step.without}</p>
          </header>
          {waiting && (
            <div className="setupBody"><p className="banner info">This needs another step first. <button type="button" className="linkButton" onClick={() => go(waiting.step)}>Go to “{waiting.title}”</button></p></div>
          )}
          {!waiting && <StepBody key={step.step} step={step} guide={guide} settings={settings.data} busy={busy} act={act} reload={reload} navigate={navigate} go={go} />}
          <UndoNote step={step} settings={settings.data} busy={busy} act={act} />
          <Findings title="What the setup check says" checks={step.checks} open={step.state !== 'done' && !outdated && !said} {...rows} />
          <Findings title="Can wait, and makes it better" checks={step.better.filter((check) => check.result !== 'ok')} open={false} {...rows} />
          <footer>
            <button type="button" className="button" disabled={at === 0} onClick={() => go(guide.steps[at - 1].step)}><ArrowLeft size={16} />Back</button>
            {step.state === 'skipped'
              ? <Action className="button" off={busy} onClick={() => act('skip', { step: step.step, skipped: false })}>Take it up again</Action>
              : step.state !== 'done' && <Action className="button" off={busy} onClick={async () => { if (await act('skip', { step: step.step, skipped: true }) && at + 1 < guide.steps.length) go(guide.steps[at + 1].step); }}>Skip for now</Action>}
            {at + 1 < guide.steps.length && <button type="button" className={`button ${step.state === 'done' ? 'primary' : ''}`} onClick={() => go(guide.steps[at + 1].step)}>Next<ArrowRight size={16} /></button>}
          </footer>
        </article>
      </div>
    </div>
  );
}

/** A command to run on the server, ready to copy. */
export function Command({ value }: { value: string }) {
  return <div className="findingCommand"><code>{value}</code><CopyButton value={value} label="Copy command" /></div>;
}
