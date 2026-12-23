// Interface pieces shared by the views: dialogs, menus, and how lazily
// loaded parts wait and fail. `Modal` takes the same props as the admin
// console's (crates/webui/frontend/src/ui.tsx), and a few more.
import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AlertTriangle, X } from 'lucide-react';
import { nav } from './navigation';

export function IconButton({ label, onClick, children, disabled, active, className }: { label: string; onClick: () => void; children: React.ReactNode; disabled?: boolean; active?: boolean; className?: string }) {
  return <button type="button" className={`icon ${active ? 'active' : ''} ${className || ''}`} aria-label={label} title={label} disabled={disabled} onClick={onClick}>{children}</button>;
}

/**
 * Enter held down presses a button over and over, wherever the focus goes
 * after each press: from Delete into the dialog that asks, and through it.
 * One key press is one answer. (Space presses when it is let go.)
 */
export function ignoreHeldEnter(event: KeyboardEvent) {
  if (event.repeat && event.key === 'Enter' && !(event.target as HTMLElement).closest('textarea, [contenteditable]')) event.preventDefault();
}

// ---------------------------------------------------------------------------
// Overlays: dialogs and menus, the newest on top. Only the top one gets
// Escape, and mail shortcuts are off while there is any.

const overlays: object[] = [];

export const overlayOpen = () => overlays.length > 0;

/**
 * Registers an overlay while mounted and handles keys for it while it is on
 * top, wherever the focus is. The browser's Back calls `onBack`.
 */
function useOverlay(onKey: (event: KeyboardEvent) => void, onBack?: () => void) {
  const handler = useRef(onKey);
  handler.current = onKey;
  const [overlay] = useState(() => ({}));
  useLayoutEffect(() => {
    overlays.push(overlay);
    const listener = (event: KeyboardEvent) => {
      if (overlays[overlays.length - 1] === overlay && !event.defaultPrevented && !event.isComposing) handler.current(event);
    };
    document.addEventListener('keydown', listener);
    return () => {
      document.removeEventListener('keydown', listener);
      overlays.splice(overlays.indexOf(overlay), 1);
    };
  }, [overlay]);
  useBack(onBack);
  return () => overlays[overlays.length - 1] === overlay;
}

/**
 * While mounted (and `onBack` is given), the browser's Back calls that instead
 * of leaving what is on screen. If it answers `false`, nothing was closed, and
 * the next Back asks again.
 */
export function useBack(onBack: (() => unknown) | undefined) {
  const back = useRef(onBack);
  back.current = onBack;
  const on = onBack !== undefined;
  useLayoutEffect(() => {
    if (!on) return;
    let mounted = true;
    let close = () => {};
    const open = () => {
      close = nav().open(async () => { if ((await back.current?.()) === false && mounted) open(); });
    };
    open();
    return () => { mounted = false; close(); };
  }, [on]);
}

/** The key is dealt with: neither the overlay below nor the mail shortcuts see it. */
function consume(event: KeyboardEvent) {
  event.preventDefault();
  event.stopImmediatePropagation();
}

const focusable = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [contenteditable="true"], [tabindex]:not([tabindex="-1"])';
const visible = (element: HTMLElement) => element.getClientRects().length > 0;
const focusables = (root: HTMLElement) => Array.from(root.querySelectorAll<HTMLElement>(focusable)).filter(visible);

/** What had the focus when each dialog opened, for one opened out of another that has closed since. */
const openers = new WeakMap<Element, HTMLElement | null>();

function returnFocus(opener: HTMLElement | null) {
  let target = opener;
  while (target && !document.contains(target)) {
    const dialog: Element | null = target.closest('[role="dialog"]');
    target = (dialog && openers.get(dialog)) || null;
  }
  target?.focus();
}

/** Dialog that keeps keyboard focus inside while open and returns it to the opener on close. */
export function Modal({ title, icon, label, children, footer, actions, onClose, onSubmit, onEscape, wide, small, className, locked, ...rest }: {
  title: string; children: React.ReactNode; footer?: React.ReactNode; onClose: () => void; wide?: boolean;
  /** Before the title. */
  icon?: React.ReactNode;
  /** The accessible name, when it is not the title. */
  label?: string;
  /** In the header, next to Close. */
  actions?: React.ReactNode;
  /** Makes the dialog a form. */
  onSubmit?: (event: React.FormEvent) => void;
  /** Instead of closing. */
  onEscape?: () => void;
  small?: boolean; className?: string;
  /** Only its own buttons close it: no Close button, Escape or click outside. */
  locked?: boolean;
} & Pick<React.HTMLAttributes<HTMLElement>, 'onDragOver' | 'onDrop'>) {
  const ref = useRef<HTMLElement>(null);
  // Captured during the first render: autoFocus in the children moves focus before effects run.
  const [opener] = useState(() => document.activeElement as HTMLElement | null);
  const onTop = useOverlay((event) => {
    const dialog = ref.current;
    if (event.key === 'Escape' && !locked) {
      consume(event);
      (onEscape ?? onClose)();
    } else if (event.key === 'Tab' && dialog) {
      const items = focusables(dialog);
      const first = items[0] ?? dialog;
      const last = items[items.length - 1] ?? dialog;
      const active = document.activeElement;
      if (!dialog.contains(active) || (event.shiftKey ? active === first || active === dialog : active === last)) {
        event.preventDefault();
        (event.shiftKey ? last : first).focus();
      }
    }
  }, locked ? undefined : onClose);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    openers.set(dialog, opener);
    if (!dialog.contains(document.activeElement)) {
      // On a touch screen a focused text field brings up the keyboard, over what there is to read.
      const touch = window.matchMedia('(pointer: coarse)').matches;
      const first = dialog.querySelector<HTMLElement>('[data-autofocus]')
        ?? focusables(dialog).find((element) => !element.closest('header') && !(touch && element.matches('input, textarea')));
      (first ?? dialog).focus();
    }
    return () => returnFocus(opener);
  }, [opener]);

  // A control that is removed or disabled drops the focus on the page behind.
  useEffect(() => {
    const active = document.activeElement;
    if (onTop() && (!active || active === document.body)) ref.current?.focus();
  });

  const Box = (onSubmit ? 'form' : 'section') as 'section';
  return (
    <div className="dialog-scrim" onMouseDown={(event) => !locked && event.target === event.currentTarget && onClose()}>
      <Box {...rest} ref={ref} tabIndex={-1} className={`dialog ${wide ? 'wide' : ''} ${small ? 'small' : ''} ${className ?? ''}`} role="dialog" aria-modal="true" aria-label={label ?? title} onSubmit={onSubmit}>
        <header>
          <h2>{icon}{title}</h2>
          <div className="header-actions">{actions}{!locked && <IconButton label="Close" onClick={onClose}><X size={16} /></IconButton>}</div>
        </header>
        {children}
        {footer && <footer>{footer}</footer>}
      </Box>
    </div>
  );
}

/**
 * A button that opens a menu. `children` gets a function that closes it; a
 * menu item that opens something else calls that first.
 */
export function Menu({ label, icon, text, right, className, button = 'icon', onOpen, children }: {
  label: string; icon: React.ReactNode; right?: boolean; className?: string; onOpen?: () => void; children: (close: () => void) => React.ReactNode;
  /** Shown next to the icon. */
  text?: string;
  /** The button's class. */
  button?: string;
}) {
  const [open, setOpen] = useState(false);
  const anchor = useRef<HTMLSpanElement>(null);
  const close = () => {
    setOpen(false);
    anchor.current?.querySelector('button')?.focus();
  };
  return (
    <span className={`menu-anchor ${className ?? ''}`} ref={anchor}>
      <button type="button" className={button} aria-label={label} title={label} aria-haspopup="menu" aria-expanded={open} onClick={() => { if (open) close(); else { onOpen?.(); setOpen(true); } }}>{icon}{text && <span>{text}</span>}</button>
      {open && <MenuList right={right} label={label} anchor={anchor} onClose={close} onLeave={() => setOpen(false)}>{children(close)}</MenuList>}
    </span>
  );
}

function MenuList({ label, right, anchor, onClose, onLeave, children }: { label: string; right?: boolean; anchor: React.RefObject<HTMLSpanElement | null>; onClose: () => void; onLeave: () => void; children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const leave = useRef(onLeave);
  leave.current = onLeave;
  useOverlay((event) => {
    const items = ref.current ? focusables(ref.current) : [];
    const at = items.indexOf(document.activeElement as HTMLElement);
    const go = (index: number) => { consume(event); items[(index + items.length) % items.length]?.focus(); };
    switch (event.key) {
      case 'Escape': consume(event); onClose(); break;
      case 'ArrowDown': go(at + 1); break;
      case 'ArrowUp': go(at < 0 ? -1 : at - 1); break;
      case 'Home': go(0); break;
      case 'End': go(-1); break;
      // On from the button, not from the end of the page, where the menu is.
      case 'Tab': onClose(); break;
      default:
    }
  }, onClose);
  // At the end of the page and placed by hand: in a scrolling pane a menu would be cut off.
  useLayoutEffect(() => {
    const place = () => {
      const menu = ref.current;
      const button = anchor.current?.getBoundingClientRect();
      if (!menu || !button) return;
      const { width, height } = menu.getBoundingClientRect();
      const margin = 8;
      const left = right ? button.right - width : button.left;
      const below = button.bottom + 4;
      const fits = below + height <= window.innerHeight - margin || button.top - 4 - height < margin;
      menu.style.left = `${Math.max(margin, Math.min(left, window.innerWidth - width - margin))}px`;
      menu.style.top = `${Math.max(margin, fits ? Math.min(below, window.innerHeight - height - margin) : button.top - 4 - height)}px`;
    };
    place();
    window.addEventListener('resize', place);
    return () => window.removeEventListener('resize', place);
  });
  // Also when the items are replaced (a menu within the menu).
  useEffect(() => { if (ref.current && !ref.current.contains(document.activeElement)) focusables(ref.current)[0]?.focus({ preventScroll: true }); });
  useEffect(() => {
    const outside = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!anchor.current?.contains(target) && !ref.current?.contains(target)) leave.current();
    };
    // The button has moved away from its menu.
    const scrolled = (event: Event) => { if (anchor.current && (event.target as Node).contains(anchor.current)) leave.current(); };
    document.addEventListener('pointerdown', outside);
    document.addEventListener('scroll', scrolled, true);
    return () => {
      document.removeEventListener('pointerdown', outside);
      document.removeEventListener('scroll', scrolled, true);
    };
  }, [anchor]);
  return createPortal(<div ref={ref} className="menu" role="menu" aria-label={label}>{children}</div>, document.body);
}

/** One line that says something about what is under it, with what can be done about it. */
export function Banner({ ref, tone = 'info', icon, actions, role, className, children }: { ref?: React.Ref<HTMLDivElement>; tone?: 'info' | 'warn' | 'danger' | 'ok'; icon: React.ReactNode; actions?: React.ReactNode; role?: 'status' | 'alert' | 'note'; className?: string; children: React.ReactNode }) {
  return <div ref={ref} tabIndex={ref ? -1 : undefined} className={`banner ${tone} ${className ?? ''}`} role={role}>{icon}<div className="banner-text">{children}</div>{actions && <div className="banner-actions">{actions}</div>}</div>;
}

/** A choice of a few, all of them in sight. */
export function Choice<T extends string>({ label, value, options, onChange }: { label: string; value: T; options: [T, string, React.ReactNode?][]; onChange: (value: T) => void }) {
  return (
    <div className="choice" role="group" aria-label={label}>
      {options.map(([id, text, icon]) => <button key={id} type="button" aria-pressed={value === id} onClick={() => onChange(id)}>{icon}{text}</button>)}
    </div>
  );
}

/** Follow a link inside the app, unless it was asked to open elsewhere (another tab or window). */
export const plainClick = (event: React.MouseEvent) => event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;

// ---------------------------------------------------------------------------
// Parts loaded when first opened

/** `React.lazy` for a named export, asking once more when the first request for it fails. */
export function lazyPart<Props>(load: () => Promise<React.ComponentType<Props>>): React.LazyExoticComponent<React.ComponentType<Props>> {
  const again = () => new Promise<void>((resolve) => { window.setTimeout(resolve, 1000); }).then(load);
  return React.lazy(() => load().catch(again).then((component) => ({ default: component })));
}

/**
 * Around a lazily loaded part: says that it is loading, and when it cannot be
 * loaded says that instead of taking the whole app down. `onClose` for a
 * dialog; without it the part fills the pane.
 */
export function Part({ title, onClose, children }: { title: string; onClose?: () => void; children: React.ReactNode }) {
  const frame = (body: React.ReactNode) => (onClose
    ? <Modal title={title} small onClose={onClose}>{body}</Modal>
    : <section className="page pane-status" aria-label={title}>{body}</section>);
  return (
    <Guard fallback={() => frame(<div className="part-failed" role="alert"><p><AlertTriangle size={16} /> {title} could not be shown. Check your connection, or reload to get the latest version.</p><button type="button" className="secondary" onClick={() => window.location.reload()}>Reload</button></div>)}>
      {() => <React.Suspense fallback={frame(<p className="muted part-loading" role="status">Loading…</p>)}>{children}</React.Suspense>}
    </Guard>
  );
}

/** Draws inside the boundary: what fails in `draw` fails there. */
const Drawn = ({ draw }: { draw: () => React.ReactNode }) => draw();

/**
 * Around what is made of other people's data. When it cannot be drawn,
 * `fallback` takes its place and the rest of the page stays, with a way on;
 * without this React takes everything off the screen, also after a reload. It
 * is tried again when `of` changes: another message, a list that was loaded again.
 */
export class Guard extends React.Component<{ of?: unknown; onFail?: () => void; fallback: (again: () => void) => React.ReactNode; children: () => React.ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidUpdate(before: { of?: unknown }) {
    if (this.state.failed && before.of !== this.props.of) this.setState({ failed: false });
  }

  /** What failed is still there while this is drawn the first time: `onFail` can take from it what must not be lost. */
  private told = false;

  render() {
    if (this.state.failed && !this.told) this.props.onFail?.();
    this.told = this.state.failed;
    return this.state.failed ? this.props.fallback(() => this.setState({ failed: false })) : <Drawn draw={this.props.children} />;
  }
}

/** What stands where something could not be drawn, and what can be done instead. */
export function NotShown({ what, children }: { what: string; children: React.ReactNode }) {
  return <div className="part-failed" role="alert"><p><AlertTriangle size={16} /> {what} could not be shown.</p><div className="part-ways">{children}</div></div>;
}

/** Whether an element is narrower than `width`. */
export function useNarrower(ref: React.RefObject<HTMLElement | null>, width: number): boolean {
  const [narrower, setNarrower] = useState(false);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const look = () => setNarrower(element.clientWidth < width);
    look();
    const observer = new ResizeObserver(look);
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref, width]);
  return narrower;
}
