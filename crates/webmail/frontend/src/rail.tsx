// The apps, down the left side; on a phone along the bottom.
import { BookUser, CalendarDays, HardDrive, ListChecks, LogOut, Mail, MoreHorizontal, PenLine, Settings, StickyNote, UserRound } from 'lucide-react';
import { nav } from './navigation';
import { useMedia } from './prefs';
import { MailRoute, Route, View, formatRoute } from './routes';
import { Menu, plainClick } from './ui';

export function Rail({ view, mail, unread, files, address, onSignOut, onCompose }: {
  view: View;
  /** Where mail was left. */
  mail: MailRoute;
  /** Unread messages in the Inbox. */
  unread: number;
  files: boolean; address: string; onSignOut: () => void;
  onCompose?: () => void;
}) {
  const narrow = useMedia('(max-width: 860px)');
  const apps: [Route, string, typeof Mail][] = [
    [mail, 'Mail', Mail],
    [{ view: 'calendar' }, 'Calendar', CalendarDays],
    [{ view: 'contacts' }, 'Contacts', BookUser],
    [{ view: 'tasks' }, 'Tasks', ListChecks],
    [{ view: 'notes' }, 'Notes', StickyNote],
    ...(files ? [[{ view: 'files', path: [] }, 'Files', HardDrive] as [Route, string, typeof Mail]] : []),
  ];
  const settings: [Route, string, typeof Mail] = [{ view: 'settings' }, 'Settings', Settings];
  const link = ([route, name, Icon]: [Route, string, typeof Mail], inMenu?: () => void) => (
    <a key={name} href={formatRoute(route)} role={inMenu && 'menuitem'} aria-current={view === route.view ? 'page' : undefined}
      onClick={(event) => {
        if (!plainClick(event)) return;
        event.preventDefault();
        inMenu?.();
        // To the app on screen: its start page, as another press on a tab does everywhere.
        nav().go(route.view === 'mail' && view === 'mail' ? { ...mail, message: undefined, query: '', meaning: false } : route);
      }}>
      <Icon size={inMenu ? 16 : 20} strokeWidth={1.8} />
      <span>{name}</span>
      {route.view === 'mail' && unread > 0 && <><i className="rail-dot" /><span className="sr-only">, {unread} unread</span></>}
    </a>
  );
  const signOut = (close: () => void) => <button role="menuitem" onClick={() => { close(); onSignOut(); }}><LogOut size={16} />Sign out</button>;

  if (narrow) {
    const more = [...apps.slice(4), settings];
    const inMore = more.some(([route]) => route.view === view);
    return (
      <nav className="rail" aria-label="Apps">
        {apps.slice(0, 4).map((app) => link(app))}
        <Menu label="More" icon={<MoreHorizontal size={20} strokeWidth={1.8} />} text="More" button={inMore ? 'current' : ''} right>
          {(close) => <>
            {more.map((app) => link(app, close))}
            <div role="separator" />
            <p className="menu-note">{address}</p>
            {signOut(close)}
          </>}
        </Menu>
      </nav>
    );
  }
  return (
    <nav className="rail" aria-label="Apps">
      <div className="logo" aria-hidden="true">rM</div>
      {onCompose && <button type="button" className="rail-write" aria-label="Write a new message" title="New message (c)" onClick={onCompose}><PenLine size={20} strokeWidth={1.8} /><span>Write</span></button>}
      {apps.map((app) => link(app))}
      <span className="spacer" />
      {link(settings)}
      <Menu label={`Account: ${address}`} icon={<UserRound size={20} strokeWidth={1.8} />} text="Account" button="">
        {(close) => <><p className="menu-note">{address}</p>{signOut(close)}</>}
      </Menu>
    </nav>
  );
}
