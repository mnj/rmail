import { expect, test } from 'bun:test';
import { INBOX, Route, formatRoute, isDate, parseRoute } from './routes';

test('every address leads back to what it was made from', () => {
  const routes: Route[] = [
    INBOX,
    { view: 'mail', folder: 'Projects/2026 & more?', query: '', meaning: false },
    { view: 'mail', folder: '100% #1', query: 'from:"Jo, Doe" a&b=c #x', meaning: false },
    { view: 'mail', folder: 'INBOX', query: 'boat trip', meaning: true, message: { uid: 42, uidvalidity: 1760000000 } },
    { view: 'mail', folder: 'Other Users/bob@example.com/Team Projects', query: '', meaning: false, message: { uid: 7 } },
    { view: 'calendar' },
    { view: 'calendar', mode: 'month' },
    { view: 'calendar', mode: 'week', date: '2026-12-23' },
    { view: 'contacts' },
    { view: 'contacts', contact: { book: 'own:default', name: 'priya.vcf' } },
    { view: 'tasks' },
    { view: 'notes' },
    { view: 'notes', note: '<a/b@example.com>' },
    { view: 'files', path: [] },
    { view: 'files', path: ['Projects', 'Ærø 50%'] },
    { view: 'settings' },
    { view: 'settings', section: 'filters' },
  ];
  for (const route of routes) expect(parseRoute(formatRoute(route))).toEqual(route);
});

test('where one is stays behind the #, and what is searched for or looked up is not in the address', () => {
  const url = new URL(formatRoute({ view: 'mail', folder: 'Jo & Co', query: 'jo@example.com', meaning: false }), 'https://mail.example.com/');
  expect(url.search).toBe('');
  expect(url.pathname).toBe('/');
  expect(url.hash).toMatch(/^#\/mail\/Jo%20%26%20Co\?s=[0-9a-z]{18}$/);
  expect(formatRoute({ view: 'contacts', contact: { book: 'own:default', name: 'jo@example.com.vcf' } })).toMatch(/^#\/contacts\/[0-9a-z]{18}$/);
});

test('a key that is not known here is the folder, or all contacts', () => {
  expect(parseRoute('#/mail/Archive/m/1-2?s=abc')).toEqual({ view: 'mail', folder: 'Archive', query: '', meaning: false, message: { uid: 2, uidvalidity: 1 } });
  expect(parseRoute('#/mail/Archive?q=old+bookmark&by=meaning')).toEqual({ view: 'mail', folder: 'Archive', query: '', meaning: false });
  expect(parseRoute('#/contacts/own%3Adefault/priya.vcf')).toEqual({ view: 'contacts' });
});

test('an address nobody can have made is the Inbox, never an error', () => {
  for (const hash of ['', '#', '#/', '#x', '#/nowhere', '#/mail', '#/mail/', '#/mail/%E0%A4%A', `#/mail/${'x'.repeat(2000)}`]) {
    expect(parseRoute(hash)).toEqual(INBOX);
  }
});

test('a message needs a real UID; without one its folder is shown', () => {
  const folder = { view: 'mail', folder: 'Archive', query: '', meaning: false };
  for (const id of ['0', '-1', '1-0', '0-1', 'x', '1-', '-', '4294967296', '99999999999', '1.5', '1-2-3']) {
    expect(parseRoute(`#/mail/Archive/m/${id}`) as object).toEqual(folder);
  }
  expect(parseRoute('#/mail/Archive/m/4294967295-1')).toMatchObject({ message: { uid: 1, uidvalidity: 4294967295 } });
});

test('only dates that exist', () => {
  expect(isDate('2028-02-29')).toBe(true);
  for (const text of ['2026-02-29', '2026-13-01', '2026-00-10', '2026-1-1', '1700-01-01', '9999-12-31', '2026-12-23x']) expect(isDate(text)).toBe(false);
  expect(parseRoute('#/calendar/week/2026-02-30')).toEqual({ view: 'calendar', mode: 'week' });
  expect(parseRoute('#/calendar/year/2026-02-01')).toEqual({ view: 'calendar' });
});

test('a path of files cannot climb out of them', () => {
  for (const path of ['..', '%2E%2E', 'a/../../api', 'a%2F..%2F..', '.', 'a//b', 'a%5Cb']) {
    expect(parseRoute(`#/files/${path}`)).toEqual({ view: 'files', path: [] });
  }
  expect(parseRoute('#/files/a/')).toEqual({ view: 'files', path: ['a'] });
});

test('an unknown section is Settings', () => {
  expect(parseRoute('#/settings/constructor')).toEqual({ view: 'settings' });
});
