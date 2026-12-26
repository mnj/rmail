import { api } from '../api';

/** One thing that is different now. `key` is the setting it is about. */
export type Detail = { name: string; key?: string; before?: string; after?: string };
export type Entry = {
  id: number;
  at: number;
  /** Of an entry that counts several: when the last one was. */
  last_at: number | null;
  times: number;
  /** Empty when that is not known, as for a sign-in that failed. */
  who: string;
  note: string | null;
  via: 'console' | 'script' | 'command_line';
  address: string | null;
  kind: string;
  action: string;
  object: string | null;
  domain: string | null;
  summary: string;
  details: Detail[];
  result: 'started' | 'done' | 'partly' | 'failed';
  reason: string | null;
  operation: string;
};

/** What there is to choose from comes with the first page only. */
export type ActivityPage = {
  entries: Entry[];
  /** The `before` of the page after this one. */
  next: number | null;
  people?: string[];
  kinds?: { id: string; label: string }[];
  kept?: { days: number; entries: number };
};

/** What the page is asked for; all of it is in its address. */
export type ActivitySearch = {
  q: string;
  who: string;
  kind: string;
  object: string;
  domain: string;
  /** `1d`, `7d`, `30d`, or `custom` with `from` and `to` as a date input has them. */
  when: string;
  from: string;
  to: string;
  before: string;
};

const DAY = 86400;
const span: Record<string, number> = { '1d': DAY, '7d': 7 * DAY, '30d': 30 * DAY };

function query(search: ActivitySearch): URLSearchParams {
  const params = new URLSearchParams();
  for (const key of ['q', 'who', 'kind', 'object', 'domain', 'before'] as const) {
    if (search[key]) params.set(key, search[key]);
  }
  if (span[search.when]) params.set('from', String(Math.floor(Date.now() / 1000) - span[search.when]));
  if (search.when === 'custom') {
    const from = Date.parse(search.from);
    const to = Date.parse(search.to);
    if (from) params.set('from', String(Math.floor(from / 1000)));
    // To the end of the minute it names.
    if (to) params.set('to', String(Math.floor(to / 1000) + 59));
  }
  return params;
}

export function findActivity(search: ActivitySearch): Promise<ActivityPage> {
  return api<ActivityPage>(`/api/activity?${query(search)}`);
}

/** A file with everything that fits, not only the page that is shown. */
export function exportPath(search: ActivitySearch, format: 'csv' | 'json'): string {
  const params = query({ ...search, before: '' });
  params.set('format', format);
  return `/api/activity/export?${params}`;
}
