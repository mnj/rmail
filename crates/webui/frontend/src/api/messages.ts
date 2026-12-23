// The tracking history: finding messages and what happened to them.

import { api } from '../api';

export type Outcome = 'unfinished' | 'delivered' | 'junk' | 'waiting' | 'refused' | 'deferred' | 'bounced' | 'held' | 'discarded' | 'forwarded' | 'cancelled' | 'unknown';
export type Role = 'any' | 'sender' | 'recipient';

/** `state` is in plain words, `reason` what the other server or the rule said; `due_at` (seconds) when it goes on. */
export type Recipient = {
  /** Empty when the message was refused before a recipient was named. */
  address: string;
  outcome: Outcome;
  changed_ms: number;
  state: string;
  reason: string | null;
  smtp_code: number | null;
  due_at: number | null;
  queued: { spool: string; name: string } | null;
};
export type MessageSummary = {
  id: string;
  at_ms: number;
  last_ms: number;
  /** Empty for a report, which has no sender. */
  sender: string | null;
  header_id: string | null;
  recipients: Recipient[];
  recipient_count: number;
};
/** What is kept: zero for no limit. `refused_events` are in addition to `events`. Messages from before `searchable_since_ms` are found by their ID only; null when none are recorded for searches yet. */
export type Kept = { oldest_ms: number | null; searchable_since_ms: number | null; days: number; events: number; refused_events: number };
/** Refusals of one address (empty for many together) that no message stands for. */
export type CountedRefusals = { address: string; from_ms: number; last_ms: number; attempts: number };
/** With `next` but without messages, none were found so far: the search goes on there. */
export type MessagePage = { messages: MessageSummary[]; next: string | null; too_many_addresses: boolean; counted: CountedRefusals[]; kept: Kept };

export type Step = {
  at_ms: number;
  level: 'info' | 'good' | 'warning' | 'bad';
  text: string;
  detail: string | null;
  due_at: number | null;
  /** The message this one led to or came from. */
  message: string | null;
};
export type TrackingEvent = { timestamp_ms: number; service: string; kind: string; phase: string; peer_addr: string | null; detail: string | null; smtp_code: number | null };
export type History = {
  id: string;
  message: MessageSummary | null;
  steps: Step[];
  events: TrackingEvent[];
  omitted_events: number;
  related: (MessageSummary & { relation: 'source' | 'result' | 'same_message_id' })[];
};

/** What the page is asked for; all of it is in its address. */
export type MessageSearch = {
  q: string;
  role: Role;
  outcome: Outcome | '';
  /** `1h`, `1d`, `7d`, or `custom` with `from` and `to` as a date input has them. */
  when: string;
  from: string;
  to: string;
  after: string;
};

const span: Record<string, number> = { '1h': 3600, '1d': 86400, '7d': 7 * 86400 };

export function findMessages(search: MessageSearch): Promise<MessagePage> {
  const params = new URLSearchParams();
  if (search.q) params.set('q', search.q);
  if (search.role !== 'any') params.set('role', search.role);
  if (search.outcome) params.set('outcome', search.outcome);
  if (span[search.when]) params.set('from', String(Date.now() - span[search.when] * 1000));
  if (search.when === 'custom') {
    const from = Date.parse(search.from);
    const to = Date.parse(search.to);
    if (from) params.set('from', String(from));
    // To the end of the minute it names.
    if (to) params.set('to', String(to + 59_999));
  }
  if (search.after) params.set('after', search.after);
  return api<MessagePage>(`/api/messages?${params}`);
}

export function messageHistory(id: string): Promise<History> {
  return api<History>(`/api/messages/show?${new URLSearchParams({ id })}`);
}
