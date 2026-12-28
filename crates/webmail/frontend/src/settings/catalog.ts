// The sections of the settings page and what is in them, for the search
// field. Kept apart from the sections themselves, which load when opened.
import type { Section } from '../routes';

export type Has = { canSend: boolean; files: boolean };
export type SectionInfo = {
  section: Section; title: string;
  /** Its settings by name, and other words people look for. */
  settings: string[]; words?: string;
  /** Only when sending is possible for the account. */
  sending?: boolean;
};

export const CATALOG: SectionInfo[] = [
  { section: 'general', title: 'General', settings: ['Theme', 'Density of the message list', 'Group messages into conversations'], words: 'threads threading appearance dark light mode compact comfortable colour color' },
  { section: 'writing', title: 'Writing', settings: ['Format of new messages', 'Spellchecking language', 'Undo send', 'Writing suggestions'], words: 'compose html plain text spelling ai delay rewrite', sending: true },
  { section: 'signatures', title: 'Names and signatures', settings: ['Name shown to recipients', 'Signature'], words: 'identity identities from alias', sending: true },
  { section: 'scheduled', title: 'Scheduled and shared files', settings: ['Scheduled messages', 'Large files shared as links'], words: 'send later outbox waiting links downloads', sending: true },
  { section: 'organize', title: 'Organize', settings: ['Suggest folders for new mail', 'Labels', 'Search by meaning', 'What is sent to an AI provider'], words: 'ai automatic move privacy consent sort learn index' },
  { section: 'filters', title: 'Filters', settings: ['Rules for new mail', 'Sieve script'], words: 'forward forwarding block move delete star automatic' },
  { section: 'away', title: 'Out of office', settings: ['Out-of-office replies'], words: 'vacation holiday auto reply autoreply absence away' },
  { section: 'sharing', title: 'Sharing', settings: ['Share calendars', 'Share address books'], words: 'colleague access permission delegate' },
  { section: 'security', title: 'Security', settings: ['Two-factor sign-in', 'Recovery codes', 'App passwords'], words: '2fa totp authenticator phone thunderbird outlook password device' },
  { section: 'encryption', title: 'Encryption', settings: ['Your keys', 'Other people’s keys', 'Where your keys are kept'], words: 'openpgp pgp gpg smime s/mime certificate sign passphrase' },
  { section: 'shortcuts', title: 'Keyboard shortcuts', settings: [], words: 'keys hotkeys' },
];

export const sectionsFor = (has: Has) => CATALOG.filter((one) => has.canSend || !one.sending);

export type Hit = { info: SectionInfo; /** The settings in it that were asked for by name. */ settings: string[] };

/** Every word has to be found in a section, in its title, its settings or the other words. */
export function findSettings(sections: SectionInfo[], query: string): Hit[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const has = (text: string, word: string) => text.toLowerCase().includes(word);
  return sections.flatMap((info) => {
    const all = [info.title, ...info.settings, info.words ?? ''].join(' ');
    if (!words.every((word) => has(all, word))) return [];
    return [{ info, settings: words.length ? info.settings.filter((name) => words.some((word) => has(name, word))) : [] }];
  });
}
