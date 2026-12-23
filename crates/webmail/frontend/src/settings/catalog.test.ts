import { expect, test } from 'bun:test';
import { SECTIONS } from '../routes';
import { CATALOG, findSettings, sectionsFor } from './catalog';

const all = sectionsFor({ canSend: true, files: true });
const found = (query: string) => findSettings(all, query).map((hit) => hit.info.section);

test('every section has an address, and every address a section', () => {
  expect(CATALOG.map((one) => one.section).sort()).toEqual([...SECTIONS].sort());
});

test('settings are found by name and by other words for them', () => {
  expect(found('undo send')).toEqual(['writing']);
  expect(findSettings(all, 'undo')[0].settings).toEqual(['Undo send']);
  expect(found('dark')).toEqual(['general']);
  expect(found('2FA')).toEqual(['security']);
  expect(found('vacation')).toEqual(['away']);
  expect(found('  ')).toHaveLength(all.length);
  expect(found('no such thing')).toEqual([]);
});

test('without sending there is nothing about sending', () => {
  const sections = sectionsFor({ canSend: false, files: true });
  expect(findSettings(sections, 'signature')).toEqual([]);
  expect(sections.map((one) => one.section)).toContain('filters');
});
