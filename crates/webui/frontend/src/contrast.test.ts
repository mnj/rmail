// Holds what the console puts together to the contrast people need (WCAG
// 2.2): 4.5:1 for text, 3:1 for the edges of controls, the focus ring and
// what is said by a dot, a bar or an icon.
import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { Pairs, hovered, ownColours, themes, tooLow } from '../../../../design/contrast';

const css = readFileSync(new URL('./style.css', import.meta.url), 'utf8').replace(/\/\*.*?\*\//gs, '');
const rules = [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map(([, selector, body]) => ({ selector: selector.trim(), body }));

/** Where text without a background of its own is. */
const grounds = ['canvas', 'surface', 'sunken', 'raised', 'selected', ...hovered];
/** What words are in on tints and buttons is found in the rules, see below. */
const text: Pairs = [
  ['text', grounds], ['text-2', grounds], ['text-3', grounds], ['accent-ink', grounds],
  // In a chosen answer of the setup guide.
  ['text', ['accent-tint', 'warn-bg']], ['text-2', ['accent-tint', 'danger-bg', 'warn-bg']], ['text-3', ['accent-tint', 'warn-bg']],
  ['danger-ink', ['surface', 'sunken', 'raised', 'hover-surface', 'selected', 'accent-tint']],
  ['warn-ink', ['surface', 'sunken', 'hover-surface', 'raised']], ['ok-ink', ['surface', 'raised']],
  ['notice-ink', ['notice-bg', 'notice-danger']],
];
const shapes: Pairs = [
  ['line-strong', ['canvas', 'surface', 'raised', 'accent-tint', 'warn-bg', 'selected']],
  ['focus', [...grounds, 'accent-tint']], ['notice-action', ['notice-bg', 'notice-danger']],
  ['accent', ['canvas', 'surface']], ['danger', ['canvas']],
  // The knob of a switch that is on.
  ['on-accent', ['accent']],
  // Bars are on their track, which is on the panel.
  ...['mark', 'ok-mark', 'warn-mark', 'danger-mark'].map((mark): Pairs[number] => [mark, ['surface', 'raised', 'hover-surface', 'canvas', 'sunken']]),
  ['ok-mark', ['ok-bg']], ['warn-mark', ['warn-bg', 'selected']], ['danger-mark', ['danger-bg']], ['mark', ['accent-tint', 'selected']],
];

for (const [name, theme] of Object.entries(themes)) {
  test(`${name}: colours can be told apart`, () => {
    expect([...tooLow(theme, text, 4.5), ...tooLow(theme, shapes, 3)]).toEqual([]);
  });
  test(`${name}: text can be read on the background it is given`, () => {
    const pairs = rules.flatMap(({ selector, body }): Pairs => {
      const ink = /(?:^|[\s;])color: var\(--([\w-]+)\)/.exec(body)?.[1];
      const ground = /background: var\(--([\w-]+)\)/.exec(body)?.[1];
      return ink && ground && ground !== 'hover' ? [[ink, [ground]]] : [];
    });
    expect(pairs.length).toBeGreaterThan(20);
    expect(tooLow(theme, pairs, 4.5)).toEqual([]);
  });
}

test('controls have an edge that can be seen', () => {
  const edge = (selector: string) => rules.filter((rule) => rule.selector.split(/,\s*/).includes(selector)).map(({ body }) => /border: 1px solid var\(--([\w-]+)\)/.exec(body)?.[1]);
  for (const control of ['.button', '.iconButton', 'input', 'select', 'textarea', '.searchBox', '.tagInput', '.tabs', '.themeSwitch', '.chip', '.menuButton', '.setupChoices label']) {
    expect([control, edge(control)]).toEqual([control, expect.arrayContaining(['line-strong'])]);
  }
  // Those that are filled have an edge that holds where the fill does not; 'mark' and 'danger-mark' are measured above.
  const filled = (selector: string) => rules.filter((rule) => rule.selector.startsWith(selector)).map(({ body }) => /border-color: var\(--([\w-]+)\)/.exec(body)?.[1]);
  expect(filled('.button.primary')).toEqual(['mark', 'mark']);
  expect(filled('.button.dangerSolid')).toEqual(['danger-mark', 'danger-mark']);
});

test('every colour is one of the tokens', () => {
  expect(ownColours(new URL('./', import.meta.url), /^$/)).toEqual([]);
  const used = new Set([...css.matchAll(/var\(--([\w-]+)\)/g)].map((m) => m[1]));
  const tokens = readFileSync(new URL('../../../../design/tokens.css', import.meta.url), 'utf8');
  expect([...used].filter((name) => !tokens.includes(`--${name}:`))).toEqual([]);
});

test('the site shows the same mark and accent', () => {
  const read = (path: string) => readFileSync(new URL(`../../../../${path}`, import.meta.url), 'utf8');
  const mark = read('design/favicon.svg');
  expect(read('site/favicon.svg')).toBe(mark);
  expect(mark).toContain(themes.light.accent);
});
