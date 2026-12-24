// Reads the colours from tokens.css and holds every pair that is used
// together to the contrast people need (WCAG 2.2: 4.5:1 for text, 3:1 for
// the edges of controls, icons that say something and the focus ring).
import { expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { Pairs, contrast, hovered, over, ownColours, themes, tooLow } from '../../../../../design/contrast';

const grounds = ['canvas', 'surface', 'sunken', 'raised', 'selected', ...hovered];
const text: Pairs = [
  ['text', grounds], ['text-2', grounds], ['text-3', grounds],
  ['accent-ink', [...grounds, 'accent-tint']],
  ['danger-ink', ['surface', 'sunken', 'raised', 'hover-surface', 'hover-raised', 'danger-bg']],
  ['ok-ink', ['surface', 'sunken', 'ok-bg']], ['info-ink', ['info-bg']], ['warn-ink', ['warn-bg']],
  ['on-accent', ['accent', 'accent-hover', 'danger', 'danger-hover']],
  ['notice-ink', ['notice-bg', 'notice-danger']], ['notice-action', ['notice-bg']],
];
const shapes: Pairs = [
  ['line-strong', ['canvas', 'surface', 'sunken', 'raised', 'selected']],
  ['focus', grounds],
  ['accent', ['canvas', 'surface']],
  ['mark', ['canvas', 'surface', 'selected', 'hover-surface']],
  ['star', ['surface', 'selected']],
];
/** Nothing to use, but it has to be seen where the sender's words begin. */
const edges: Pairs = [['line-edge', ['surface', 'sunken']]];

for (const [name, theme] of Object.entries(themes)) {
  test(`${name}: colours can be told apart`, () => {
    const lines: Pairs = name.includes('more') ? [['line', ['canvas', 'surface', 'sunken']], ['line-edge', ['surface', 'sunken']]] : [];
    expect([...tooLow(theme, text, 4.5), ...tooLow(theme, [...shapes, ...lines], 3), ...tooLow(theme, edges, 2)]).toEqual([]);
  });
  test(`${name}: hovering and choosing show`, () => {
    for (const ground of ['canvas', 'surface', 'raised']) expect(contrast(theme[`hover-${ground}`], theme[ground])).toBeGreaterThan(1.1);
    for (const ground of ['canvas', 'surface', 'hover-surface']) expect(contrast(theme.selected, theme[ground])).toBeGreaterThan(1.05);
  });
}

/** `percent` of a colour in another, as color-mix has it in sRGB. */
const mixed = (colour: string, ground: string, percent: number) => over(`rgb(${[1, 3, 5].map((at) => parseInt(colour.slice(at, at + 2), 16)).join(' ')} / ${percent / 100})`, ground);

test('events can be read on the colour of their calendar, also while hovered', () => {
  const views = readFileSync(new URL('./views.css', import.meta.url), 'utf8');
  const palette = /const palette = \[(.*?)\]/.exec(readFileSync(new URL('../calendar.tsx', import.meta.url), 'utf8'))![1];
  const rules = [...views.matchAll(/([^{}]*\.(?:chip|week-event|agenda-event)\b[^{}]*)\{([^}]*)\}/g)].map(([, selector, body]) => ({ selector: selector.replace(/\/\*.*?\*\//gs, '').trim(), body }));
  const shares = new Set(rules.flatMap(({ body }) => [...body.matchAll(/var\(--event\) (\d+)%, var\(--surface\)/g)].map((m) => Number(m[1]))));
  expect([...shares]).toContain(28);
  const inks = rules.flatMap(({ selector, body }) => [...body.matchAll(/(?<![\w-])color: var\(--([\w-]+)\)/g)].map((m) => [selector, m[1]]));
  expect(inks.map(([selector]) => selector)).toContain('.chip small');
  const low: string[] = [];
  for (const [name, theme] of Object.entries(themes)) for (const event of [theme.accent, ...palette.match(/#[0-9a-f]{6}/g)!]) for (const share of [0, ...shares]) for (const [selector, ink] of inks) {
    const ratio = contrast(theme[ink], mixed(event, theme.surface, share));
    if (!(ratio >= 4.5)) low.push(`${name}: ${selector}, ${ink} on ${share}% of ${event}: ${ratio.toFixed(2)}`);
  }
  expect(low).toEqual([]);
});

test('the other files have no colours of their own', () => {
  // Calendars are told apart by fixed colours after the first.
  expect(ownColours(new URL('../', import.meta.url), /calendar\.tsx$/)).toEqual([]);
  // It reads every file, which a busy disk makes slow.
}, 60_000);
