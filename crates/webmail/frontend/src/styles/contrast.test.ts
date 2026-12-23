// Reads the colours from tokens.css and holds every pair that is used
// together to the contrast people need (WCAG 2.2: 4.5:1 for text, 3:1 for
// the edges of controls, icons that say something and the focus ring).
import { expect, test } from 'bun:test';
import { readFileSync, readdirSync } from 'node:fs';

const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');

/** The custom properties of the first rule after `selector`, over those of `base`. */
function colours(selector: string, base: Record<string, string> = {}): Record<string, string> {
  const at = css.indexOf(`${selector} {`);
  if (at < 0) throw new Error(`no ${selector} in tokens.css`);
  const body = css.slice(at, css.indexOf('}', at));
  return { ...base, ...Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})\b/g)].map((m) => [m[1], m[2]])) };
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((at) => {
    const value = parseInt(hex.slice(at, at + 2), 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (high + 0.05) / (low + 0.05);
}

const grounds = ['canvas', 'surface', 'sunken', 'raised', 'hover', 'selected'];
const text: [string, string[]][] = [
  ['text', grounds], ['text-2', grounds], ['text-3', grounds],
  ['accent-ink', [...grounds, 'accent-tint']],
  ['danger-ink', ['surface', 'sunken', 'raised', 'hover', 'danger-bg']],
  ['ok-ink', ['surface', 'sunken', 'ok-bg']], ['info-ink', ['info-bg']], ['warn-ink', ['warn-bg']],
  ['on-accent', ['accent', 'accent-hover']],
  ['notice-ink', ['notice-bg', 'notice-danger']], ['notice-action', ['notice-bg']],
];
const shapes: [string, string[]][] = [
  ['line-strong', ['canvas', 'surface', 'sunken', 'raised', 'selected']],
  ['focus', grounds],
  ['accent', ['canvas', 'surface']],
  ['star', ['surface', 'selected']],
];
/** Nothing to use, but it has to be seen where the sender's words begin. */
const edges: [string, string[]][] = [['line-edge', ['surface', 'sunken']]];

const light = colours(':root');
for (const [name, theme] of Object.entries({ light, dark: colours(':root[data-theme="dark"]', light) })) {
  test(`${name} colours can be told apart`, () => {
    const low: string[] = [];
    for (const [pairs, least] of [[text, 4.5], [shapes, 3], [edges, 2]] as const) {
      for (const [ink, behind] of pairs) {
        for (const ground of behind) {
          const ratio = contrast(theme[ink], theme[ground]);
          if (!(ratio >= least)) low.push(`${ink} on ${ground}: ${ratio.toFixed(2)}, needs ${least}`);
        }
      }
    }
    expect(low).toEqual([]);
  });
}

test('the other files have no colours of their own', () => {
  const src = new URL('../', import.meta.url);
  const own = readdirSync(src, { recursive: true, encoding: 'utf8' })
    // Calendars are told apart by fixed colours after the first.
    .filter((name) => /\.(css|tsx)$/.test(name) && !/tokens\.css$|calendar\.tsx$/.test(name))
    .flatMap((name) => (readFileSync(new URL(name, src), 'utf8').match(/(?<![\w&])#(?:[0-9a-f]{3}){1,2}\b|\b(?:rgba?|hsla?|oklch)\([^)]*\)/gi) ?? []).map((colour) => `${name}: ${colour}`))
    .filter((colour) => !/#fff$/i.test(colour));
  expect(own).toEqual([]);
  // It reads every file, which a busy disk makes slow.
}, 60_000);

test('white on the colour of danger', () => {
  expect(contrast('#ffffff', light.danger)).toBeGreaterThanOrEqual(4.5);
});
