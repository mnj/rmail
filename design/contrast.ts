// For the contrast tests of webmail and the admin console: the colours of
// tokens.css in every theme, and how far two of them are apart (WCAG 2.2).
import { readFileSync, readdirSync } from 'node:fs';

type Colours = Record<string, string>;
/** A colour, and what it is seen on. */
export type Pairs = [string, string[]][];

const css = readFileSync(new URL('./tokens.css', import.meta.url), 'utf8');

/** The custom properties of the first rule for `selector` after `from`, over those of `base`. */
function colours(selector: string, base: Colours = {}, from = 0): Colours {
  const at = css.indexOf(`${selector} {`, from);
  if (at < 0) throw new Error(`no ${selector} in tokens.css`);
  const body = css.slice(at, css.indexOf('}', at));
  return { ...base, ...Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6}|rgb\([\d .]+\/ [\d.]+\));/g)].map((m) => [m[1], m[2]])) };
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((at) => {
    const value = parseInt(hex.slice(at, at + 2), 16) / 255;
    return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
/** A shade over a colour. */
export function over(shade: string, ground: string): string {
  const [r, g, b, alpha] = shade.match(/[\d.]+/g)!.map(Number);
  return `#${[r, g, b].map((value, i) => Math.round(value * alpha + parseInt(ground.slice(1 + 2 * i, 3 + 2 * i), 16) * (1 - alpha)).toString(16).padStart(2, '0')).join('')}`;
}
export function contrast(a: string, b: string): number {
  const [high, low] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (high + 0.05) / (low + 0.05);
}

/** Hover lies over the others. */
export const hovered = ['hover-canvas', 'hover-surface', 'hover-raised'];
const whole = (theme: Colours): Colours => ({ ...theme, ...Object.fromEntries(hovered.map((one) => [one, over(theme.hover, theme[one.slice(6)])])) });

const more = css.indexOf('(prefers-contrast: more)');
const light = colours(':root');
const dark = colours(':root[data-theme="dark"]', light);
export const themes: Record<string, Colours> = {
  light: whole(light),
  dark: whole(dark),
  'light, more contrast': whole(colours(':root', light, more)),
  'dark, more contrast': whole(colours(':root[data-theme="dark"]', dark, more)),
};

/** Which of the pairs have less contrast than `least`. */
export function tooLow(theme: Colours, pairs: Pairs, least: number): string[] {
  return pairs.flatMap(([ink, grounds]) => grounds.flatMap((ground) => {
    const ratio = contrast(theme[ink], theme[ground]);
    return ratio >= least ? [] : [`${ink} on ${ground}: ${ratio.toFixed(2)}, needs ${least}`];
  }));
}

/** The colours written out in the style sheets and components below `src`; white is let through. */
export function ownColours(src: URL, except: RegExp): string[] {
  return readdirSync(src, { recursive: true, encoding: 'utf8' })
    .filter((name) => /\.(css|tsx)$/.test(name) && !except.test(name))
    .flatMap((name) => (readFileSync(new URL(name, src), 'utf8').match(/(?<![\w&])#(?:[0-9a-f]{3}){1,2}\b|\b(?:rgba?|hsla?|oklch)\([^)]*\)/gi) ?? []).map((colour) => `${name}: ${colour}`))
    .filter((colour) => !/#fff$/i.test(colour));
}
