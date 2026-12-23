// How this browser shows webmail: the theme and how close together the
// messages are. Kept in the browser, since they go with its screen.
import { useSyncExternalStore } from 'react';

export type Theme = 'system' | 'light' | 'dark';
export type Density = 'comfortable' | 'compact';
type Prefs = { theme: Theme; density: Density };

const themeKey = 'rmail-webmail-theme';
const densityKey = 'rmail-webmail-density';

function stored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return allowed.find((one) => one === value) ?? fallback;
  } catch {
    return fallback;
  }
}

let prefs: Prefs = {
  theme: stored(themeKey, ['light', 'dark'], 'system' as Theme),
  density: stored(densityKey, ['compact'], 'comfortable' as Density),
};
const listeners = new Set<() => void>();
const prefersDark = window.matchMedia('(prefers-color-scheme: dark)');

/** The style sheets only know light and dark, so that no colour is written down twice. */
function apply() {
  const root = document.documentElement;
  root.dataset.theme = prefs.theme === 'system' ? (prefersDark.matches ? 'dark' : 'light') : prefs.theme;
  root.dataset.density = prefs.density;
}
prefersDark.addEventListener('change', apply);
apply();

function change(next: Partial<Prefs>, key: string, value: string | null) {
  prefs = { ...prefs, ...next };
  apply();
  listeners.forEach((listener) => listener());
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // storage unavailable: lasts for this page load
  }
}
export const setTheme = (theme: Theme) => change({ theme }, themeKey, theme === 'system' ? null : theme);
export const setDensity = (density: Density) => change({ density }, densityKey, density === 'comfortable' ? null : density);

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
};
export const usePrefs = () => useSyncExternalStore(subscribe, () => prefs);

/** One pane at a time. The style sheets use the same widths. */
export const narrowScreen = () => window.matchMedia('(max-width: 860px)').matches;
export function useMedia(query: string): boolean {
  return useSyncExternalStore((listener) => {
    const media = window.matchMedia(query);
    media.addEventListener('change', listener);
    return () => media.removeEventListener('change', listener);
  }, () => window.matchMedia(query).matches);
}
