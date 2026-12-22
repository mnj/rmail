import { expect, test } from 'bun:test';
import { ignoreHeldEnter } from './ui';

/** Whether a key press on an element that matches `within` is let through. */
function pressed(key: string, repeat: boolean, within = 'button') {
  let allowed = true;
  const target = { closest: (selector: string) => (selector.split(', ').includes(within) ? target : null) };
  ignoreHeldEnter({ key, repeat, target, preventDefault: () => { allowed = false; } } as unknown as KeyboardEvent);
  return allowed;
}

test('holding Enter presses a button once', () => {
  expect(pressed('Enter', false)).toBe(true);
  expect(pressed('Enter', true)).toBe(false);
  // Nor does it submit the form of a dialog it opened.
  expect(pressed('Enter', true, 'input')).toBe(false);
});

test('other held keys, and Enter where text is written, still repeat', () => {
  expect(pressed('ArrowDown', true)).toBe(true);
  expect(pressed('Enter', true, 'textarea')).toBe(true);
  expect(pressed('Enter', true, '[contenteditable]')).toBe(true);
});
