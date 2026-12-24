import { describe, expect, test } from 'bun:test';
import { FORWARDED, aroundSignature, signatureText, withSignature } from './signature';
import type { Identity } from './types';
import { growsWithSize } from '../testing/pace';

const written = (signature: string) => signatureText({ text_signature: signature } as Identity);
const patterns = ['Costs $$5', 'A $& B', 'A $` B', "A $' B", '$1 $<name>', 'Two\nlines $$'];
const quote = '\n\nOn Monday, Bob wrote:\n> Hello\n> -- \n> A $& B\n';

test('a signature is marked as one', () => {
  expect(written('Ann\nExample')).toBe('\n\n-- \nAnn\nExample');
  expect(written('')).toBe('');
  expect(signatureText()).toBe('');
});

describe('another sender', () => {
  test('there and back leaves the text as it was, whatever is in the signatures', () => {
    for (const one of patterns) {
      for (const other of patterns) {
        for (const text of ['', 'Hi', 'Hi $& $$\n']) {
          for (const rest of ['', quote]) {
            const before = `${text}${written(one)}${rest}`;
            const after = withSignature(before, patterns, other);
            expect(after).toBe(`${text}${written(other)}${rest}`);
            expect(withSignature(after, patterns, one)).toBe(before);
          }
        }
      }
    }
  });

  test('a draft that lost the blanks at the ends of lines has its signature all the same', () => {
    expect(withSignature('Hi\n\n--\nAnn', ['Bob', 'Ann '], 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('there is room above it', () => {
    expect(withSignature('-- \nAnn', ['Ann', 'Bob'], 'Bob')).toBe('\n\n-- \nBob');
  });

  test('of two that begin alike the whole one goes', () => {
    expect(withSignature('Hi\n\n-- \nAnn\nExample', ['Ann', 'Ann\nExample'], 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('from none to one, and to none', () => {
    expect(withSignature('Hi', ['Ann'], 'Ann')).toBe('Hi\n\n-- \nAnn');
    expect(withSignature('', ['Ann'], 'Ann')).toBe('\n\n-- \nAnn');
    expect(withSignature(`Hi${quote}`, ['Ann'], 'Ann')).toBe(`Hi\n\n-- \nAnn${quote}`);
    expect(withSignature(`Hi\n\n-- \nAnn${quote}`, ['Ann'], '')).toBe(`Hi${quote}`);
    expect(withSignature('Hi', ['Ann'], '')).toBe('Hi');
  });

  test('above a message that is forwarded, and not in it', () => {
    const forwarded = `\n\n${FORWARDED}\nFrom: Bob\n\nHello\n\n-- \nAnn\n`;
    expect(withSignature(`Look${forwarded}`, ['Ann', 'Bob'], 'Bob')).toBe(`Look\n\n-- \nBob${forwarded}`);
  });

  test('one that the user wrote stays the only one', () => {
    expect(withSignature('Hi\n\n-- \nAnn, on the move', ['Ann', 'Bob'], 'Bob')).toBe('Hi\n\n-- \nAnn, on the move');
  });
});

test('around the signature', () => {
  expect(aroundSignature('Hi\n\n-- \nAnn\nmore', ['Ann'])).toEqual({ before: ['Hi', ''], after: ['more'] });
  expect(aroundSignature('Hi', ['Ann', ''])).toBeNull();
});

test('a long text takes no longer for its size', async () => {
  for (const piece of ['-- \n', '\n', '--\nAnn\n']) await growsWithSize(100_000, (size) => withSignature(piece.repeat(size), ['Ann\nExample'], 'Bob'), JSON.stringify(piece));
}, 300_000);
