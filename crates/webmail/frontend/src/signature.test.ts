import { describe, expect, test } from 'bun:test';
import { FORWARDED, aroundSignature, signatureText, withSignature } from './signature';
import type { Identity } from './types';
import { growsWithSize } from '../testing/pace';

const written = (signature: string) => signatureText({ text_signature: signature } as Identity);
const patterns = ['-- \nAnn', 'Ann', 'Costs $$5', 'A $& B', 'A $` B', "A $' B", '$1 $<name>', 'Two\nlines $$'];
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
            const after = withSignature(before, patterns, one, other);
            expect(after).toBe(`${text}${written(other)}${rest}`);
            expect(withSignature(after, patterns, other, one)).toBe(before);
          }
        }
      }
    }
  });

  test('a draft that lost the blanks at the ends of lines has its signature all the same', () => {
    expect(withSignature('Hi\n\n--\nAnn', ['Bob', 'Ann '], 'Ann ', 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('there is room above it', () => {
    expect(withSignature('-- \nAnn', ['Ann', 'Bob'], 'Ann', 'Bob')).toBe('\n\n-- \nBob');
  });

  test('of two that begin alike the whole one goes', () => {
    expect(withSignature('Hi\n\n-- \nAnn\nExample', ['Ann', 'Ann\nExample'], 'Ann\nExample', 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('of two that begin alike the shorter one of the sender may have a line of the user under it', () => {
    const [ann, both] = ['Ann', 'Ann\nExample'];
    for (const text of ['Hi\n\n-- \nAnn\nExample', `Hi\n\n--\nAnn\nExample${quote}`, 'Hi\n\n-- \nAnn\nExample\nPS: the keys']) {
      // Also when the sender is neither of the two, or not known.
      for (const last of [ann, '', 'Bob', null]) for (const next of ['Bob', '', both, ann]) expect(withSignature(text, [ann, both, 'Bob'], last, next)).toBe(text);
      expect(withSignature(text, [ann, both, 'Bob'], both, '')).toBe(text.replace(/\n\n-- ?\nAnn\nExample/, ''));
    }
    // One alone is certain, also when two senders have the same.
    expect(withSignature('Hi\n\n-- \nAnn\nmore', [ann, both, 'Bob'], ann, 'Bob')).toBe('Hi\n\n-- \nBob\nmore');
    expect(withSignature('Hi\n\n-- \nAnn\nExample', [both, `${both} `, 'Bob'], 'Bob', 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('none is added while it is not known who the sender was', () => {
    expect(withSignature('Hi', ['Ann'], null, 'Ann')).toBe('Hi');
    expect(withSignature('Hi\n\n-- \nAnn', ['Ann', 'Bob'], null, 'Bob')).toBe('Hi\n\n-- \nBob');
  });

  test('from none to one, and to none', () => {
    expect(withSignature('Hi', ['Ann'], '', 'Ann')).toBe('Hi\n\n-- \nAnn');
    expect(withSignature('', ['Ann'], '', 'Ann')).toBe('\n\n-- \nAnn');
    expect(withSignature(`Hi${quote}`, ['Ann'], '', 'Ann')).toBe(`Hi\n\n-- \nAnn${quote}`);
    expect(withSignature(`Hi\n\n-- \nAnn${quote}`, ['Ann'], 'Ann', '')).toBe(`Hi${quote}`);
    expect(withSignature('Hi', ['Ann'], 'Ann', '')).toBe('Hi');
  });

  test('above a message that is forwarded, and not in it', () => {
    for (const rest of ['', '\nOn Monday, Eve wrote:\n> Hello\n']) {
      const forwarded = `\n\n${FORWARDED}\nFrom: Bob\n\nHello\n\n-- \nAnn\n${rest}`;
      expect(withSignature(`Look${forwarded}`, ['Ann', 'Bob'], '', 'Bob')).toBe(`Look\n\n-- \nBob${forwarded}`);
      expect(withSignature(`Look\n\n-- \nAnn${forwarded}`, ['Ann', 'Bob'], 'Ann', 'Bob')).toBe(`Look\n\n-- \nBob${forwarded}`);
      expect(withSignature(`Look${forwarded}`, ['Ann', 'Bob'], 'Ann', 'Bob')).toBe(`Look${forwarded}`);
    }
  });

  test('one that the user wrote stays the only one', () => {
    for (const own of ['Hi\n\n-- \nAnn, on the move', 'Hi\n\nAnn, on the move', `Hi${quote}Yes\n-- \nAnn, on the move`]) {
      expect(withSignature(own, ['Ann', 'Bob'], 'Ann', 'Bob')).toBe(own);
      expect(withSignature(own, ['Ann', 'Bob'], 'Ann', '')).toBe(own);
    }
    // Also after a sender without one.
    for (const own of ['Hi\n\n-- \nAnn, on the move', `Hi${quote}Yes\n-- \nAnn, on the move`]) expect(withSignature(own, ['Ann', 'Bob'], '', 'Bob')).toBe(own);
  });

  test('below what is quoted, it is still the only one', () => {
    for (const above of [`Hi${quote}Yes\n\n`, 'Hi\n> a line of my own\nmore\n\n', '\n> Hello\n\n']) {
      expect(withSignature(`${above}-- \nAnn`, ['Ann', 'Bob'], 'Ann', 'Bob')).toBe(`${above}-- \nBob`);
      expect(withSignature(`${above}-- \nAnn`, ['Ann', 'Bob'], '', 'Bob')).toBe(`${above}-- \nBob`);
    }
  });

  test('none is put into a text whose quote may be none', () => {
    const text = 'Hi\n> a line of my own\nmore';
    expect(withSignature(text, ['Ann'], '', 'Ann')).toBe(text);
  });

  test('what is typed under it stays', () => {
    expect(withSignature('Hi\n\n-- \nAnn\nPS: the keys', ['Ann', 'Bob'], 'Ann', 'Bob')).toBe('Hi\n\n-- \nBob\nPS: the keys');
    expect(withSignature('Hi\n\n-- \nAnn\nPS: the keys', ['Ann', 'Bob'], 'Ann', '')).toBe('Hi\nPS: the keys');
  });

  test('of two nobody knows which one is meant', () => {
    const text = 'Hi\n\n-- \nAnn\n\nOn Monday, Ann wrote:\nHello\n-- \nAnn';
    for (const last of ['Ann', '']) expect(withSignature(text, ['Ann', 'Bob'], last, 'Bob')).toBe(text);
  });
});

test('around the signature', () => {
  expect(aroundSignature('Hi\n\n-- \nAnn\nmore', ['Ann'], 'Ann')).toEqual({ before: ['Hi', ''], after: ['more'] });
  expect(aroundSignature('Hi', ['Ann', ''], '')).toBeNull();
  expect(aroundSignature(`Hi\n\n${FORWARDED}\n\n-- \nAnn`, ['Ann'], 'Ann')).toBeNull();
});

test('a long text takes no longer for its size', async () => {
  for (const piece of ['-- \n', '\n', '--\nAnn\n']) await growsWithSize(100_000, (size) => withSignature(piece.repeat(size), ['Ann\nExample'], '', 'Bob'), JSON.stringify(piece));
}, 300_000);
