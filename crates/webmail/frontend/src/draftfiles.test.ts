import { expect, test } from 'bun:test';
import { Stored, Upload, filesAfterSave } from './draftfiles';

const upload = (filename: string): Upload => ({ filename, content_type: 'text/plain', data: '', size: 1 });
const stored = (filename: string, uid: number, index: number): Stored => ({ folder: 'Drafts', uid, index, filename, size: 1 });

test('after a save the attachments are those of the draft', () => {
  const [a, b, c] = [upload('a'), upload('b'), stored('c', 1, 1)];
  const sent = { stored: [c], uploads: [a, b] };
  const saved = [stored('a', 2, 1), stored('b', 2, 2), stored('c', 2, 3)];
  expect(filesAfterSave(sent, sent, saved)).toEqual({ stored: saved, uploads: [] });
});

test('what was added or removed during the save stays added or removed', () => {
  const [a, b, c, late] = [upload('a'), upload('b'), stored('c', 1, 1), upload('late')];
  const sent = { stored: [c], uploads: [a, b] };
  const saved = [stored('a', 2, 1), stored('b', 2, 2), stored('c', 2, 3)];
  expect(filesAfterSave(sent, { stored: [c], uploads: [b, late] }, saved)).toEqual({ stored: [saved[1], saved[2]], uploads: [late] });
  expect(filesAfterSave(sent, { stored: [], uploads: [a, b] }, saved)).toEqual({ stored: [saved[0], saved[1]], uploads: [] });
});

test('a draft with more in it than was sent is taken as it is', () => {
  const saved = [stored('image', 2, 1), stored('a', 2, 2)];
  const a = upload('a');
  expect(filesAfterSave({ stored: [], uploads: [a] }, { stored: [], uploads: [] }, saved)).toEqual({ stored: saved, uploads: [] });
});
