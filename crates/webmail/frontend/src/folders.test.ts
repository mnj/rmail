import { expect, test } from 'bun:test';
import { sortFolders, standardFolders } from './types';

test('the folders every account has are the ones the server makes', async () => {
  const source = await Bun.file(new URL('../../../common/src/maildir.rs', import.meta.url)).text();
  const list = /STANDARD_FOLDERS: [^=]*= &\[(.*?)\];/s.exec(source)![1];
  const made = [...list.matchAll(/\("(\w+)", "(?:\\\\(\w+))?"\)/g)].map(([, name, use]) => ({ name, special_use: use ? `\\${use}` : null, messages: 0, unread: 0 }));
  expect(made.length).toBeGreaterThan(1);
  expect(standardFolders).toEqual(sortFolders(made));
});

test('they stay on top, in the same order, once the others are there', () => {
  const own = { name: 'Accounts', special_use: null, messages: 1, unread: 1 };
  expect(sortFolders([own, ...standardFolders].reverse()).slice(0, standardFolders.length)).toEqual(standardFolders);
});
