// Uses webmail as a person does, in a running demo (see capture.sh): every
// view at desktop and phone width, light and dark; Back, Forward, reload and
// links to a place; choosing ranges; the keyboard alone; what is not saved.
// Fails on anything unexpected in the console, on a page that scrolls
// sideways and, on the phone, on targets too small for a finger.
import { chromium } from 'playwright';

const webmail = process.env.WEBMAIL_URL ?? 'https://127.0.0.1:18081';
const password = 'Demo-pass-123';
/** Names of checks to run, or all: `node check-webmail.mjs history phone`. */
const only = process.argv.slice(2);

// Chromium that Playwright was not made for can crash on sandboxed frames in a process of their own.
const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH, args: ['--disable-features=IsolateSandboxedIframes'] } : {});
const desktop = { viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true };
const laptop = { ...desktop, viewport: { width: 1024, height: 768 } };
const phone = { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, ignoreHTTPSErrors: true };

const failures = [];
let where = '';
const fail = (text) => { failures.push(`${where}: ${text}`); console.log(`  FAILED ${where}: ${text}`); };
function expect(ok, text) { if (!ok) fail(text); }

/** What the browser says about blocked remote images in the demo mail is what should happen. */
const expected = /Content Security Policy|status of 401|ERR_INTERNET_DISCONNECTED|ERR_FAILED/;
/** What a step does on purpose, while it runs. */
let provoked = null;

async function open(options, theme = 'light') {
  const context = await browser.newContext(options);
  await context.addInitScript((t) => { try { localStorage.setItem('rmail-webmail-theme', t); } catch { /* a sandboxed message */ } }, theme);
  const watch = (page) => {
    page.setDefaultTimeout(15000);
    page.on('console', (message) => { if (['error', 'warning'].includes(message.type()) && !expected.test(message.text()) && !provoked?.test(message.text())) fail(`console: ${message.text().slice(0, 300)}`); });
    page.on('pageerror', (error) => fail(`error: ${error.message}`));
    page.on('dialog', (dialog) => { if (dialog.type() !== 'beforeunload') fail(`a dialog of the browser: ${dialog.message()}`); dialog.accept().catch(() => undefined); });
  };
  context.on('page', watch);
  const page = await context.newPage();
  await page.goto(webmail);
  await page.fill('input[autocomplete=username]', 'alice@example.com');
  await page.fill('input[type=password]', password);
  await page.click('button[type=submit]');
  await page.waitForSelector('.message-list .row');
  return { context, page };
}

const hash = (page) => page.evaluate(() => location.hash);
const go = async (page, to, selector) => { await page.evaluate((h) => { location.hash = h; }, to); await page.waitForSelector(selector); };
const row = (n) => `.message-list .row >> nth=${n}`;
const settle = (page, ms = 250) => page.waitForTimeout(ms);
const focused = (page) => page.evaluate(() => { const a = document.activeElement; return a ? `${a.tagName} ${a.getAttribute('aria-label') ?? a.textContent.trim().slice(0, 40)}` : ''; });

/** Nothing scrolls sideways, there is one main and a heading in it, every control has a name. */
async function lookOver(page, touch) {
  const problems = await page.evaluate((touch) => {
    const problems = [];
    const over = document.documentElement.scrollWidth - innerWidth;
    if (over > 0) problems.push(`scrolls sideways by ${over}px`);
    for (const box of document.querySelectorAll('main *')) {
      const style = getComputedStyle(box);
      if (box.scrollWidth > box.clientWidth + 1 && ['auto', 'scroll'].includes(style.overflowX) && box.clientWidth && !box.matches('.editor-toolbar, .raw-source, pre, textarea')) problems.push(`${box.className || box.tagName} scrolls sideways`);
    }
    if (document.querySelectorAll('main').length !== 1) problems.push('not one main');
    const shown = (element) => element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden';
    if (![...document.querySelectorAll('main h1')].some(shown) && ![...document.querySelectorAll('main h2')].some(shown)) problems.push('no heading');
    for (const control of document.querySelectorAll('button, a[href], input:not([type=hidden]), select, textarea, [contenteditable=true]')) {
      if (!shown(control)) continue;
      const name = control.getAttribute('aria-label') || control.textContent.trim() || control.title || control.labels?.[0]?.textContent.trim() || control.placeholder;
      if (!name) problems.push(`no name: ${control.outerHTML.slice(0, 120)}`);
      if (!touch || control.type === 'file') continue;
      // A checkbox is as large as the label around it. An event in the week is as
      // high as it is long; the agenda has the same ones at full size.
      const target = control.matches('input[type=checkbox], input[type=radio]') ? control.closest('label') ?? control : control.closest('.search-field') && control.matches('input') ? control.closest('.search-field') : control;
      const { width, height } = target.getBoundingClientRect();
      if (width && height && (width < 24 || height < 43.5) && !control.closest('.label-chip, .week')) problems.push(`small (${Math.round(width)}x${Math.round(height)}): ${name.slice(0, 40)}`);
    }
    return [...new Set(problems)];
  }, touch);
  problems.forEach(fail);
}

const views = [
  ['#/mail/INBOX', '.message-list .row'], ['#/mail/Sent', '.list-head h1'], ['#/mail/INBOX?q=review', '.message-list .row'],
  ['#/calendar', '.calendar-bar'], ['#/calendar/week', '.week'], ['#/calendar/month', '.month'], ['#/calendar/agenda', '.calendar-bar'],
  ['#/contacts', '.split-item'], ['#/tasks', '.task-row'], ['#/notes', '.split-item'], ['#/files', '.page-foot'], ['#/settings', '.settings-list'],
  ...['general', 'writing', 'signatures', 'scheduled', 'organize', 'filters', 'away', 'sharing', 'security', 'encryption', 'shortcuts'].map((s) => [`#/settings/${s}`, '.section h2']),
];

const checks = {
  async views() {
    for (const [name, options] of Object.entries({ desktop, laptop, phone })) for (const theme of ['light', 'dark']) {
      const { context, page } = await open(options, theme);
      for (const [to, selector] of views) {
        where = `${name} ${theme} ${to}`;
        try { await go(page, to, selector); await settle(page); await lookOver(page, name === 'phone'); } catch (error) { fail(error.message.split('\n')[0]); }
      }
      for (let n = 0; n < 12; n++) {
        await go(page, '#/mail/INBOX', '.message-list .row');
        where = `${name} ${theme} message ${n}`;
        try { await page.click(`${row(n)} >> .row-main`); await page.waitForSelector('.message-head'); await settle(page, 400); await lookOver(page, name === 'phone'); } catch (error) { fail(error.message.split('\n')[0]); }
      }
      await context.close();
    }
  },

  async history() {
    const { context, page } = await open(desktop);
    await page.click(`${row(4)} >> .row-main`);
    await page.waitForSelector('.message-head');
    const subject = await page.textContent('.subject-line');
    const address = await hash(page);
    expect(/^#\/mail\/INBOX\/m\/\d+-\d+$/.test(address), `the address of a message is ${address}`);
    await page.goBack(); await settle(page);
    expect(await hash(page) === '#/mail/INBOX' && !(await page.isVisible('.message-head')), 'Back does not close the message');
    await page.goForward(); await page.waitForSelector('.message-head');
    expect(await page.textContent('.subject-line') === subject, 'Forward opens another message');
    await page.reload(); await page.waitForSelector('.message-head');
    expect(await page.textContent('.subject-line') === subject, 'a reload opens another message');
    const tab = await context.newPage();
    await tab.goto(`${webmail}/${address}`); await tab.waitForSelector('.message-head');
    expect(await tab.textContent('.subject-line') === subject, 'a new tab opens another message');
    await tab.close();
    const [other] = await Promise.all([context.waitForEvent('page'), page.click(`${row(2)} >> .row-main`, { modifiers: ['Control'] })]);
    await other.waitForSelector('.message-head');
    await other.close();

    // A chain of j is one step of Back; then a folder, a search and other views.
    await page.goBack(); await settle(page);
    await page.click(`${row(0)} >> .row-main`); await page.waitForSelector('.message-head');
    await page.keyboard.press('j'); await page.keyboard.press('j'); await settle(page);
    await page.goBack(); await settle(page);
    expect(await hash(page) === '#/mail/INBOX', `Back after j j is at ${await hash(page)}`);
    await page.click('.folders a:has-text("Sent")'); await settle(page);
    await page.goBack(); await page.waitForSelector('.list-head h1:has-text("Inbox")');
    await page.fill('.search-field input', 'review'); await page.keyboard.press('Enter');
    await page.waitForSelector('.list-head h1:has-text("Results")');
    expect(await hash(page) === '#/mail/INBOX?q=review', `a search is at ${await hash(page)}`);
    expect(!page.url().split('#')[0].includes('review'), 'the search is sent to the server in the address');
    await page.reload(); await page.waitForSelector('.list-head h1:has-text("Results")');
    expect(await page.inputValue('.search-field input') === 'review', 'the search field is empty after a reload');
    await page.goBack(); await page.waitForSelector('.list-head h1:has-text("Inbox")');
    expect(await page.inputValue('.search-field input') === '', 'the search field keeps the text after Back');
    await page.click('.rail a:has-text("Calendar")'); await page.waitForSelector('.calendar-bar');
    await page.click('.choice button:has-text("Month")'); await page.waitForSelector('.month');
    const month = await page.textContent('.calendar-bar h1');
    await page.click('button[aria-label=Next]'); await settle(page);
    const next = await page.textContent('.calendar-bar h1');
    expect(next !== month, 'Next stays in the month');
    await page.reload(); await page.waitForSelector('.month');
    expect(await page.textContent('.calendar-bar h1') === next, 'a reload loses the month');
    await page.goBack(); await settle(page);
    expect(await page.textContent('.calendar-bar h1') === month, 'Back does not return to the month before');
    await page.click('.rail a:has-text("Settings")'); await page.waitForSelector('.settings-list');
    await page.fill('input[aria-label="Search settings"]', 'signature'); await page.keyboard.press('Enter');
    await page.waitForSelector('.section h2:has-text("Names and signatures")');
    await page.reload(); await page.waitForSelector('.section h2:has-text("Names and signatures")');
    // Nonsense in the address is the Inbox, not an empty page.
    await go(page, '#/mail/%E0%A4%A', '.message-list .row');
    await go(page, '#/nowhere/at/all', '.message-list .row');
    await context.close();
  },

  async dialogs() {
    const { context, page } = await open(desktop);
    await page.click(`${row(3)} >> .row-main`); await page.waitForSelector('.message-head');
    const address = await hash(page);
    await page.click('.reader-actions button[aria-label=More]'); await page.waitForSelector('.menu');
    expect((await focused(page)).startsWith('BUTTON'), 'the menu does not take the focus');
    await page.goBack(); await settle(page);
    expect(!(await page.isVisible('.menu')) && await hash(page) === address, 'Back does not just close the menu');
    await page.click('.reader-actions button[aria-label=More]'); await page.click('.menu button:has-text("View source")');
    await page.waitForSelector('.dialog');
    await page.keyboard.press('Escape'); await settle(page);
    expect(!(await page.isVisible('.dialog')), 'Escape does not close the dialog');
    expect(await focused(page) === 'BUTTON More', `the focus returns to ${await focused(page)}`);
    // Entries of what was closed by hand do not swallow a press of Back.
    await page.goBack(); await settle(page, 500);
    expect(await hash(page) === '#/mail/INBOX', `one Back after dialogs is at ${await hash(page)}`);
    // Held Enter opens the question, which starts on Cancel, and does not answer it.
    await page.click('button:has-text("New folder")');
    await page.fill('.dialog input', 'Check'); await page.keyboard.press('Enter');
    await page.waitForSelector('.folder a:has-text("Check")');
    await page.hover('.folder:has-text("Check")'); await page.click('button[aria-label="Actions for Check"]');
    await page.focus('.menu button:has-text("Delete")');
    for (let i = 0; i < 8; i++) { await page.keyboard.down('Enter'); await settle(page, 40); }
    await page.keyboard.up('Enter'); await settle(page);
    expect(await page.isVisible('.dialog:has-text("Check")') && await focused(page) === 'BUTTON Cancel', 'holding Enter answers the question');
    await page.click('.dialog button:has-text("Delete")');
    await page.waitForSelector('.folder a:has-text("Check")', { state: 'detached' });
    // A message that is gone says so, and offers nothing to do to it.
    provoked = /status of 404/;
    await go(page, '#/mail/INBOX/m/1-999999', '.reader-error');
    await settle(page); provoked = null;
    expect(!(await page.isVisible('.reader-actions button[aria-label^=Archive]')), 'a message that is gone can be archived');
    await context.close();
  },

  async ranges() {
    const { context, page } = await open(desktop);
    const selected = async () => Number((await page.textContent('.bulk > span').catch(() => '0')).split(' ')[0]);
    await page.check(`${row(1)} >> input`);
    await page.click(`${row(5)} >> .row-main`, { modifiers: ['Shift'] });
    expect(await selected() === 5, `Shift and a click choose ${await selected()} of 5`);
    expect(await page.evaluate(() => String(getSelection())) === '', 'Shift and a click choose text too');
    await page.click(`${row(8)} >> input`, { modifiers: ['Shift'] });
    expect(await selected() === 8, `Shift and a checkbox make ${await selected()} of 8`);
    const box = await page.locator(row(9)).boundingBox();
    await page.keyboard.press('Escape'); await settle(page);
    expect(!(await page.isVisible('.bulk')), 'Escape keeps the selection');
    expect((await page.locator(row(9)).boundingBox()).y === box.y, 'the list moves with the selection');
    // From the open message.
    await page.click(`${row(2)} >> .row-main`); await page.waitForSelector('.message-head');
    await page.click(`${row(4)} >> .row-main`, { modifiers: ['Shift'] });
    expect(await selected() === 3, `from the open message, ${await selected()} of 3`);
    // A refresh keeps ticks and scroll position.
    await page.evaluate(() => { document.querySelector('.message-list').scrollTop = 700; });
    const top = (await page.locator(row(12)).boundingBox()).y;
    await page.click('button[aria-label=Refresh]'); await settle(page, 1200);
    expect(await selected() === 3, 'a refresh drops ticks');
    expect(Math.abs((await page.locator(row(12)).boundingBox()).y - top) < 2, 'a refresh moves the list');
    await context.close();
  },

  async keyboard() {
    const { context, page } = await open(desktop);
    await page.evaluate(() => document.activeElement?.blur());
    await page.keyboard.press('Tab');
    expect(await focused(page) === 'BUTTON Skip to content', `Tab starts at ${await focused(page)}`);
    await page.keyboard.press('Enter');
    expect((await focused(page)).startsWith('MAIN'), 'the skip button does not go to the content');
    // Everything on the page is reached, and shows it.
    const seen = new Set();
    for (let i = 0; i < 60; i++) {
      await page.keyboard.press('Tab');
      const state = await page.evaluate(() => {
        const a = document.activeElement;
        const marks = [a, a.parentElement, a.closest('.search-field')].filter(Boolean).some((e) => getComputedStyle(e).outlineStyle !== 'none' || getComputedStyle(e, '::before').outlineStyle !== 'none' || getComputedStyle(e).boxShadow !== 'none');
        return { name: a.getAttribute('aria-label') ?? a.textContent.trim().slice(0, 30), marks };
      });
      seen.add(state.name);
      if (!state.marks) fail(`no visible focus on ${state.name}`);
    }
    for (const name of ['New message', 'Select all', 'New folder', 'Refresh']) expect(seen.has(name), `Tab does not reach ${name}`);
    await page.keyboard.press('Escape');
    await page.evaluate(() => document.activeElement?.blur());
    await page.keyboard.press('j'); await page.waitForSelector('.message-head');
    const first = await page.textContent('.subject-line');
    await page.keyboard.press('j'); await settle(page, 500);
    expect(await page.textContent('.subject-line') !== first, 'j stays at the message');
    await page.keyboard.press('k'); await settle(page, 500);
    expect(await page.textContent('.subject-line') === first, 'k does not go back');
    await page.keyboard.press('x');
    expect((await page.textContent('.bulk > span')) === '1 selected', 'x does not select');
    await page.keyboard.press('x');
    await page.keyboard.press('?'); await page.waitForSelector('.dialog .shortcuts');
    await page.keyboard.press('j'); await settle(page);
    expect(await page.textContent('.subject-line') === first, 'a shortcut works behind a dialog');
    await page.keyboard.press('Escape'); await settle(page);
    await page.keyboard.press('Escape'); await settle(page);
    expect(!(await page.isVisible('.message-head')), 'Escape does not close the message');
    expect((await focused(page)).startsWith('A'), `closing leaves the focus at ${await focused(page)}`);
    await page.keyboard.press('/');
    expect((await focused(page)).startsWith('INPUT'), '/ does not go to the search field');
    await page.keyboard.type('je#'); // text, not shortcuts
    expect(await page.inputValue('.search-field input') === 'je#', 'typing in the search field does something else');
    await context.close();
  },

  async moving() {
    const { context, page } = await open(desktop);
    const subject = await page.textContent(`${row(6)} >> .subject`);
    const count = async () => (await page.textContent('.list-count')).trim();
    const before = await count();
    await page.click(`${row(6)} >> .row-main`); await page.waitForSelector('.message-head');
    await page.keyboard.down('e'); for (let i = 0; i < 5; i++) await page.keyboard.down('e'); await page.keyboard.up('e');
    await page.waitForSelector('.toast >> text=Archived: 1 message');
    await settle(page, 500);
    expect(await page.textContent(`${row(6)} >> .subject`) === await page.textContent('.subject-line'), 'the next message is not the one opened');
    await page.click('.toast-action:has-text("Undo")'); await page.waitForSelector('.toast >> text=Moved back');
    await settle(page, 800);
    expect(await count() === before, `after Undo there are ${await count()}, not ${before}`);
    expect((await page.locator(`.message-list .subject:text-is(${JSON.stringify(subject)})`).count()) > 0, 'the message is not back');
    await context.close();
  },

  async unsaved() {
    const { context, page } = await open(desktop);
    // A note.
    await go(page, '#/notes', '.split-item');
    await page.click('.split-item >> nth=0'); await page.waitForSelector('.note-editor textarea');
    const text = await page.inputValue('.note-editor textarea');
    await page.fill('.note-editor textarea', `${text} and more`);
    await page.goBack(); await page.waitForSelector('.dialog:has-text("Leave without saving?")');
    expect(await focused(page) === 'BUTTON Cancel', 'the question does not start on Cancel');
    await page.keyboard.press('Enter'); await settle(page);
    expect(await page.inputValue('.note-editor textarea') === `${text} and more`, 'Cancel loses the text');
    await page.click('.rail a:has-text("Tasks")'); await page.waitForSelector('.dialog');
    await page.click('.dialog button:has-text("Leave")'); await page.waitForSelector('.task-row');
    // A new contact, given up without a change: no question.
    await go(page, '#/contacts', '.split-item');
    await page.click('button:has-text("New contact")'); await page.waitForSelector('.contact-editor');
    await page.goBack(); await settle(page);
    expect(await hash(page) === '#/contacts' && !(await page.isVisible('.dialog')), 'Back does not just close an empty form');
    // Settings.
    await go(page, '#/settings/away', '.section h2');
    expect(await page.isDisabled('.save-bar .primary'), 'there is something to save before a change');
    await page.click('.section input[type=checkbox]');
    await page.waitForSelector('.save-bar >> text=Not saved yet');
    await page.click('.save-bar button:has-text("Undo changes")');
    await go(page, '#/settings/signatures', '.section h2'); await settle(page, 600);
    expect(await page.isDisabled('.save-bar .primary'), 'signatures count as changed when they open');
    // A message being written: put aside, and into Drafts when another begins.
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.click('.folders .primary'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose label:has-text("Subject") input', 'Check: unsaved');
    await page.click('.compose button[title=Minimize]'); await page.waitForSelector('.compose-bar');
    await page.click('.rail a:has-text("Calendar")'); await page.waitForSelector('.calendar-bar');
    await page.click('.compose-bar button >> nth=0');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === 'Check: unsaved', 'the message does not survive another view');
    await page.click('.compose button[title=Minimize]');
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.keyboard.press('c'); await page.waitForSelector('.toast >> text=is in Drafts');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === '', 'the new message is the one before');
    await page.click('.compose button[aria-label=Discard]');
    await page.click('.folders a:has-text("Drafts")');
    await page.click('.message-list .row-main:has-text("Check: unsaved")'); await page.waitForSelector('.message-head');
    await page.keyboard.press('Delete'); await page.waitForSelector('.toast >> text=Deleted');
    await context.close();
  },

  async phone() {
    const { context, page } = await open(phone);
    await page.click(`${row(1)} >> .row-main`); await page.waitForSelector('.message-head');
    expect(!(await page.isVisible('.rail')), 'the bar takes room while reading');
    await page.goBack(); await page.waitForSelector('.message-list .row');
    expect(await page.isVisible('.rail') && !(await page.isVisible('.message-head')), 'Back does not close the message');
    await page.click('button[aria-label=Folders]'); await page.waitForSelector('.drawer');
    await page.goBack(); await settle(page);
    expect(!(await page.isVisible('.drawer')) && await hash(page) === '#/mail/INBOX', 'Back does not close the folders');
    await page.click('.compose-float'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose label:has-text("Subject") input', 'Written on the train');
    await page.goBack(); await page.waitForSelector('.compose-bar');
    expect(await page.isVisible('.message-list .row >> nth=0'), 'Back does not show the list');
    await page.click('.compose-bar button >> nth=0');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === 'Written on the train', 'the draft does not survive Back');
    await page.click('.compose button[aria-label=Discard]'); await settle(page);
    await page.click('.rail button'); await page.click('.menu a:has-text("Settings")');
    await page.click('.settings-list a:has-text("Security")'); await page.waitForSelector('.section h2');
    await page.goBack(); await settle(page);
    expect(await page.isVisible('.settings-list'), 'Back does not return to the list of settings');
    await page.click('.rail a:has-text("Mail")'); await page.waitForSelector('.message-list .row');
    await context.close();
  },

  async sending() {
    const { context, page } = await open(desktop);
    const undoSend = async (choice) => {
      await go(page, '#/settings/writing', '.section h2:has-text("Writing")');
      await page.selectOption('label:has-text("Undo send") select', choice);
      await page.click('.save-bar .primary'); await page.waitForSelector('.save-bar >> text="Saved"');
      await go(page, '#/mail/INBOX', '.message-list .row');
    };
    await undoSend('10');
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose input[aria-label=To]', '"Hansen, Bob" <bob@example.com>');
    await page.fill('.compose label:has-text("Subject") input', 'Sent too early');
    await page.click('.compose .editor-root'); await page.keyboard.type('Not yet.');
    await page.click('.compose button:has-text("Send")');
    await page.waitForSelector('.compose', { state: 'detached' });
    await page.click('.toast-action:has-text("Undo")'); await page.waitForSelector('.compose .editor-root');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === 'Sent too early', 'Undo send brings back another message');
    expect(/Hansen, Bob.*<bob@example\.com>/.test(await page.inputValue('.compose input[aria-label=To]')), `Undo send brings back ${await page.inputValue('.compose input[aria-label=To]')}`);
    expect((await page.textContent('.compose .editor-root')).includes('Not yet.'), 'Undo send loses the text');
    await page.click('.compose button[aria-label=Discard]'); await settle(page);
    await undoSend('0');
    await context.close();
  },

  /** What happens by itself every minute. */
  async minute() {
    const context = await browser.newContext(desktop);
    const page = await context.newPage();
    await page.clock.install();
    await page.goto(`${webmail}/#/mail/INBOX`);
    await page.fill('input[autocomplete=username]', 'alice@example.com'); await page.fill('input[type=password]', password);
    await page.click('button[type=submit]'); await page.waitForSelector('.message-list .row');
    await page.click(`${row(2)} >> .row-main`); await page.waitForSelector('.message-head');
    const address = await hash(page);
    await page.check(`${row(4)} >> input`);
    await page.evaluate(() => { document.querySelector('.message-list').scrollTop = 200; });
    const top = (await page.locator(row(6)).boundingBox()).y;
    const asked = page.waitForResponse((response) => /\/messages\?/.test(response.url()));
    await page.clock.runFor(61000); await asked; await settle(page, 500);
    expect(Math.abs((await page.locator(row(6)).boundingBox()).y - top) < 2, 'the minute refresh moves the list');
    expect(await page.isChecked(`${row(4)} >> input`), 'the minute refresh drops ticks');
    expect(await hash(page) === address && await page.isVisible('.message-head'), 'the minute refresh closes the message');
    await context.close();
  },

  async signIn() {
    const context = await browser.newContext(desktop);
    const page = await context.newPage();
    await page.goto(`${webmail}/#/settings/filters`);
    await page.fill('input[autocomplete=username]', 'alice@example.com'); await page.fill('input[type=password]', password);
    await page.click('button[type=submit]');
    await page.waitForSelector('.section h2:has-text("Filters")');
    await page.click('.rail button:has-text("Account")'); await page.click('.menu button:has-text("Sign out")');
    await page.waitForSelector('.login-panel');
    await context.close();
  },

  async offline() {
    const { context, page } = await open(desktop);
    await context.setOffline(true);
    await page.click('button[aria-label=Refresh]');
    await page.waitForSelector('.offline-bar');
    expect((await page.locator('.message-list .row').count()) > 10, 'the list is gone while offline');
    await context.setOffline(false);
    await page.waitForSelector('.offline-bar', { state: 'detached', timeout: 60000 });
    await context.close();
  },
};

for (const [name, check] of Object.entries(checks)) {
  if (only.length && !only.includes(name)) continue;
  const before = failures.length;
  where = name;
  try { await check(); } catch (error) { fail(error.message.split('\n').slice(0, 3).join(' ')); }
  console.log(`${name}: ${failures.length === before ? 'good' : `${failures.length - before} problems`}`);
}
await browser.close();
if (failures.length) process.exit(1);
