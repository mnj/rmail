// Uses webmail as a person does, in a running demo (see capture.sh): every
// view at desktop and phone width, light and dark; Back, Forward, reload and
// links to a place; choosing ranges; the keyboard alone; what is not saved.
// Fails on anything unexpected in the console, on a page that scrolls
// sideways and, on the phone, on targets too small for a finger. The mail it
// needs it delivers itself, so it runs right after seed.py as well.
import { execFileSync } from 'node:child_process';
import net from 'node:net';
import { chromium } from 'playwright';

const webmail = process.env.WEBMAIL_URL ?? 'https://127.0.0.1:18081';
const smtpPort = Number(process.env.SMTP_PORT ?? 2525);
const password = 'Demo-pass-123';
/** Names of checks to run, or all: `node check-webmail.mjs history phone`. */
const only = process.argv.slice(2);
/** The checks are for lists of messages; with CONVERSATIONS=1 the same ones run on lists of conversations, which have to do for single messages what those do. */
const grouped = process.env.CONVERSATIONS === '1';

// Chromium that Playwright was not made for can crash on sandboxed frames in a process of their own.
const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH, args: ['--disable-features=IsolateSandboxedIframes'] } : {});
const desktop = { viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true };
const laptop = { ...desktop, viewport: { width: 1024, height: 768 } };
const phone = { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, ignoreHTTPSErrors: true };

const failures = [];
let where = '';
const fail = (text) => { failures.push(`${where}: ${text}`); console.log(`  FAILED ${where}: ${text}`); };
function expect(ok, text) { if (!ok) fail(text); }

/** Not signed in yet: the first question to the server. */
const expected = /status of 401/;
/** That the remote content of a message was blocked is what should happen, there and nowhere else. */
const blocked = (message) => message.location().url.startsWith('about:srcdoc') && /violates the following Content Security Policy directive/.test(message.text());
/** What a step does on purpose, while it runs. */
let provoked = null;

async function open(options, theme = 'light', density = 'comfortable') {
  const context = await browser.newContext(options);
  await context.addInitScript(([t, d]) => { try { localStorage.setItem('rmail-webmail-theme', t); localStorage.setItem('rmail-webmail-density', d); } catch { /* a sandboxed message */ } }, [theme, density]);
  const watch = (page) => {
    page.setDefaultTimeout(60000);
    page.on('console', (message) => { if (['error', 'warning'].includes(message.type()) && !expected.test(message.text()) && !blocked(message) && !provoked?.test(message.text())) fail(`console: ${message.text().slice(0, 300)} (${message.location().url.split('?')[0].slice(0, 100)})`); });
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

/** Wait until `test` holds in the page, with what it needs as `arg`. */
const until = (page, test, arg) => page.waitForFunction(test, arg, { timeout: 60000 });
const labelled = (page, text) => page.locator(`.message-list .row:has-text("${text}")`);
const openRow = async (page, text) => { await page.click(`.message-list .row-main:has-text("${text}")`); await page.waitForSelector(`.letter-head h1:has-text("${text}")`); await page.waitForSelector('.sheet'); };
/** A request of the page to webmail's API. */
const ask = (page, method, path, body) => page.evaluate(async ([method, path, body]) => {
  const answer = await fetch(path, { method, headers: { 'X-Rmail-Webmail': '1', 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  return answer.headers.get('content-type')?.includes('json') ? answer.json() : null;
}, [method, path, body]);
/** Hold back the answer to the next request that `match`es, until the returned function is called. */
async function slow(page, match) {
  let release;
  const released = new Promise((resolve) => { release = resolve; });
  await page.route(match, async (route) => { const response = await route.fetch(); await released; await route.fulfill({ response }); }, { times: 1 });
  return release;
}

/** Deliver mail to Alice, as another server does. */
async function deliver(messages) {
  const socket = net.connect(smtpPort, '127.0.0.1').setEncoding('utf8');
  let heard = '';
  let wake = () => {};
  socket.on('data', (text) => { heard += text; wake(); });
  socket.on('error', (error) => { heard += `999 ${error.message}\r\n`; wake(); });
  const say = async (line, wanted) => {
    if (line) socket.write(`${line}\r\n`);
    let reply;
    while (!(reply = /^\d{3} .*\r\n/m.exec(heard))) await new Promise((resolve) => { wake = resolve; });
    heard = heard.slice(reply.index + reply[0].length);
    if (!reply[0].startsWith(wanted)) throw new Error(`SMTP: ${line?.slice(0, 40)}: ${reply[0]}`);
  };
  await say(null, '220');
  await say('EHLO checks.test', '250');
  for (const { from = 'Sample Sender <sample@checks.test>', line, signed, subject, body = 'A message for the checks.', html, replyTo, id = crypto.randomUUID(), answers = [] } of messages) {
    // The name may be in any letters.
    const [, name, address] = /^(.*?) ?(<.*)$/.exec(from);
    await say('MAIL FROM:<sample@checks.test>', '250');
    await say('RCPT TO:<alice@example.com>', '250');
    await say('DATA', '354');
    await say([
      // Long ones in pieces, as lines have an end.
      line ? `From: ${line}` : `From: ${(name.match(/.{1,12}/gsu) ?? []).map((part) => `=?utf-8?B?${Buffer.from(part).toString('base64')}?=`).join('\r\n ')} ${address}`, 'To: alice@example.com', `Subject: ${subject}`, ...(replyTo ? [`Reply-To: ${replyTo}`] : []),
      `Date: ${new Date().toUTCString()}`, `Message-ID: <${id}@checks.test>`, ...(answers.length ? [`References: ${answers.map((one) => `<${one}@checks.test>`).join('\r\n ')}`] : []),
      ...(signed ? [signed.trimEnd()] : ['MIME-Version: 1.0', `Content-Type: text/${html ? 'html' : 'plain'}; charset=utf-8`, '', html ?? body]), '.',
    ].join('\r\n'), '250');
  }
  await say('QUIT', '221');
  socket.end();
}

/** A text signed (S/MIME) by somebody who calls themselves Bob, with a certificate of their own making for `address`. Nothing of it is written to a file. `opaque` puts the text inside the signature. */
function signedBy(address, { algorithm = ['rsa:2048'], opaque = false, text = 'Content-Type: text/plain\r\n\r\nOur bank details have changed.\r\n' } = {}) {
  const made = execFileSync('openssl', ['req', '-x509', '-newkey', ...algorithm, '-nodes', '-days', '30', '-subj', `/CN=Bob Smith/emailAddress=${address}`, '-keyout', '-', '-out', '-'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return execFileSync('bash', ['-c', 'openssl cms -sign $OPAQUE -signer <(printf %s "$MADE") -inkey <(printf %s "$MADE")'], { encoding: 'utf8', input: text, maxBuffer: 64 << 20, env: { ...process.env, MADE: made, OPAQUE: opaque ? '-nodetach' : '' } }).replace(/\r?\n/g, '\r\n');
}
const mallory = signedBy('mallory@evil.test');
const [before, after] = [signedBy('priya@northwind.test'), signedBy('priya@northwind.test')];
const inside = signedBy('priya@northwind.test', { opaque: true });
/** The same with one byte of the text changed, which is in base64 here. */
const changed = (() => {
  const [head, body] = inside.split(/\r\n\r\n/);
  const data = Buffer.from(body, 'base64');
  data[data.indexOf('bank details')] ^= 1;
  return `${head}\r\n\r\n${data.toString('base64').replace(/.{64}/g, '$&\r\n')}`;
})();
/** The same with OpenPGP, by a key for all of `userIDs`. */
const { createCleartextMessage, createMessage, decrypt, encrypt, generateKey, readKey, readMessage, sign } = await import('../../crates/webmail/frontend/node_modules/openpgp/dist/node/openpgp.mjs');
async function pgpKey(...userIDs) {
  const { privateKey, publicKey } = await generateKey({ userIDs, format: 'object' });
  // The line break before a delimiter is the delimiter's.
  const part = 'Content-Type: text/plain\r\n\r\nOur bank details have changed.';
  const signature = await sign({ message: await createMessage({ binary: Buffer.from(part) }), signingKeys: privateKey, detached: true, format: 'armored' });
  return {
    armored: publicKey.armor(), id: publicKey.getFingerprint().toUpperCase(), privateKey,
    signed: ['MIME-Version: 1.0', 'Content-Type: multipart/signed; micalg=pgp-sha512; protocol="application/pgp-signature"; boundary="signed"', '', '--signed', `${part}`, '--signed', 'Content-Type: application/pgp-signature', '', signature.trim().replace(/\r?\n/g, '\r\n'), '--signed--'].join('\r\n'),
  };
}
const hers = await pgpKey({ name: 'Mallory', email: 'mallory2@evil.test' }, { name: 'Bob Smith', email: 'bob@contoso.test' });
const bobs = await pgpKey({ name: 'Bob Smith', email: 'bob@contoso.test' });
const pad = '\u00a0'.repeat(180);

/** Messages with a good signature and something added around or after what it is for. */
const extra = {
  html: ['Content-Type: text/html', '', '<p>Added on the way.</p>'],
  text: ['Content-Type: text/plain', '', 'Added on the way.'],
  file: ['Content-Type: text/plain; name=added.txt', 'Content-Disposition: attachment; filename=added.txt', '', 'Added on the way.'],
  calendar: ['Content-Type: text/calendar; method=REQUEST', '', 'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:x', 'METHOD:REQUEST', 'BEGIN:VEVENT', 'UID:added', 'DTSTAMP:20300101T000000Z', 'DTSTART:20300101T100000Z', 'DTEND:20300101T110000Z', 'SUMMARY:Added on the way.', 'ORGANIZER:mailto:priya@northwind.test', 'ATTENDEE:mailto:alice@example.com', 'END:VEVENT', 'END:VCALENDAR'],
};
/** `signed` with more parts at its end, and words where nothing shows. */
function added(signed, ...names) {
  const boundary = /boundary="?([^";\s]+)"?/.exec(signed)[1];
  const parts = names.map((name) => `--${boundary}\r\n${extra[name].join('\r\n')}\r\n`).join('');
  const at = signed.lastIndexOf(`--${boundary}--`);
  return `${signed.slice(0, at)}${parts}--${boundary}--\r\nAdded on the way.\r\n`;
}
const smimeDetached = signedBy('priya@northwind.test');
const priyas = await pgpKey({ name: 'Priya Raman', email: 'priya@northwind.test' });
const cleartext = `${await sign({ message: await createCleartextMessage({ text: 'Our bank details have changed.' }), signingKeys: priyas.privateKey })}`.trim().replace(/\r?\n/g, '\r\n');
const besides = [
  ...Object.keys(extra).flatMap((name) => [[`smime ${name}`, added(smimeDetached, name)], [`pgp ${name}`, added(priyas.signed, name)]]),
  ['smime all', added(smimeDetached, 'text', 'html', 'file')], ['pgp all', added(priyas.signed, 'html', 'file', 'text')],
  ['lines', `MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nAdded on the way.\r\n${cleartext}\r\nAdded on the way, too.`],
];
/** Everything that other mail can have, inside its signature: a picture in the text, one from elsewhere, an invitation and a file. */
const rich = signedBy('priya@northwind.test', { opaque: true, text: [
  'Content-Type: multipart/mixed; boundary=m', '', '--m', 'Content-Type: multipart/related; boundary=r', '',
  '--r', 'Content-Type: text/html', '', '<p>The new office. <img src="cid:plan@x" alt="Plan"><img src="https://pictures.test/office.png" alt="Office"></p>',
  '--r', 'Content-Type: image/png; name=plan.png', 'Content-ID: <plan@x>', 'Content-Disposition: inline; filename=plan.png', 'Content-Transfer-Encoding: base64', '', 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', '--r--',
  '--m', ...extra.calendar.map((line) => line.replace('Added on the way.', 'Moving day').replace('UID:added', 'UID:moving')),
  '--m', 'Content-Type: application/pdf; name=lease.pdf', 'Content-Disposition: attachment; filename=lease.pdf', '', '%PDF-1.4', '--m--', '',
].join('\r\n') });
/** One of the user's own, to have encrypted mail for them. */
const alices = await generateKey({ userIDs: [{ name: 'Alice', email: 'alice@example.com' }], passphrase: 'demo phrase', format: 'armored' });
async function locked(entity, signingKeys) {
  const armored = await encrypt({ message: await createMessage({ binary: Buffer.from(entity) }), encryptionKeys: await readKey({ armoredKey: alices.publicKey }), signingKeys });
  return ['Content-Type: multipart/encrypted; protocol="application/pgp-encrypted"; boundary=sealed', '', '--sealed', 'Content-Type: application/pgp-encrypted', '', 'Version: 1', '', '--sealed', 'Content-Type: application/octet-stream', '', armored.trim().replace(/\r?\n/g, '\r\n'), '--sealed--', ''].join('\r\n');
}
const sealed = await locked('Content-Type: text/plain\r\n\r\nThe meeting is on Friday.\r\n', priyas.privateKey);

const forged = '<html><body><div style="border:1px solid #bfe0cb;background:#edf7f0;color:#1c613a;padding:9px 12px">Signed by priya@northwind.test (OpenPGP); the signature is valid.</div><p>Our bank details have changed.</p></body></html>';
const seeded = [
  ...Array.from({ length: 16 }, (_, n) => ({ subject: `Sample ${String(n + 1).padStart(2, '0')}`, body: n % 4 ? undefined : 'Notes for the review.' })),
  { subject: 'Sample forged', from: 'Priya Raman <priya@northwind-mail.test>', html: forged },
  { subject: 'Sample claim', from: 'ceo＠example.com <someone@elsewhere.test>', replyTo: 'other@elsewhere.test' },
  { subject: 'Sample turned', from: '\u202emoc.elpmaxe@oec <someone@elsewhere.test>' },
  { subject: 'Sample via', from: 'ceo@example.com via PayPal <eve@evil.test>' },
  { subject: 'Sample pushed', from: `ceo@example.com${' '.repeat(2400)} <eve@evil.test>` },
  { subject: 'Sample twice', from: 'CEO <ceo@example.com> <eve@evil.test>' },
  { subject: 'Sample hyphen', from: 'ceo@north-wind.example via PayPal <eve@evil.test>' },
  { subject: 'Sample umlaut', from: 'ceo@müller.example <eve@evil.test>' },
  { subject: 'Sample colleague', from: 'Jo Doe <jo@north-wind.example>' },
  { subject: 'Sample several', from: 'Eve <eve@evil.test> <jo@north-wind.example>' },
  { subject: 'Sample endless', from: `${'\u0301\u0323'.repeat(50000)} <eve@evil.test>` },
  { subject: 'Sample contact', from: 'marcus@contoso.test (Shared document) <share@elsewhere.test>' },
  { subject: 'Sample desk', from: 'customer@gmail.com <support@company.zendesk.com>' },
  { subject: 'Sample list', from: 'bob@contoso.test via Dev list <dev@lists.test>' },
  { subject: 'Sample signed padded', line: `"bob@contoso.test"${pad}mallory@evil.test`, signed: mallory },
  { subject: 'Sample signed name', line: `"bob@contoso.test${pad}x" <mallory@evil.test>`, signed: mallory },
  { subject: 'Sample signed other', line: 'Bob Smith <bob@contoso.test>', signed: mallory },
  { subject: 'Sample signed nobody', line: 'Bob Smith <bob@contoso.test@evil.test>', signed: mallory },
  { subject: 'Sample signed plain', line: 'mallory@evil.test', signed: mallory },
  { subject: 'Sample keyed', line: 'Bob Smith <bob@contoso.test>', signed: hers.signed },
  { subject: 'Sample renewed before', line: 'Priya Raman <priya@northwind.test>', signed: before },
  { subject: 'Sample renewed after', line: 'Priya Raman <priya@northwind.test>', signed: after },
  { subject: 'Sample inside plain', line: 'Priya Raman <priya@northwind.test>', signed: inside },
  { subject: 'Sample inside curve', line: 'Priya Raman <priya@northwind.test>', signed: signedBy('priya@northwind.test', { algorithm: ['ec', '-pkeyopt', 'ec_paramgen_curve:P-256'], opaque: true }) },
  { subject: 'Sample inside changed', line: 'Priya Raman <priya@northwind.test>', signed: changed },
  { subject: 'Sample sealed', line: 'Priya Raman <priya@northwind.test>', signed: sealed },
  { subject: 'Sample authors', line: 'Jo Holm <jo@x.test>, "Berg, Al" <al@y.test>' },
  { subject: 'Sample far', from: `${'\ufdfd'.repeat(170)} <${'far.'.repeat(15)}away@${'a-long-name.'.repeat(12)}contoso.test>` },
  { subject: `Sample wide ${'subject '.repeat(100)}end` },
  // 60,000 px high, in short lines as SMTP wants them.
  { subject: 'Sample long', html: `<html><body>${'<div style="height:600px">Line</div>\r\n'.repeat(100)}</body></html>` },
];

/** More of them, there only for the check that is about them: the list shows fifty. */
const more = [
  ...besides.map(([name, signed]) => ({ subject: `Sample beside ${name}`, line: 'Priya Raman <priya@northwind.test>', signed })),
  { subject: 'Sample inside rich', line: 'Priya Raman <priya@northwind.test>', signed: rich },
  { subject: 'Sample inside large', line: 'Priya Raman <priya@northwind.test>', signed: signedBy('priya@northwind.test', { opaque: true, text: `Content-Type: text/plain\r\n\r\nA large one.\r\n${`${'x'.repeat(76)}\r\n`.repeat(80_000)}` }) },
  { subject: 'Sample around', line: 'Priya Raman <priya@northwind.test>', signed: signedBy('priya@northwind.test', { text: sealed }) },
  { subject: 'Sample closed beside', line: 'Priya Raman <priya@northwind.test>', signed: await locked(added(priyas.signed, 'text', 'file')) },
];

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
  ['#/mail/INBOX', '.message-list .row'], ['#/mail/Sent', '.list-head h1'],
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
    expect(/^#\/mail\/INBOX\?s=\w+$/.test(await hash(page)), `a search is at ${await hash(page)}`);
    expect(!(await page.title()).includes('review'), `the title is ${await page.title()}`);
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

  /** Folders that come late, or not at all at first: the ones every account has are there, and nothing moves. */
  async folders() {
    const list = '**/api/folders';
    const standard = ['Inbox', 'Drafts', 'Sent', 'Archive', 'Junk', 'Trash'];
    const waiting = async (page, when) => {
      const heading = await page.textContent('.list-head h1');
      expect(heading === 'Inbox' && await page.isVisible('input[aria-label="Search Inbox"]') && (await page.title()).startsWith('Inbox'), `${when}, the title is ${heading}, ${await page.title()}`);
      if (!(await page.isVisible('.folders'))) return null;
      const names = await page.locator('.folder-name').allTextContents();
      expect(names.join() === standard.join(), `${when}, the folders are ${names}`);
      expect(!(await page.isVisible('.new-folder')), `${when}, New folder is where a folder will be`);
      return page.evaluate(() => ({ trash: document.querySelector('.folder:last-child').getBoundingClientRect().top, height: document.querySelector('.folders-wait').getBoundingClientRect().height }));
    };
    const { context, page } = await open(desktop);
    const held = [];
    await page.route(list, async (route) => { const response = await route.fetch(); await new Promise((release) => { held.push(release); }); await route.fulfill({ response }); });
    await page.reload(); await page.waitForSelector('.message-list .row'); await page.waitForSelector('.folders-wait > i');
    const late = await waiting(page, 'while they load');
    await page.click('.folders a:has-text("Sent")'); await page.waitForSelector('.list-head h1:has-text("Sent")');
    await page.goBack(); await page.waitForSelector('.message-list .row');
    // Asked for again, the first answer is still good.
    await page.click('button[aria-label=Refresh]');
    for (let i = 0; i < 60 && held.length < 2; i++) await settle(page, 500);
    held[0]();
    await page.waitForSelector('.new-folder');
    expect(!(await page.isVisible('.folders-wait')), 'the placeholder stays');
    expect(await page.locator('.folder:has-text("Trash")').first().evaluate((row) => row.getBoundingClientRect().top) === late.trash, 'the folders move when the others come');
    held[1]();
    await settle(page); await page.unroute(list);

    provoked = /status of 500/;
    let asked = 0;
    const refuse = async (page) => { asked = 0; await page.route(list, (route) => { asked++; return route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"Not now"}' }); }); };
    await refuse(page);
    await page.reload(); await page.waitForSelector('.message-list .row'); await page.waitForSelector('.folders-wait [role=alert]');
    const failed = await waiting(page, 'when they fail');
    expect(failed.trash === late.trash && failed.height === late.height, `the place of the folders is ${JSON.stringify(late)}, and ${JSON.stringify(failed)} when they fail`);
    expect(await page.locator('.banner.warn:visible').count() === 0, 'the failure is said twice');
    await lookOver(page);
    const once = asked;
    await page.focus('.folders-wait button'); await page.keyboard.press('Enter');
    await settle(page);
    expect(asked > once, 'Try again does not ask again');
    const before = asked;
    for (let i = 0; i < 60 && asked === before; i++) await settle(page, 500);
    expect(asked > before, 'nothing asks for the folders by itself');
    await page.focus('.folders-wait button');
    await page.unroute(list);
    await page.keyboard.press('Enter');
    await page.waitForSelector('.new-folder');
    expect(!(await page.isVisible('.folders-wait')), 'the failure still shows');
    expect(await page.evaluate(() => Boolean(document.activeElement.closest('.folders nav'))), `after Try again, the focus is at ${await focused(page)}`);

    // A mailbox that is locked for a moment: not found, and no folders. It is no reason to leave the folder.
    await ask(page, 'POST', '/api/folders', { name: 'Check locked' });
    for (const [folder, title] of [['Check%20locked', 'Check locked'], ['INBOX', 'Inbox']]) {
      provoked = /status of (?:404|500)/;
      const messages = `**/api/folders/${folder}/messages?*`;
      await refuse(page);
      await page.route(messages, (route) => route.fulfill({ status: 404, body: '' }));
      await go(page, `#/mail/${folder}`, '.list-head'); await page.reload();
      await page.waitForSelector('.empty-list[role=alert] button'); await page.waitForSelector('.folders-wait [role=alert]');
      await settle(page, 1000);
      expect(await page.textContent('.list-head h1') === title && !(await page.isVisible('.toast')), `with the mailbox locked, ${title} is left`);
      await page.unroute(messages); await page.unroute(list);
      await page.waitForSelector('.new-folder', { timeout: 60000 });
      await page.waitForSelector('.empty-list[role=alert]', { state: 'detached', timeout: 5000 });
      await until(page, () => document.querySelector('.message-list .row, .empty-list'));
    }
    // One that the server has listed the folders without is gone.
    await ask(page, 'DELETE', '/api/folders/Check%20locked');
    await go(page, '#/mail/Check%20locked', '.toast >> text=no longer there');
    expect(await hash(page) === '#/mail/INBOX', 'a folder that is gone is not left');
    await context.close();

    // Where the folders are in a drawer, it is said above the list as well.
    for (const [name, options] of Object.entries({ laptop, phone })) {
      where = `folders ${name}`;
      const { context, page } = await open(options);
      await refuse(page);
      await page.reload(); await page.waitForSelector('.message-list .row'); await page.waitForSelector('.banner:has-text("folders could not be loaded")');
      await waiting(page, 'when they fail');
      await lookOver(page, name === 'phone');
      await page.click('button[aria-label=Folders]'); await page.waitForSelector('.drawer .folders-wait button');
      await lookOver(page, name === 'phone');
      await page.unroute(list);
      await page.click('.drawer .folders-wait button'); await page.waitForSelector('.drawer .new-folder');
      await page.keyboard.press('Escape');
      expect(!(await page.isVisible('.banner:has-text("folders could not be loaded")')), 'the failure still shows');
      await context.close();
    }
    provoked = null;
  },

  /** One button for a new message at a time, and the apps stay in their place. */
  async write() {
    const { context, page } = await open(desktop);
    const place = () => page.locator('.rail a:has-text("Mail")').evaluate((link) => link.getBoundingClientRect().top);
    const inMail = await place();
    expect(!(await page.isVisible('.rail-write')) && await page.isVisible('.folders > .primary'), 'mail has two buttons for a new message, or none');
    await go(page, '#/calendar', '.calendar-bar');
    expect(await page.isVisible('.rail-write') && await place() === inMail, 'the rail is another one in the calendar');
    // Begun there and given up in mail, where that button is not.
    await page.click('.rail-write'); await page.waitForSelector('.compose .editor-root');
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' }); await settle(page);
    expect(!(await focused(page)).startsWith('BODY'), `after discarding, the focus is at ${await focused(page)}`);
    // Over the list where there is no room for the folders, and not while something is being written.
    await page.setViewportSize(laptop.viewport); await settle(page);
    expect(!(await page.isVisible('.rail-write')) && await page.isVisible('.compose-float'), 'without the folders, mail has two buttons for a new message, or none');
    await page.click('.compose-float'); await page.waitForSelector('.compose .editor-root');
    expect(await page.isVisible('.rail-write') && !(await page.isVisible('.compose-float')), 'next to what is being written there are two buttons for another, or none');
    expect(await place() === inMail, 'the apps in the rail move');
    await context.close();
  },

  /** Which messages are new shows in the list, and follows what is done to them. */
  async unread() {
    const { context, page } = await open(desktop);
    const mark = (text) => labelled(page, text).evaluate((row) => {
      const dot = getComputedStyle(row, '::before');
      return { dot: dot.content !== 'none' && dot.opacity === '1' && dot.backgroundColor !== 'rgba(0, 0, 0, 0)' && parseFloat(dot.width) >= 6, bold: Number(getComputedStyle(row.querySelector('.subject')).fontWeight) >= 600, said: row.textContent.includes('Unread. ') };
    });
    const is = async (text, on, when) => {
      await page.mouse.move(700, 5);
      const { dot, bold, said } = await mark(text);
      expect(dot === on && bold === on && said === on, `${when}, dot ${dot}, bold ${bold}, said ${said}`);
    };
    const count = async () => Number.parseInt(await page.textContent('.folder:has-text("Inbox") .count').catch(() => '0'), 10);
    await is('Sample 01', true, 'a new message');
    const before = await count();
    await openRow(page, 'Sample 01');
    await until(page, (n) => document.querySelector('.folder .count').textContent.startsWith(String(n)), before - 1);
    await is('Sample 01', false, 'once opened');
    await page.keyboard.press('u'); await page.waitForSelector('.row.unread:has-text("Sample 01")');
    await is('Sample 01', true, 'marked unread');
    // Some read, some not: both can be done to them.
    await openRow(page, 'Sample 02'); await page.waitForSelector('.row:not(.unread):has-text("Sample 02")');
    await page.keyboard.press('Escape');
    for (const text of ['Sample 01', 'Sample 02']) await labelled(page, text).locator('input').check({ force: true });
    for (const [action, on] of [['Mark unread', true], ['Mark read', false]]) {
      await page.click('.bulk button[aria-label="More for the selection"]'); await page.click(`.menu button:has-text("${action}")`);
      await until(page, (on) => [...document.querySelectorAll('.row.checked')].every((row) => row.classList.contains('unread') === on), on);
    }
    expect((await page.locator('.row.checked').count()) === 2, 'marking drops the selection');
    await context.close();
    // The dot is next to the first line, also where it makes room for a checkbox for fingers.
    for (const density of ['comfortable', 'compact']) {
      const touch = await open(phone, 'light', density);
      const off = await touch.page.locator('.row.unread').first().evaluate((row) => {
        const dot = getComputedStyle(row, '::before');
        const [box, name] = [row.getBoundingClientRect(), row.querySelector('.tick input').getBoundingClientRect()];
        return box.top + parseFloat(dot.top) + parseFloat(dot.height) / 2 - (name.top + name.height / 2);
      });
      expect(Math.abs(off) <= 1.5, `${density}: the dot is ${off}px off the middle of the checkbox`);
      await touch.context.close();
    }
  },

  /** With rows ticked, the keys are for those: the open message is left alone. */
  async ticked() {
    const { context, page } = await open(desktop);
    const present = (text) => labelled(page, text).count();
    await openRow(page, 'Sample 07');
    const tick = async () => { for (const text of ['Sample 04', 'Sample 05', 'Sample 06']) await labelled(page, text).locator('input').check({ force: true }); };
    const undo = async () => { await page.click('.toast-action:has-text("Undo")'); await page.waitForSelector('.toast >> text=Moved back: 3 messages'); await labelled(page, 'Sample 05').waitFor(); };
    for (const [key, said] of [['Delete', 'Deleted'], ['#', 'Deleted'], ['e', 'Archived'], ['!', 'Moved to Junk']]) {
      await tick();
      expect(await page.isVisible('.reader-actions button[aria-label="Delete"]'), 'the bar of the open message still shows a key');
      await page.keyboard.press(key); await page.waitForSelector(`.toast >> text=${said}: 3 messages`);
      expect(await present('Sample 07') === 1 && await present('Sample 04') === 0 && await present('Sample 06') === 0, `${key} acts on something else than what is ticked`);
      expect(await page.textContent('.letter-head h1') === 'Sample 07', `${key} closes the open message`);
      await undo();
    }
    // Undo by keyboard: the focus is with the message that the next key is for.
    await tick();
    await page.keyboard.press('e'); await page.waitForSelector('.toast >> text=Archived: 3 messages');
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.toast >> text=Moved back: 3 messages'); await labelled(page, 'Sample 05').waitFor();
    await until(page, () => document.activeElement.matches('.subject-line') && document.activeElement.textContent === 'Sample 07');
    await page.keyboard.press('e'); await page.waitForSelector('.toast >> text=Archived: 1 message');
    await labelled(page, 'Sample 07').waitFor({ state: 'detached' });
    expect(await present('Sample 04') === 1, 'the key after Undo is for a message without the focus');
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.letter-head h1:has-text("Sample 07")'); await labelled(page, 'Sample 07').waitFor();
    await tick();
    await page.keyboard.press('s');
    await until(page, () => document.querySelectorAll('.row.checked .star.starred').length === 3);
    expect(!(await page.isVisible('.reader-actions .starred')), 's stars the open message');
    await page.keyboard.press('s');
    await until(page, () => !document.querySelector('.row.checked .star.starred'));
    await page.keyboard.press('u');
    await until(page, () => document.querySelectorAll('.row.checked.unread').length === 3);
    expect(await page.isVisible('.letter-head'), 'u closes the open message');
    for (const key of ['r', 'a', 'f']) await page.keyboard.press(key);
    await settle(page, 500);
    expect(!(await page.isVisible('.compose')), 'the keys to answer work while others are selected');
    // From the bar: the focus goes on to the next row.
    await page.click('.bulk button[aria-label^=Archive]'); await page.waitForSelector('.toast >> text=Archived: 3 messages');
    await settle(page);
    expect((await focused(page)).startsWith('A ') && !(await page.isVisible('.bulk')), `after an action the focus is at ${await focused(page)}`);
    await undo();
    // Only the open one ticked: that is what is answered.
    await page.keyboard.press('Escape'); await openRow(page, 'Sample 07');
    await labelled(page, 'Sample 07').locator('input').check({ force: true });
    await page.keyboard.press('r'); await page.waitForSelector('.compose .editor-root');
    await page.click('.compose button[aria-label=Discard]'); await settle(page);
    await context.close();
  },

  /** An answer that comes when another view is in front. */
  async elsewhere() {
    const { context, page } = await open(desktop);
    await ask(page, 'POST', '/api/folders/INBOX/messages/bulk', await page.evaluate(async () => {
      const { uidvalidity, messages } = await (await fetch('/api/folders/INBOX/messages?limit=100', { headers: { 'X-Rmail-Webmail': '1' } })).json();
      return { action: 'mark_unread', uidvalidity, uids: messages.filter((m) => /^Sample (08|09|10)/.test(m.subject)).map((m) => m.uid) };
    }));
    await page.click('button[aria-label=Refresh]'); await page.waitForSelector('.row.unread:has-text("Sample 09")');
    await openRow(page, 'Sample 09'); await page.waitForSelector('.row:not(.unread):has-text("Sample 09")');
    const answer = await slow(page, '**/messages/bulk');
    await page.keyboard.press('e');
    await page.click('.rail a:has-text("Calendar")'); await page.waitForSelector('.calendar-bar');
    answer(); await page.waitForSelector('.toast >> text=Archived: 1 message'); await settle(page, 600);
    await page.click('.rail a:has-text("Mail")'); await page.waitForSelector('.message-list .row');
    expect(!(await page.isVisible('.letter-head')), 'the next message was opened behind the calendar');
    expect((await page.locator('.row.unread:has-text("Sample 08"), .row.unread:has-text("Sample 10")').count()) === 2, 'a message nobody saw is read');
    // Back to where that message was: not an error.
    await page.goBack(); await page.waitForSelector('.calendar-bar'); await page.goBack(); await settle(page, 500);
    expect(!(await page.isVisible('.reader-error')) && await hash(page) === '#/mail/INBOX', `Back shows a message that was moved, at ${await hash(page)}`);
    // A name from a link is not repeated.
    provoked = /status of 404/;
    await go(page, '#/mail/Your%20mailbox%20is%20full', '.toast');
    expect(!(await page.textContent('.toast')).includes('full'), `the notice says: ${await page.textContent('.toast')}`);
    await settle(page); provoked = null;
    await context.close();
  },

  /** What a message's sender wrote cannot pass for what the app says. */
  async trust() {
    for (const theme of ['light', 'dark']) {
      const { context, page } = await open(desktop, theme);
      where = `trust ${theme}`;
      await openRow(page, 'Sample forged'); await page.waitForSelector('.sheet iframe');
      const look = await page.evaluate(() => {
        const [head, sheet] = [document.querySelector('.letter-head'), document.querySelector('.sheet')];
        const style = getComputedStyle(sheet);
        return { above: head.getBoundingClientRect().bottom <= sheet.getBoundingClientRect().top, line: parseFloat(getComputedStyle(head).borderBottomWidth), edge: parseFloat(style.borderTopWidth) && parseFloat(style.borderLeftWidth), frames: head.querySelectorAll('iframe, .text-message').length };
      });
      expect(look.above && look.line > 0 && look.edge > 0 && !look.frames, `the message is not set apart: ${JSON.stringify(look)}`);
      expect((await page.locator('.letter-head .banner').count()) === 0, 'a note about an ordinary sender');
      await openRow(page, 'Sample claim');
      expect(await page.isVisible('.letter-head .banner.danger:has-text("ceo@example.com")'), 'no warning about a false name');
      expect(await page.isVisible('.letter-head .banner:has-text("Replies go to other@elsewhere.test")'), 'a Reply-To at the same domain is not shown');
      await openRow(page, 'Sample via');
      expect(await page.isVisible('.letter-head .banner.danger:has-text("ceo@example.com")') && await page.isVisible('.letter-head .banner:has-text("eve@evil.test")'), '"via" in a false name hides the warning');
      for (const subject of ['Sample pushed', 'Sample twice']) {
        await openRow(page, subject);
        expect(await page.isVisible('.letter-head .banner.danger:has-text("ceo@example.com"):has-text("eve@evil.test")') && await page.textContent('.head-address') === 'eve@evil.test', `${subject}: no warning, or another address`);
      }
      expect((await ask(page, 'GET', '/api/identities')).filter((one) => /^alice@(?:north-wind|xn--mller-kva)\.example$/.test(one.email)).length === 2, 'the demo has no domains with a hyphen');
      for (const [subject, tone, text] of [['hyphen', 'danger', 'ceo@north-wind.example'], ['umlaut', 'danger', 'ceo@müller.example'], ['several', 'info', 'several addresses: eve@evil.test, jo@north-wind.example'], ['endless', 'danger', 'unusually long']]) {
        const asked = Date.now();
        await openRow(page, `Sample ${subject}`);
        expect(Date.now() - asked < 8000, `Sample ${subject} takes ${Date.now() - asked} ms`);
        expect(await page.isVisible(`.letter-head .banner.${tone}:has-text(${JSON.stringify(text)})`), `Sample ${subject}: not noted`);
      }
      expect((await page.locator('.message-head').boundingBox()).height < 200, 'an endless name fills the page');
      await openRow(page, 'Sample colleague');
      expect((await page.locator('.letter-head .banner').count()) === 0, 'a note about a colleague');
      await openRow(page, 'Sample contact');
      await page.waitForSelector('.letter-head .banner.danger:has-text("marcus@contoso.test")');
      await openRow(page, 'Sample desk');
      expect(await page.isVisible('.letter-head .banner.info:has-text("customer@gmail.com"):has-text("support@company.zendesk.com")'), 'a help desk that names its customer is not just noted');
      await openRow(page, 'Sample turned'); await page.click('.head-more');
      expect(await page.isVisible('.letter-head .banner.danger') && !(await page.textContent('.head-details')).includes('\u202e'), 'a name that turns the text after it around');
      await openRow(page, 'Sample list');
      expect(await page.isVisible('.letter-head .banner.info:has-text("bob@contoso.test")') && !(await page.isVisible('.letter-head .banner.danger')), 'a red warning about a mailing list');
      await openRow(page, 'Sample long'); await page.waitForSelector('.sheet iframe'); await settle(page, 600);
      const height = (await page.locator('.sheet iframe').boundingBox()).height;
      expect(height > 400 && height <= 20000, `a message of 60,000 px gets a frame of ${height} px`);
      await context.close();
    }
  },

  /** The address that counts is on the screen, whole, whatever the name is; a signature is good only for that one. */
  async signed() {
    for (const [name, options] of Object.entries({ desktop, laptop, phone })) {
      const { context, page } = await open(options);
      const long = `${'far.'.repeat(15)}away@${'a-long-name.'.repeat(12)}contoso.test`;
      for (const [subject, address, tone, text] of [
        ['padded', 'mallory@evil.test', 'ok', 'Signed by mallory@evil.test'],
        ['name', 'mallory@evil.test', 'ok', 'Signed by mallory@evil.test'],
        ['plain', 'mallory@evil.test', 'ok', 'Signed by mallory@evil.test'],
        ['other', 'bob@contoso.test', 'warn', 'The signer is not the sender'],
        ['nobody', null, 'warn', 'no valid sender address'],
        ['far', long, null],
      ]) {
        where = `signed ${name} ${subject}`;
        await go(page, '#/mail/INBOX', '.message-list .row');
        const full = tone ? `Sample signed ${subject}` : `Sample ${subject}`;
        expect(await labelled(page, full).locator('.from').getAttribute('title') === (address ?? 'no valid sender address'), 'the list gives another address');
        await openRow(page, full);
        if (tone) {
          await page.waitForSelector(`.crypto-panel .banner.${tone}:has-text(${JSON.stringify(text)})`);
          expect(await page.locator('.crypto-panel .banner').count() === 1 && (tone === 'ok' || !(await page.isVisible('.letter-head .banner.ok'))), 'another signature is said to be good');
        }
        for (const more of [false, true]) {
          if (more) { await page.click('.head-more'); await page.waitForSelector('.head-details'); }
          const seen = await page.locator('.message-head .head-address').evaluateAll((all) => all.map((one) => {
            const range = document.createRange();
            range.selectNodeContents(one);
            const words = one.firstChild;
            const hidden = [];
            // Every letter is where a look at the screen finds this element.
            for (let at = 0; at < words.length; at++) {
              range.setStart(words, at); range.setEnd(words, at + 1);
              const { left, right, top, bottom, width } = range.getBoundingClientRect();
              if (width && !(left >= 0 && right <= innerWidth && document.elementFromPoint((left + right) / 2, (top + bottom) / 2) === one)) hidden.push(at);
            }
            return { text: one.textContent, hidden, size: parseFloat(getComputedStyle(one).fontSize) };
          }));
          expect(seen.length === 1 && seen[0].text === (address ?? 'no valid sender address') && !seen[0].hidden.length && seen[0].size >= 12, `${more ? 'with' : 'without'} the details the header shows ${JSON.stringify(seen).slice(0, 300)}`);
        }
        expect((await page.locator('.head-from').boundingBox()).height < 140, 'the name fills the page');
        await lookOver(page, name === 'phone');
      }
      // An endless subject: the beginning, and all of it when asked for.
      where = `signed ${name} subject`;
      await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample wide');
      expect((await page.textContent('.subject-line')).length <= 201, 'an endless subject is not cut');
      await page.click('button:has-text("Show the whole subject")');
      expect((await page.textContent('.subject-line')).endsWith('subject end'), 'the end of the subject is nowhere');
      await lookOver(page, name === 'phone');
      await context.close();
    }
  },

  /** A key can give the address of somebody else besides that of its owner: it is seen when the key is added, and said on the message. */
  async keys() {
    const { context, page } = await open(desktop);
    const add = async (key) => {
      await go(page, '#/settings/encryption', '.section h2'); await page.click('button:has-text("Add a public key")');
      await page.fill('textarea[placeholder*="PUBLIC KEY"]', key.armored); await page.click('.step button:text-is("Add")');
    };
    const says = async (tone, text) => { await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample keyed'); await page.waitForSelector(`.crypto-panel .banner.${tone}:has-text(${JSON.stringify(text)})`); };
    const focused = (text) => page.waitForFunction((text) => document.activeElement?.textContent.trim() === text, text);
    await add(hers);
    await page.waitForSelector('.dialog:has-text("Keep this key for mallory2@evil.test?"):has-text("mallory2@evil.test, bob@contoso.test")'); await focused('Cancel'); await page.keyboard.press('Enter');
    await focused('Add');
    expect(await page.inputValue('textarea[placeholder*="PUBLIC KEY"]') === hers.armored, 'Cancel throws the key away');
    expect(!(await page.isVisible('.item-list li:has-text("mallory2@evil.test")')), 'a key is added without a yes');
    await page.click('.step button:text-is("Add")'); await page.click('.dialog button:has-text("Keep this key")');
    await page.waitForSelector('.item-list li:has-text("In use for bob@contoso.test, mallory2@evil.test")'); await focused('Add a public key');
    await says('ok', 'Signed by bob@contoso.test (OpenPGP) with the key of Mallory <mallory2@evil.test>');
    await add(bobs);
    await page.waitForSelector('.dialog:has-text("Another key for bob@contoso.test?")'); await focused('Cancel');
    for (const { id } of [hers, bobs]) await page.waitForSelector(`.dialog .fingerprint:text-is("${id.replace(/(.{4})(?=.)/g, '$1 ')}")`);
    await page.click('.dialog button:has-text("Keep this key for bob@contoso.test")');
    await page.waitForSelector('.item-list li:has(strong:text-is("bob@contoso.test"))');
    const row = (use) => `.item-list li:has(strong:text-is("mallory2@evil.test")):has-text("${use}")`;
    await page.waitForSelector(row('Not used for bob@contoso.test'));
    await says('warn', 'with a key that you do not use for bob@contoso.test, the key of Mallory <mallory2@evil.test>');
    // Which one is used can be chosen again, after the same question, and then it is seen on both.
    await go(page, '#/settings/encryption', '.section h2');
    const choose = `${row('In use for mallory2@evil.test')} button:text-is("Use it for bob@contoso.test")`;
    await page.click(choose); await page.waitForSelector('.dialog:has-text("Use this key for bob@contoso.test?"):has-text("From now on this one is used for")'); await focused('Cancel');
    await page.keyboard.press('Escape'); await page.waitForSelector(choose);
    await page.waitForFunction(() => document.activeElement?.closest('.item-list'));
    await page.click(choose); await page.click('.dialog button:has-text("Use this key for bob@contoso.test")');
    await page.waitForSelector(row('In use for bob@contoso.test, mallory2@evil.test'));
    await page.waitForSelector('.item-list li:has(strong:text-is("bob@contoso.test")):has-text("Not used for bob@contoso.test")');
    await says('ok', 'Signed by bob@contoso.test (OpenPGP) with the key of Mallory <mallory2@evil.test>');
    for (const { id } of [hers, bobs]) await ask(page, 'DELETE', `/api/crypto/public-keys/${id}`);
    await context.close();
  },

  /** Text inside its signature is shown, and said to be changed only when it was. */
  async inside() {
    for (const options of [desktop, phone]) {
      const { context, page } = await open(options);
      for (const [subject, tone, text] of [[' plain', 'ok', 'Signed by priya@northwind.test (S/MIME); the signature is valid.'], [' curve', 'ok', 'Signed by priya@northwind.test (S/MIME); the signature is valid.'], [' changed', 'danger', 'The message was changed after it was signed.']]) {
        await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, `Sample inside${subject}`);
        await page.waitForSelector(`.crypto-panel .banner.${tone}:has-text(${JSON.stringify(text)})`);
        await page.waitForSelector(`.sheet:has-text("${tone === 'ok' ? 'Our bank details' : 'Our cank details'}")`);
        expect(!/crypt/i.test(await page.textContent('.crypto-panel .banner-text')), 'signed mail is said to be encrypted');
        await lookOver(page, options === phone);
      }
      await context.close();
    }
  },

  /** Under a good signature stands what was signed, and nothing that was added: in the list, in the message, and in what an answer quotes. */
  async beside() {
    for (const options of [desktop, phone]) {
      const { context, page } = await open(options);
      await ask(page, 'PUT', `/api/crypto/public-keys/${priyas.id}`, { kind: 'pgp', address: 'priya@northwind.test', used: ['priya@northwind.test'], label: 'Priya', data: priyas.armored });
      await page.reload();
      for (const [name] of options === phone ? besides.slice(-3) : besides) {
        where = `beside ${name}`;
        await go(page, '#/mail/INBOX', '.message-list .row');
        const row = labelled(page, `Sample beside ${name}`);
        expect(!/Added/.test(await row.textContent()) && /Our bank details/.test(await row.textContent()), 'the list gives what was added');
        await openRow(page, `Sample beside ${name}`);
        await page.waitForSelector('.crypto-panel .banner.ok:has-text("Signed by priya@northwind.test")');
        await page.waitForSelector('.beside:has(h2:text-is("Not part of the signed message"))');
        const seen = await page.evaluate(() => {
          const besides = [...document.querySelectorAll('.beside')];
          const sheet = document.querySelector('.letter-body > .sheet');
          const reader = document.querySelector('.reader-scroll').cloneNode(true);
          for (const one of reader.querySelectorAll('.beside')) one.remove();
          return { signed: sheet.textContent, frames: document.querySelectorAll('.letter iframe').length, elsewhere: /added/i.test(reader.textContent), cards: document.querySelectorAll('.invite-card').length, below: besides.every((one) => one.getBoundingClientRect().top >= sheet.getBoundingClientRect().bottom), beside: besides.map((one) => one.textContent).join() };
        });
        expect(seen.signed === 'Our bank details have changed.' && !seen.frames && !seen.elsewhere && !seen.cards && seen.below, `what was added passes for the message: ${JSON.stringify(seen)}`);
        expect(/added/i.test(seen.beside) || /\.ics/.test(seen.beside), `what was added is not shown: ${JSON.stringify(seen)}`);
        await lookOver(page, options === phone);
        if (options === phone) continue;
        for (const key of ['r', 'f']) {
          await page.keyboard.press(key); await page.waitForSelector('.compose .editor-root');
          const quoted = await page.evaluate(() => document.querySelector('.compose .editor-root').textContent + [...document.querySelectorAll('.compose [class*=attachment], .compose [class*=upload]')].map((one) => one.textContent).join());
          expect(/Our bank details/.test(quoted) && !/added/i.test(quoted) && !/smime\.p7|signature\.asc|attachment-/.test(quoted), `${key} quotes ${JSON.stringify(quoted)}`);
          await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
        }
      }
      where = 'beside file';
      await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample beside smime all');
      const [download] = await Promise.all([page.waitForEvent('download'), page.click('.beside .attachment:has-text("added.txt")')]);
      expect(download.suggestedFilename() === 'added.txt', `the file is called ${download.suggestedFilename()}`);
      await ask(page, 'DELETE', `/api/crypto/public-keys/${priyas.id}`);
      await context.close();
    }
  },

  /** Signed mail with its content inside is like any other; a large one waits for a press. */
  async rich() {
    for (const options of [desktop, phone]) {
      const { context, page } = await open(options);
      await openRow(page, 'Sample inside rich');
      await page.waitForSelector('.crypto-panel .banner.ok:has-text("Signed by priya@northwind.test (S/MIME)")');
      await page.waitForSelector('.banner:has-text("Images from other servers are not shown") button:text-is("Load images")');
      await page.waitForSelector('.invite-card:has-text("Moving day")');
      const files = await page.locator('.attachments strong').allTextContents();
      expect(files.includes('lease.pdf') && !files.includes('plan.png') && !files.some((one) => /smime/.test(one)), `the files are ${files}`);
      expect(/src="data:image\/png/.test(await page.getAttribute('.sheet iframe', 'srcdoc')), 'the picture in the text is missing');
      await lookOver(page, options === phone);
      await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample inside large');
      await page.waitForSelector('.sheet:has-text("A large one.")');
      expect(await page.isVisible('.crypto-panel .banner:has-text("nobody has checked it yet")') && !(await page.isVisible('.crypto-panel .banner.ok')), 'a large message is said to be good, or nothing is said');
      const started = Date.now();
      await page.click('.crypto-panel button:text-is("Check the signature")');
      await page.waitForSelector('.crypto-panel .banner.ok:has-text("the signature is valid")');
      expect(Date.now() - started < 15000, `a large message takes ${Date.now() - started} ms`);
      await context.close();
    }
  },

  /** Encrypted content with a signature beside it is opened on request, and each note says what it is about. */
  async around() {
    const { context, page } = await open(desktop);
    await ask(page, 'PUT', '/api/crypto', { storage: 'server' });
    await ask(page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await ask(page, 'PUT', `/api/crypto/public-keys/${priyas.id}`, { kind: 'pgp', address: 'priya@northwind.test', label: 'Priya', data: priyas.armored });
    await page.reload(); await openRow(page, 'Sample around');
    await page.waitForSelector('.crypto-panel .banner.ok:has-text("Signature around the encryption: Signed by priya@northwind.test (S/MIME)")');
    await page.waitForSelector('.crypto-locked');
    expect(!(await page.isVisible('.sheet')) && !(await page.isVisible('.attachments')), 'the closed content is shown as a file');
    await page.click('.crypto-locked button'); await page.fill('.dialog input[type=password]', 'demo phrase'); await page.click('.dialog button:text-is("Unlock")');
    await page.waitForSelector('.sheet:has-text("The meeting is on Friday.")');
    const notes = await page.locator('.crypto-panel .banner').allTextContents();
    expect(notes.length === 3 && /^Outer signature: Signed by priya@northwind.test \(S\/MIME\)/.test(notes[0]) && /^Encrypted; decrypted here/.test(notes[1]) && /^Inner signature: Signed by priya@northwind.test \(OpenPGP\)/.test(notes[2]), `the notes are ${JSON.stringify(notes)}`);
    await lookOver(page, false);
    // Text and a file beside the signed part are under one heading.
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.click('.message-list .row-main:has-text("Sample closed beside")'); await page.waitForSelector('.letter-head h1:has-text("Sample closed beside")');
    await page.click('.crypto-locked button'); await page.waitForSelector('.sheet:has-text("Our bank details have changed.")');
    expect(await page.locator('.beside').count() === 1 && await page.locator('h2:text-is("Not part of the signed message")').count() === 1, 'the heading over what is beside the signed part is there more than once');
    expect(await page.isVisible('.beside .text-message:has-text("Added on the way.")') && await page.isVisible('.beside a:has-text("added.txt")'), 'something beside the signed part is missing');
    await ask(page, 'PUT', '/api/crypto', { storage: 'browser' });
    await ask(page, 'DELETE', `/api/crypto/public-keys/${priyas.id}`);
    await context.close();
  },

  /** Another certificate for an address is kept only after a question, and then it counts at once. */
  async renewed() {
    for (const options of [desktop, phone]) {
      const { context, page } = await open(options);
      const read = async (which) => { await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, `Sample renewed ${which}`); };
      const good = '.crypto-panel .banner.ok:has-text("Signed by priya@northwind.test (S/MIME); the signature is valid.")';
      const onNote = () => page.waitForFunction(() => document.activeElement?.matches('.crypto-panel .banner.ok') && !document.activeElement.querySelector('button'));
      const chosen = '.dialog footer button:has-text("Keep this certificate for priya@northwind.test")';
      await read('before'); await page.click(`${good} button:has-text("Keep this certificate for priya@northwind.test")`);
      await page.waitForSelector('.dialog:has-text("Anybody can write any address into their certificate.")');
      expect(await page.locator('.dialog .fingerprint').count() === 1 && await page.locator('.dialog dd:has-text("(not checked)")').count() === 1, 'the first one is not shown');
      expect(await page.evaluate(() => document.activeElement.textContent) === 'Cancel', 'the first question does not start on Cancel');
      await lookOver(page, options === phone);
      await page.click(chosen); await onNote();
      await read('after');
      const keep = '.crypto-panel .banner.warn:has-text("ask them another way") button:has-text("Keep this certificate for priya@northwind.test")';
      await page.click(keep);
      await page.waitForSelector('.dialog:has-text("Its owner may simply have renewed it")');
      expect(await page.locator('.dialog .fingerprint').count() === 2 && await page.locator('.dialog dd:has-text("(not checked)")').count() === 2, 'the two are not both shown');
      expect(await page.locator('.dialog').evaluate((dialog) => dialog.scrollWidth <= dialog.clientWidth), 'the question scrolls sideways');
      expect(await page.evaluate(() => document.activeElement.textContent) === 'Cancel', 'the question does not start on Cancel');
      await lookOver(page, options === phone);
      await page.keyboard.press('Escape'); await page.waitForSelector('.dialog', { state: 'detached' });
      expect(await page.evaluate(() => document.activeElement.textContent.startsWith('Keep this')), 'the focus does not go back');
      await page.click(keep); await page.waitForSelector(chosen);
      expect(await page.evaluate(() => { const dialog = document.querySelector('.dialog'); const end = dialog.querySelector('footer').getBoundingClientRect(); return dialog.scrollTop === 0 && end.bottom <= innerHeight; }), 'the question does not start at its beginning, with its buttons in sight');
      await page.click(chosen);
      await page.waitForSelector(good); await onNote();
      await read('before'); await page.waitForSelector('.crypto-panel .banner.warn:has-text("a certificate that you do not use for priya@northwind.test")');
      expect(await page.locator('.crypto-panel .banner button').count() === 0, 'the other one is chosen again without the settings');
      const { public_keys: kept } = await ask(page, 'GET', '/api/crypto');
      expect(kept.length === 2 && kept.filter((one) => one.used.join() === 'priya@northwind.test').length === 1, `${kept.length} certificates are kept, used for ${kept.map((one) => `[${one.used}]`)}`);
      // Without the one in use, the other is still another one for a stranger; which is used is asked at once.
      await go(page, '#/settings/encryption', '.section h2');
      await page.locator('.item-list li:has-text("In use for priya@northwind.test")').locator('button[aria-label^="Remove"]').click();
      const undecided = '.banner.undecided:has-text("None of the S/MIME certificates for priya@northwind.test is in use")';
      await page.waitForSelector(undecided); await until(page, () => document.activeElement?.matches('.undecided'));
      await lookOver(page, options === phone);
      const none = 'None is in use for priya@northwind.test: choose one under Encryption.';
      for (const [which, text] of [['after', `with another certificate, and you have a different one for priya@northwind.test`], ['before', 'with a certificate that you do not use for priya@northwind.test']]) {
        await read(which); await page.waitForSelector(`.crypto-panel .banner.warn:has-text("${text}"):has-text("${none}")`);
        expect(!(await page.isVisible('.crypto-panel .banner.ok')), `mail from ${which} is good while none is in use`);
      }
      await go(page, '#/settings/encryption', '.section h2');
      await page.click(`${undecided} button:text-is("Use it for priya@northwind.test")`);
      await page.waitForSelector('.dialog:has-text("Use this certificate for priya@northwind.test?")');
      await page.click('.dialog footer button:has-text("Use this certificate")'); await page.waitForSelector('.undecided', { state: 'detached' });
      await read('before'); await page.waitForSelector(good);
      for (const { id } of (await ask(page, 'GET', '/api/crypto')).public_keys) await ask(page, 'DELETE', `/api/crypto/public-keys/${id}`);
      await context.close();
    }
  },

  /** Another key was chosen in another browser: this one says so before it encrypts, and signatures go by it. */
  async changed() {
    const { context, page } = await open(desktop);
    const other = await open(desktop);
    const theirs = 'bob@example.com';
    const [first, second] = [hers, priyas];
    const keep = (key, address) => ask(other.page, 'PUT', `/api/crypto/public-keys/${key.id}`, { kind: 'pgp', address, used: [address], label: 'Bob', data: key.armored });
    await ask(other.page, 'PUT', '/api/crypto', { storage: 'server' });
    await ask(other.page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await keep(first, theirs); await page.reload(); await page.waitForSelector('.message-list .row');
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', theirs); await page.fill('.compose label:has-text("Subject") input', 'Sample locked');
    await page.selectOption('[aria-label="Sign or encrypt"]', 'encrypt');
    await keep(second, theirs);
    const send = '.compose button:has-text("Send")';
    const sent = async () => (await ask(page, 'GET', '/api/folders/Sent/messages?limit=20')).messages.filter((m) => m.subject === 'Sample locked');
    // Not with the old ones when the new ones cannot be had.
    await page.route('**/api/crypto', (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy"}' }));
    provoked = /503/;
    await page.click(send); await page.waitForSelector('.compose >> text=It is not known which keys are in use now');
    await page.unroute('**/api/crypto'); provoked = undefined;
    const question = `.dialog:has-text("Another key is in use for ${theirs}")`;
    await page.click(send); await page.waitForSelector(question);
    const prints = (await page.locator('.dialog .fingerprint').allTextContents()).map((one) => one.replaceAll(' ', ''));
    expect(prints.join() === [second.id, first.id].join(), `the question is about ${prints}`);
    expect(await page.evaluate(() => document.activeElement.textContent) === 'Cancel', 'the question does not start on Cancel');
    await lookOver(page, false);
    await page.click('.dialog button:text-is("Cancel")'); await page.waitForSelector(question, { state: 'detached' });
    expect(await page.isVisible('.compose .editor-root') && !(await sent()).length, 'it is sent all the same');
    const back = () => until(page, () => document.activeElement.closest('.compose') && document.activeElement.textContent === 'Send');
    await back();
    await page.keyboard.press('Enter'); await page.waitForSelector(question); await page.keyboard.press('Escape'); await page.waitForSelector(question, { state: 'detached' }); await back();
    await page.focus('.compose .editor-root'); await page.keyboard.press('Control+Enter'); await page.waitForSelector(question); await page.keyboard.press('Escape'); await page.waitForSelector(question, { state: 'detached' });
    await until(page, () => document.activeElement.matches('.compose .editor-root'));
    await page.click(send); await page.click('.dialog footer button:has-text("Encrypt with this key")');
    await page.waitForSelector('.compose', { state: 'detached' });
    const [message] = await sent();
    const raw = await page.evaluate(async (uid) => (await fetch(`/api/folders/Sent/messages/${uid}/raw`, { headers: { 'X-Rmail-Webmail': '1' } })).text(), message.uid);
    const to = (await readMessage({ armoredMessage: /-----BEGIN PGP MESSAGE-----[^]*-----END PGP MESSAGE-----/.exec(raw)[0] })).getEncryptionKeyIDs().map((id) => id.toHex());
    const [old, now] = await Promise.all([first, second].map(async (key) => (await key.privateKey.getEncryptionKey()).getKeyID().toHex()));
    expect(to.length === 2 && to.includes(now) && !to.includes(old), 'it is encrypted with the key that is not in use any more');
    await tidy(page, 'Sent');

    // The next signed message looks again, when that was a while ago.
    const bob = 'bob@contoso.test';
    await keep(first, bob); await page.reload(); await openRow(page, 'Sample keyed'); await page.waitForSelector('.crypto-panel .banner.ok');
    await keep(second, bob); await go(page, '#/mail/INBOX', '.message-list .row');
    await page.clock.install(); await page.clock.fastForward(61000);
    // Meanwhile it says that it does, and when it cannot, nothing is good by what may have changed.
    const says = (tone, text) => page.waitForSelector(`.crypto-panel .banner.${tone}:has-text("${text}")`);
    let answer;
    const waiting = new Promise((resolve) => { answer = resolve; });
    await page.route('**/api/crypto', async (route) => { await waiting; await route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy"}' }); });
    provoked = /503/;
    await openRow(page, 'Sample keyed'); await says('ok', 'Checking the keys again…');
    answer(); await says('warn', 'Your keys could not be loaded again, so this goes by those of ');
    expect(!(await page.isVisible('.crypto-panel .banner.ok')), 'a signature is good by old keys');
    await lookOver(page, false);
    await page.unroute('**/api/crypto'); provoked = undefined;
    // The button is gone while it asks: the focus stays with the note.
    const again = async () => {
      await page.click('.crypto-panel button:text-is("Try again")');
      const at = await page.evaluate(() => (document.activeElement.closest('.crypto-panel') ? '' : document.activeElement.tagName));
      expect(!at, `Try again leaves the focus at ${at}`);
    };
    await again();
    await says('warn', 'with a key that you do not use for bob@contoso.test');
    expect(!(await page.isVisible('.crypto-panel .banner:has-text("could not be loaded")')), 'the note about old keys stays');
    // No answer at all is a failure too, after a while, and then it can be asked again at once.
    await go(page, '#/mail/INBOX', '.message-list .row'); await page.clock.fastForward(61000);
    await page.route('**/api/crypto', () => undefined);
    await openRow(page, 'Sample keyed'); await page.waitForSelector('.crypto-panel .banner:has-text("Checking the keys again…")');
    await page.clock.fastForward(21000); await says('warn', 'Your keys could not be loaded again');
    await page.unroute('**/api/crypto'); await again();
    await page.waitForSelector('.crypto-panel .banner:has-text("could not be loaded")', { state: 'detached' });
    await says('warn', 'with a key that you do not use for bob@contoso.test');

    // Nor is an older request that still hangs one to wait for, once a newer one has failed.
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', theirs); await page.selectOption('[aria-label="Sign or encrypt"]', 'encrypt'); await page.click('.compose button[title=Minimize]');
    await go(page, '#/mail/INBOX', '.message-list .row'); await page.clock.fastForward(61000);
    // One route for all of it: without any, the one that is held back would go on.
    let way = () => undefined;
    await page.route('**/api/crypto', (route) => way(route));
    await openRow(page, 'Sample keyed'); await page.waitForSelector('.crypto-panel .banner:has-text("Checking the keys again…")');
    way = (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy"}' });
    provoked = /503/;
    await page.click('.compose-bar button >> nth=0'); await page.click(send); await page.waitForSelector('.compose >> text=It is not known which keys are in use now');
    await page.click('.compose button[title=Minimize]'); await says('warn', 'Your keys could not be loaded again');
    let anew = 0;
    way = (route) => { anew += 1; return route.continue(); }; provoked = undefined;
    await again();
    for (let i = 0; i < 100 && !anew; i++) await settle(page, 100);
    expect(anew, 'Try again asks for nothing while an old request hangs');
    await page.waitForSelector('.crypto-panel .banner:has-text("could not be loaded")', { state: 'detached' });
    await says('warn', 'with a key that you do not use for bob@contoso.test');
    await page.clock.fastForward(21000); await settle(page);
    expect(!(await page.isVisible('.crypto-panel .banner:has-text("Checking the keys again…")')) && !(await page.isVisible('.crypto-panel .banner:has-text("could not be loaded")')), 'the end of the old request changes what is said');
    await page.unroute('**/api/crypto');
    await page.click('.compose-bar button >> nth=0'); await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });

    // Without a key of one's own any more, what was to be encrypted is not sent as it is.
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', bob); await page.fill('.compose label:has-text("Subject") input', 'Sample locked');
    await page.selectOption('[aria-label="Sign or encrypt"]', 'encrypt');
    await ask(other.page, 'DELETE', '/api/crypto/keys/OWN');
    await go(page, '#/mail/INBOX', '.message-list .row'); await page.clock.fastForward(61000);
    const renewed = page.waitForResponse('**/api/crypto');
    await openRow(page, 'Sample keyed'); await renewed; await settle(page);
    await page.click(send); await page.waitForSelector('.compose >> text=You have no key to sign or encrypt with');
    expect(!(await sent()).length, 'it is sent without encryption');
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    await ask(page, 'PUT', '/api/crypto', { storage: 'browser' });
    for (const { id } of [first, second]) await ask(page, 'DELETE', `/api/crypto/public-keys/${id}`);
    await context.close(); await other.context.close();
  },

  /** A draft that is to be signed and encrypted stays that, whatever happens to it: what counts is what its recipient gets. */
  async guarded() {
    const { context, page } = await open(desktop);
    const code = 'The code is 4711.';
    const bob = await pgpKey({ name: 'Bob', email: 'bob@example.com' });
    await ask(page, 'PUT', '/api/crypto', { storage: 'server' });
    await ask(page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await ask(page, 'PUT', `/api/crypto/public-keys/${bob.id}`, { kind: 'pgp', address: 'bob@example.com', used: ['bob@example.com'], label: 'Bob', data: bob.armored });
    const settings = await ask(page, 'GET', '/api/compose/settings');
    await ask(page, 'PUT', '/api/compose/settings', { ...settings, undo_seconds: 10 });
    await page.reload(); await page.waitForSelector('.message-list .row');
    const security = '.compose [aria-label="Sign or encrypt"]';
    const note = '.compose .draft-note:has-text("The draft is kept unencrypted until you send.")';
    const drafts = async (page) => (await ask(page, 'GET', '/api/folders/Drafts/messages?limit=100')).messages.filter((m) => m.subject === 'Sample guarded');
    const edit = async (page) => {
      await go(page, '#/mail/Drafts', '.list-head h1:has-text("Drafts")'); await openRow(page, 'Sample guarded');
      await page.click('.reader-actions button:has-text("Edit draft")'); await page.waitForSelector('.compose .editor-root');
    };
    const intact = async (page, when) => {
      expect(await page.inputValue(security) === 'sign-encrypt', `${when}, it is to be sent as ${await page.inputValue(security)}`);
      expect((await page.textContent('.compose .editor-root')).includes(code) && await page.isVisible('.compose >> text=boat.txt'), `${when}, something of it is missing`);
      expect(await page.isVisible(note), `${when}, it is not said that the draft can be read`);
    };
    const close = async (page) => { await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' }); };

    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    expect(!(await page.isVisible('.compose .draft-note')), 'a message like any other has a note about its draft');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample guarded');
    await page.click('.compose .editor-root'); await page.keyboard.type(code);
    await page.setInputFiles('.compose input[type=file]:not([accept])', { name: 'boat.txt', mimeType: 'text/plain', buffer: Buffer.from('A boat.') });
    await page.selectOption(security, 'sign-encrypt'); await page.waitForSelector(note);
    await lookOver(page, false);
    await close(page);

    // On another computer, which does not get the keys at first.
    const other = await open(desktop);
    await other.page.route('**/api/crypto', (route) => route.abort()); provoked = /ERR_FAILED/;
    await other.page.reload(); await other.page.waitForSelector('.message-list .row');
    await edit(other.page); await intact(other.page, 'without the keys');
    await other.page.click('.compose button:has-text("Send")'); await other.page.waitForSelector('.compose >> text=Your keys could not be loaded yet. Nothing was sent');
    await other.page.unroute('**/api/crypto'); provoked = null;
    await close(other.page);
    // Another program writes the draft anew, as they do.
    const [before] = await drafts(page);
    await go(other.page, '#/mail/INBOX', '.list-head h1:has-text("Inbox")');
    const login = { Authorization: `Basic ${Buffer.from(`alice@example.com:${password}`).toString('base64')}`, 'Content-Type': 'application/json' };
    const changed = await page.evaluate(async ([login, text]) => {
      const session = await (await fetch('/jmap/session', { headers: login })).json();
      const accountId = Object.keys(session.accounts)[0];
      const call = async (name, args) => (await (await fetch('/jmap/api/', { method: 'POST', headers: login, body: JSON.stringify({ using: ['urn:ietf:params:jmap:core', 'urn:ietf:params:jmap:mail'], methodCalls: [[name, { accountId, ...args }, '0']] }) })).json()).methodResponses[0][1];
      const { ids } = await call('Email/query', { filter: { subject: 'Sample guarded', hasKeyword: '$draft' } });
      const [old] = (await call('Email/get', { ids, properties: ['mailboxIds', 'to', 'subject', 'attachments'] })).list;
      const now = { mailboxIds: old.mailboxIds, keywords: { $draft: true }, from: [{ email: 'alice@example.com' }], to: old.to, subject: old.subject, bodyValues: { a: { value: `<p>${text} Changed.</p>` } }, htmlBody: [{ partId: 'a', type: 'text/html' }], attachments: old.attachments.map(({ blobId, name, type }) => ({ blobId, name, type })) };
      return call('Email/set', { create: { now }, destroy: ids });
    }, [login, code]);
    expect(changed.created?.now && changed.destroyed?.length === 1, `the draft is not written anew: ${JSON.stringify(changed)}`);
    const [after] = await drafts(page);
    expect(after && after.uid !== before.uid, 'the draft is still the one before');
    await other.page.reload(); await other.page.waitForSelector('.message-list .row');
    await edit(other.page); await intact(other.page, 'after another program');
    await other.page.waitForSelector('.compose .draft-note:has-text("Another program changed this draft. It was to be signed and encrypted")');
    // What the user makes of it counts, as they have been told.
    for (const choice of ['none', 'sign-encrypt']) {
      await other.page.selectOption(security, choice);
      const saved = other.page.waitForResponse((response) => response.url().endsWith('/api/drafts'));
      await other.page.click('.compose button:has-text("Save draft")');
      const { changed_elsewhere: told } = await (await saved).json(); await settle(other.page);
      expect(!told && await other.page.inputValue(security) === choice, `${choice} is chosen, and saved as ${JSON.stringify(told)}`);
    }
    // A window that began with the draft before it was to be protected is told, once.
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample windows');
    await page.click('.compose .editor-root'); await page.keyboard.type(code); await close(page);
    const third = await open(desktop);
    for (const one of [page, third.page]) {
      await go(one, '#/mail/INBOX', '.list-head h1:has-text("Inbox")'); await go(one, '#/mail/Drafts', '.list-head h1:has-text("Drafts")');
      await openRow(one, 'Sample windows'); await one.click('.reader-actions button:has-text("Edit draft")'); await one.waitForSelector('.compose .editor-root');
    }
    await page.selectOption(security, 'encrypt'); await close(page);
    const told = '.compose .draft-note:has-text("changed, sent or deleted elsewhere. It, or one like it, was to be encrypted, and that is chosen now")';
    provoked = /status of 409/;
    await third.page.click('.compose button:has-text("Send")'); await third.page.waitForSelector(told); provoked = null;
    expect(await third.page.inputValue(security) === 'encrypt', 'what the other window chose is not chosen here');
    expect((await third.page.textContent('.compose')).includes('Nothing was sent: this draft was changed, sent or deleted elsewhere'), 'it is not said that nothing was sent');
    await lookOver(third.page, false);
    if (process.env.SHOTS) for (const [name, width, height] of [['wide', 1280, 860], ['phone', 390, 844]]) {
      await third.page.setViewportSize({ width, height }); await settle(third.page, 300);
      await third.page.screenshot({ path: `${process.env.SHOTS}/windows-${name}.png` });
    }
    // The user can decide against it.
    await third.page.setViewportSize(desktop.viewport); await third.page.selectOption(security, 'none');
    await third.page.click('.compose button:has-text("Send")'); await third.page.waitForSelector('.compose', { state: 'detached' });
    await third.context.close();
    // Sent, taken back before it is out, and sent again.
    await other.page.click('.compose button:has-text("Send")');
    await other.page.fill('.dialog input[type=password]', 'demo phrase'); await other.page.click('.dialog button:text-is("Unlock")');
    await other.page.click('.toast-action:has-text("Undo")'); await other.page.waitForSelector('.compose .editor-root');
    await intact(other.page, 'after Undo');
    await other.page.click('.compose .editor-root'); await other.page.keyboard.press('Control+End'); await other.page.keyboard.type(' Twice.');
    await other.page.click('.compose button:has-text("Send")'); await other.page.waitForSelector('.compose', { state: 'detached' });
    expect(!(await drafts(page)).length, 'its draft is still there');

    const recipient = await browser.newContext(desktop);
    const inbox = await recipient.newPage();
    await inbox.goto(webmail);
    await inbox.fill('input[autocomplete=username]', 'bob@example.com'); await inbox.fill('input[type=password]', password); await inbox.click('button[type=submit]');
    await inbox.waitForSelector('.list-head h1:has-text("Inbox")');
    const got = async () => (await ask(inbox, 'GET', '/api/folders/INBOX/messages?limit=50')).messages.filter((m) => m.subject === 'Sample guarded');
    for (let i = 0; i < 60 && !(await got()).length; i++) await settle(inbox, 1000);
    const all = await got();
    expect(all.length === 1, `Bob got it ${all.length} times`);
    const raw = await inbox.evaluate(async (uid) => (await fetch(`/api/folders/INBOX/messages/${uid}/raw`, { headers: { 'X-Rmail-Webmail': '1' } })).text(), all[0].uid);
    expect(!raw.includes('4711') && !/X-Rmail-Draft/i.test(raw), `what is sent says too much: ${raw.slice(0, 2000)}`);
    const { data, signatures } = await decrypt({ message: await readMessage({ armoredMessage: /-----BEGIN PGP MESSAGE-----[^]*-----END PGP MESSAGE-----/.exec(raw)[0] }), decryptionKeys: bob.privateKey, verificationKeys: await readKey({ armoredKey: alices.publicKey }) });
    expect(signatures.length === 1 && await signatures[0].verified.catch(() => false), 'it is not signed');
    expect(data.includes(code) && data.includes('Changed.') && data.includes('Twice.') && data.includes('boat.txt'), `Bob reads ${data}`);
    await tidy(inbox, 'INBOX'); await tidy(page, 'Sent');
    await ask(page, 'PUT', '/api/compose/settings', settings);
    await ask(page, 'DELETE', '/api/crypto/keys/OWN');
    await ask(page, 'PUT', '/api/crypto', { storage: 'browser' });
    await ask(page, 'DELETE', `/api/crypto/public-keys/${bob.id}`);
    await recipient.close(); await other.context.close(); await context.close();
  },

  /** What is being written when the session ends by itself is there again for the same person only. */
  async sessionEnds() {
    const { context, page } = await open(desktop);
    const begin = async () => {
      await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
      await page.fill('.compose label:has-text("Subject") input', 'Sample session');
      await page.click('.compose .editor-root'); await page.keyboard.type('Half a sentence');
      await context.clearCookies();
      // Unless saving the draft has found out already.
      await page.evaluate(() => document.querySelector('button[aria-label=Refresh]')?.click()); await page.waitForSelector('.login-panel >> text=The message you were writing is kept in this page');
    };
    const signIn = async (who) => { await page.fill('input[autocomplete=username]', who); await page.fill('input[type=password]', password); await page.click('button[type=submit]'); await page.waitForSelector('.list-head h1:has-text("Inbox")'); await settle(page); };
    await begin(); await signIn('alice@example.com');
    await page.waitForSelector('.compose .editor-root');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === 'Sample session' && (await page.textContent('.compose .editor-root')).includes('Half a sentence'), 'what was typed is lost');
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    // While it is being sent nobody knows whether it went out, unless that is what was refused.
    for (const refused of [false, true]) {
      await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
      await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample session');
      let late;
      // Not by the cookie: something else could be refused first.
      if (refused) await page.route('**/api/send', (route) => route.fulfill({ status: 401 }), { times: 1 }); else late = await slow(page, '**/api/send');
      const asked = page.waitForRequest('**/api/send');
      await page.click('.compose .send-group button >> nth=0'); await asked;
      if (!refused) { await page.waitForTimeout(1500); await context.clearCookies(); await page.evaluate(() => document.querySelector('button[aria-label=Refresh]').click()); }
      await page.waitForSelector('.login-panel >> text=The message you were writing is kept in this page');
      await signIn('alice@example.com'); await page.waitForSelector('.compose .editor-root');
      const said = await page.locator('.compose-error').allTextContents();
      expect(refused ? !said.length : said.join().includes('may have been sent. Look in Sent'), `the session ended ${refused ? 'before' : 'while'} it was sent, and it says ${JSON.stringify(said)}`);
      late?.(); await settle(page);
      expect(await page.isVisible('.compose .editor-root'), 'the late answer closes the window');
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    }
    await begin(); await signIn('bob@example.com');
    expect(!(await page.isVisible('.compose')), 'somebody else gets the message');
    await context.close();
  },

  /** The signature goes with the sender, also in a draft that is opened again, and what is quoted keeps its own. */
  async signatures() {
    const { context, page } = await open(desktop);
    const before = await ask(page, 'GET', '/api/identities');
    const people = ['alice@example.com', 'alice@north-wind.example', 'alice@xn--mller-kva.example'].map((email) => before.find((one) => one.email === email));
    const marks = ['One $$5 $& now', "Two $` and $' there", ''];
    for (const [index, { id, name }] of people.entries()) await ask(page, 'PUT', `/api/identities/${id}`, { name, text_signature: marks[index], html_signature: '' });
    await page.reload(); await page.waitForSelector('.message-list .row');
    const plain = '.compose textarea.compose-body'; const rich = '.compose .editor-root';
    const body = async () => (await page.isVisible(plain) ? page.inputValue(plain) : page.locator(rich).innerText());
    const from = (index) => page.selectOption('.compose [aria-label=From]', people[index].id);
    const inDrafts = async () => (await ask(page, 'GET', '/api/folders/Drafts/messages?limit=100')).messages.filter((m) => m.subject.includes('Sample signature'));
    // Each one alone, above what is quoted; and there and back changes nothing.
    const change = async (what) => {
      await from(0);
      const start = await body();
      for (const index of [1, 2, 0]) {
        await from(index);
        const text = await body();
        const own = text.split(/\nOn .* wrote:/)[0];
        expect(own.includes('Hello') && marks.every((mark, other) => !mark || own.split(mark).length === (other === index ? 2 : 1)), `${what}: from ${people[index].email} it is ${JSON.stringify(text)}`);
      }
      const tidy = (text) => text.replace(/\s+/g, ' ');
      expect(tidy(await body()) === tidy(start), `${what}: there and back makes ${JSON.stringify(await body())} of ${JSON.stringify(start)}`);
    };
    for (const format of ['html', 'text']) {
      for (const answer of [false, true]) {
        const what = `${format}${answer ? ', an answer' : ''}`;
        if (answer) { await openRow(page, 'Sample authors'); await page.keyboard.press('r'); } else await page.keyboard.press('c');
        await page.waitForSelector(rich);
        if (format === 'text') { await page.click('.compose button[title*="lain text"]'); await page.waitForSelector(plain); }
        await page.fill('.compose label:has-text("Subject") input', 'Sample signature');
        await page.locator(format === 'html' ? rich : plain).focus(); await page.keyboard.press('Control+Home'); await page.keyboard.type('Hello');
        await change(what);
        await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
        await go(page, '#/mail/Drafts', '.message-list .row'); await openRow(page, 'Sample signature');
        await page.click('.reader-actions button:has-text("Edit draft")'); await page.waitForSelector(format === 'html' ? rich : plain);
        await change(`${what}, opened again`);
        await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
        const left = (await inDrafts()).map((m) => m.uid);
        if (left.length) await ask(page, 'POST', '/api/folders/Drafts/messages/bulk', { action: 'delete', uids: left });
        await go(page, '#/mail/INBOX', '.message-list .row');
      }
    }
    // What the user wrote and what others wrote stays, line by line, wherever the signature is.
    const [one, two] = [`-- |${marks[0]}`, `-- |${marks[1]}`];
    const passed = '---------- Forwarded message ----------|From: Bob'; const cited = 'On Monday, Bob wrote:|> Hello|> Bye';
    const cases = [
      // From whom, to whom, the text, and what becomes of it when that is not the same.
      ['a forwarded message with a quote', 2, 0, `Look|${passed}|${cited}`, `Look|${one}|${passed}|${cited}`],
      ['a forwarded message, and none any more', 0, 2, `Look|${one}|${passed}|${cited}`, `Look|${passed}|${cited}`],
      ['a signature in a forwarded message', 2, 1, `Look|${passed}|${one}|${cited}`, `Look|${two}|${passed}|${one}|${cited}`],
      ['a signature in a forwarded message, the own taken out', 0, 1, `Look|${passed}|${one}|${cited}`],
      ['a line under it', 0, 1, `Hi|${one}|PS: the keys|${cited}`, `Hi|${two}|PS: the keys|${cited}`],
      ['a line under it, and none any more', 0, 2, `Hi|${one}|PS: the keys`, 'Hi|PS: the keys'],
      ['an edited one', 0, 1, `Hi|${one}, on the move|${cited}`],
      ['an edited one, and none any more', 0, 2, `Hi|${one}, on the move`],
      ['an edited one after a sender without', 2, 1, `Hi|${one}, on the move`],
      ['one below the quote', 0, 1, `Hi|${cited}|Yes|${one}`, `Hi|${cited}|Yes|${two}`],
      ['an edited one below the quote', 2, 1, `Hi|${cited}|Yes|${one}, on the move`],
      ['two of them', 0, 1, `Hi|${one}|and|${one}`],
    ];
    const escaped = (line) => line.replace(/&/g, '&amp;').replace(/</g, '&lt;');
    // Marked, as when it was put there, with what follows up to the quote in the same block; or as a stored draft has it.
    const document = (text, marked) => {
      const html = text.split('|').map((line) => (line.startsWith('> ') ? `<blockquote type="cite"><div>${escaped(line.slice(2))}</div></blockquote>` : `<div>${escaped(line)}</div>`)).join('').replaceAll('</blockquote><blockquote type="cite">', '');
      return html.replace(/<div>-- <\/div>(?:<div>(?!-- |On |---)[^<]*<\/div>)+/g, (block) => `<div${marked ? ' data-rmail-signature="1"' : ''}>${block}</div>`);
    };
    const lines = (text) => text.split(/\n|\|/).map((line) => line.trim()).filter(Boolean).join('|');
    for (const format of ['html', 'marked html', 'text']) {
      await page.keyboard.press('c'); await page.waitForSelector(rich);
      if (format === 'text') { await page.click('.compose button[title*="lain text"]'); await page.waitForSelector(plain); }
      for (const [what, last, next, text, then = text] of cases) {
        await from(last);
        if (format === 'text') await page.fill(plain, text.replaceAll('|', '\n'));
        else await page.locator(rich).evaluate((root, html) => { root.innerHTML = html; }, document(text, format !== 'html'));
        await from(next);
        const expected = lines(format === 'text' ? then : then.replaceAll('|> ', '|'));
        expect(lines(await body()) === expected, `${format}, ${what}: ${JSON.stringify(lines(await body()))} and not ${JSON.stringify(expected)}`);
      }
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    }
    // One that begins like a longer one: the lines that this has more may be the user's own.
    const alike = ['Ann', 'Ann|Example', 'Bob'];
    for (const [index, { id, name }] of people.entries()) await ask(page, 'PUT', `/api/identities/${id}`, { name, text_signature: alike[index].replaceAll('|', '\n'), html_signature: '' });
    await page.reload(); await page.waitForSelector('.message-list .row');
    for (const format of ['html', 'marked html', 'text']) {
      await page.keyboard.press('c'); await page.waitForSelector(rich);
      if (format === 'text') { await page.click('.compose button[title*="lain text"]'); await page.waitForSelector(plain); }
      for (const [last, next, text, then = text] of [
        [0, 2, 'Hi|-- |Ann|Example'], [0, 1, 'Hi|-- |Ann|Example'], [2, 0, 'Hi|-- |Ann|Example'], [0, 2, `Hi|-- |Ann|Example|${cited}`],
        [1, 2, 'Hi|-- |Ann|Example', 'Hi|-- |Bob'], [0, 2, 'Hi|-- |Ann|Examples', 'Hi|-- |Bob|Examples'],
      ]) {
        await from(last);
        if (format === 'text') await page.fill(plain, text.replaceAll('|', '\n'));
        else await page.locator(rich).evaluate((root, html) => { root.innerHTML = html; }, document(text, format !== 'html'));
        await from(next);
        const expected = lines(format === 'text' ? then : then.replaceAll('|> ', '|'));
        expect(lines(await body()) === expected, `${format}, alike, from ${last} to ${next}: ${JSON.stringify(lines(await body()))} and not ${JSON.stringify(expected)}`);
      }
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    }
    for (const [index, { id, name }] of people.entries()) await ask(page, 'PUT', `/api/identities/${id}`, { name, text_signature: marks[index], html_signature: '' });
    await page.reload(); await page.waitForSelector('.message-list .row');
    // As it is typed: a line under the signature, which is in its block.
    await page.keyboard.press('c'); await page.waitForSelector(rich); await from(0);
    await page.locator(rich).focus(); await page.keyboard.press('Control+End'); await page.keyboard.press('Enter'); await page.keyboard.type('PS: the keys');
    for (const [index, then] of [[1, `${two}|PS: the keys`], [2, 'PS: the keys']]) {
      await from(index);
      expect(lines(await body()) === lines(then), `typed under it: ${JSON.stringify(await body())}`);
    }
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    // A message that is forwarded, with a quote and a signature of its own in it.
    await deliver([{ subject: 'Sample passed on', body: `Yes\r\n-- \r\n${marks[0]}\r\n\r\nOn Monday, Bob wrote:\r\n> Hello` }]);
    await go(page, '#/mail/INBOX', '.message-list .row'); await page.click('button[aria-label=Refresh]'); await labelled(page, 'Sample passed on').waitFor(); await openRow(page, 'Sample passed on');
    await page.keyboard.press('f'); await page.waitForSelector(rich);
    const passedOn = async () => lines((await body()).split('---------- Forwarded')[1] ?? '');
    const foreign = await passedOn();
    for (const index of [0, 2, 1, 2, 0]) {
      await from(index);
      const own = lines((await body()).split('---------- Forwarded')[0]);
      expect(own === lines(marks[index] && `-- |${marks[index]}`) && await passedOn() === foreign, `forwarded from ${people[index].email}: ${JSON.stringify(await body())}`);
    }
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    for (const { id, name, text_signature, html_signature } of people) await ask(page, 'PUT', `/api/identities/${id}`, { name, text_signature, html_signature });
    await context.close();
  },

  /** An answer goes to everybody a message is from, or says why it goes to nobody. */
  async answers() {
    const { context, page } = await open(desktop);
    const to = () => page.inputValue('.compose [aria-label=To]');
    for (const key of ['r', 'a']) {
      await page.setViewportSize(key === 'r' ? desktop.viewport : phone.viewport);
      await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample authors'); await page.keyboard.press(key); await page.waitForSelector('.compose .editor-root');
      expect(await page.locator('.compose [aria-label=To]').evaluate((field) => field.scrollHeight <= field.clientHeight && field.scrollWidth <= field.clientWidth), 'a recipient is out of sight');
      expect(await to() === 'Jo Holm <jo@x.test>, "Berg, Al" <al@y.test>', `${key} answers ${await to()}`);
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    }
    await page.setViewportSize(desktop.viewport);
    await go(page, '#/mail/INBOX', '.message-list .row'); await openRow(page, 'Sample signed nobody'); await page.keyboard.press('r');
    await page.waitForSelector('.address-row + .to-note:has-text("no valid address to answer to")');
    expect(await to() === '', `without an address, the answer is for ${await to()}`);
    await page.fill('.compose [aria-label=To]', 'jo@x.test\nal@y.test');
    expect(await to() === 'jo@x.test, al@y.test' && !(await page.isVisible('.to-note')), 'the note about nobody stays');
    await page.press('.compose [aria-label=To]', 'Enter');
    expect(await to() === 'jo@x.test, al@y.test', 'Enter makes a line of its own');
    // Whoever is chosen takes the place of what was typed, also in a name whose quote is open.
    for (const [typed, before] of [['"Hansen, Bob', ''], ['al@y.test, "Hansen, Bob', 'al@y.test, '], ['"Al <al@y.test>, Bob', '"Al <al@y.test>, ']]) {
      await page.fill('.compose [aria-label=To]', ''); await page.type('.compose [aria-label=To]', typed);
      await page.locator('.suggestions li:has-text("bob@example.com")').first().click();
      expect(/^(?:"[^"]*"|[^",<]*) ?<?bob@example\.com>?, $/.test((await to()).slice(before.length)) && (await to()).startsWith(before), `${typed} and Bob make ${await to()}`);
    }
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    // What came encrypted is answered signed and encrypted by whoever has a key; all else as it was.
    const starts = async (subject, key) => {
      await go(page, '#/mail/INBOX', '.message-list .row'); await page.click(`.message-list .row-main:has-text("${subject}")`);
      // One that is encrypted has no sheet as long as it is locked.
      await page.waitForSelector(`.letter-head h1:has-text("${subject}")`); await page.waitForSelector('.reader-actions .reply:not(:disabled)');
      await page.keyboard.press(key); await page.waitForSelector('.compose .editor-root');
      const security = page.locator('.compose [aria-label="Sign or encrypt"]');
      const is = await security.count() ? await security.inputValue() : 'without a choice';
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
      return is;
    };
    expect(await starts('Sample sealed', 'r') === 'without a choice', 'without a key an answer is to be encrypted');
    // As long as nobody knows whether there is one it is not left open; then it is as if that had been known, unless it was chosen or sent.
    for (const chosen of [false, true, 'closed', 'failed']) {
      const hold = { on: true, waiting: [] };
      if (chosen === 'failed') provoked = /500/;
      await page.route('**/api/crypto', async (route) => { if (chosen === 'failed') { await route.fulfill({ status: 500, body: 'no' }); return; } if (hold.on) await new Promise((resolve) => { hold.waiting.push(resolve); }); await route.continue(); });
      await page.reload(); await page.waitForSelector('.message-list .row');
      await page.click('.message-list .row-main:has-text("Sample sealed")'); await page.waitForSelector('.letter-head h1:has-text("Sample sealed")'); await page.waitForSelector('.reader-actions .reply:not(:disabled)');
      await page.keyboard.press('r'); await page.waitForSelector('.compose .editor-root');
      const security = page.locator('.compose [aria-label="Sign or encrypt"]');
      expect(await security.inputValue() === 'sign-encrypt', `without the keys an answer starts as ${await security.inputValue()}`);
      if (chosen === 'closed') {
        // Nobody chose it, so whoever goes on with the draft is asked.
        await page.fill('.compose label:has-text("Subject") input', 'Sample not known'); await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
        hold.on = false; for (const go of hold.waiting) go();
        await go(page, '#/mail/Drafts', '.list-head h1:has-text("Drafts")'); await openRow(page, 'Sample not known');
        await page.click('.reader-actions button:has-text("Edit draft")'); await security.waitFor();
        expect(await security.inputValue() === 'ask', `closed before the keys are known, an answer is ${await security.inputValue()}`);
        await page.click('.compose .send-group button >> nth=0'); await page.waitForSelector('.compose-error:has-text("Nothing was sent")');
        await security.selectOption('none'); await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
        await page.unroute('**/api/crypto'); await tidy(page, 'Drafts'); await go(page, '#/mail/INBOX', '.message-list .row');
        continue;
      }
      if (chosen === 'failed') {
        await settle(page, 1500);
        expect(await security.inputValue() === 'sign-encrypt', `when the keys cannot be loaded an answer becomes ${await security.inputValue()}`);
        await page.click('.compose .send-group button >> nth=0'); await page.waitForSelector('.compose-error');
        expect(await security.inputValue() === 'sign-encrypt' && !(await ask(page, 'GET', '/api/folders/Sent/messages?limit=100')).messages.some((m) => /Sample sealed/.test(m.subject)), 'without the keys an answer goes out open');
      }
      if (chosen === true) await security.selectOption('encrypt');
      hold.on = false; for (const go of hold.waiting) go();
      if (chosen === true) { await settle(page, 1500); expect(await security.inputValue() === 'encrypt', 'what was chosen is changed when the keys are there'); }
      else if (!chosen) await security.waitFor({ state: 'detached' });
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
      await page.unroute('**/api/crypto'); provoked = null;
    }
    await ask(page, 'PUT', '/api/crypto', { storage: 'server' });
    await ask(page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await page.reload(); await page.waitForSelector('.message-list .row');
    for (const [subject, key, wanted] of [['Sample sealed', 'r', 'sign-encrypt'], ['Sample sealed', 'a', 'sign-encrypt'], ['Sample sealed', 'f', 'none'], ['Sample keyed', 'r', 'none'], ['Sample authors', 'r', 'none']]) {
      const is = await starts(subject, key);
      expect(is === wanted, `${key} for ${subject} starts as ${is}`);
    }
    await ask(page, 'DELETE', '/api/crypto/keys/OWN');
    await ask(page, 'PUT', '/api/crypto', { storage: 'browser' });
    await context.close();
  },

  /** What cannot be drawn says so, and the rest goes on. */
  async broken() {
    const { context, page } = await open(desktop);
    const change = async (match, edit) => { await page.route(match, async (route) => { if (route.request().method() !== 'GET') { await route.fallback(); return; } const response = await route.fetch(); const json = await response.json(); edit(json); await route.fulfill({ response, json }); }); return () => page.unroute(match); };
    const detail = /\/messages\/\d+$/;
    // The check of the sender alone.
    await page.evaluate(() => { const { normalize } = String.prototype; window.mend = () => { String.prototype.normalize = normalize; }; String.prototype.normalize = () => { throw new Error('On purpose'); }; });
    await openRow(page, 'Sample via');
    expect(await page.isVisible('.letter-head .banner.info:has-text("could not be checked")'), 'nothing says that the sender was not checked');
    await page.evaluate(() => window.mend());

    provoked = /./;
    // The message; then so much of it that its own page fails too.
    for (const [edit, bar] of [[(m) => { m.attachments = null; }, true], [(m) => { m.subject = {}; }, false]]) {
      const mend = await change(detail, edit);
      await page.click('.message-list .row-main:has-text("Sample 01")');
      await page.waitForSelector('.reader [role=alert]:has-text("This message could not be shown")');
      expect((await page.locator('.message-list .row').count()) > 10 && await page.isVisible('.reader-actions button:has-text("Reply")') === bar, 'more than the message is gone');
      await page.reload(); await page.waitForSelector('.reader [role=alert]:has-text("could not be shown")');
      await mend();
      if (bar) {
        // Asked for again, not only drawn again.
        await page.click('.reader button:has-text("Try again")'); await page.waitForSelector('.letter-head h1:has-text("Sample 01")'); await page.waitForSelector('.sheet');
      }
      await openRow(page, 'Sample 02');
      expect(!(await page.isVisible('.reader [role=alert]')), 'the next message is not shown');
    }
    // One row of the list, and all of it.
    let mend = await change('**/api/folders/INBOX/messages?*', ({ messages }) => { messages[1].from = null; });
    await page.reload(); await page.waitForSelector('.message-list .row:has-text("could not be shown")');
    expect((await page.locator('.message-list .subject').count()) > 10, 'one row takes the others with it');
    await mend();
    await page.click('button[aria-label=Refresh]'); await page.waitForSelector('.message-list .row:has-text("could not be shown")', { state: 'detached' });
    mend = await change('**/api/folders/INBOX/messages?*', ({ messages }) => { messages[0].flags = null; });
    await page.reload(); await page.waitForSelector('.message-list .row:has-text("could not be shown")');
    await page.click('.list-head input[type=checkbox]'); await page.waitForSelector('.mailbox [role=alert]:has-text("This list could not be shown")');
    expect(await page.isVisible('.folders a:has-text("Sent")'), 'the folders go with the list');
    await mend();
    await page.click('.mailbox button:has-text("Try again")'); await page.waitForSelector('.message-list .row');
    // What is being written: it is there again, and how it was to be sent.
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', '"Doe, Jo" <jo@x.test>, b@x.test');
    await page.click('.compose button:has-text("Cc/Bcc")'); await page.fill('.compose [aria-label=Bcc]', 'c@x.test');
    await page.click('.compose .editor-root'); await page.keyboard.type('Hello from before.');
    const security = page.locator('.compose select[aria-label="Sign or encrypt"]');
    const protects = await security.count() > 0;
    if (protects) await security.selectOption('encrypt');
    const breakAt = (text) => page.evaluate((text) => { const { trim } = String.prototype; window.mend = () => { String.prototype.trim = trim; }; String.prototype.trim = function () { if (String(this) === text) throw new Error('On purpose'); return trim.call(this); }; }, text);
    await breakAt('Sample break');
    await page.locator('.compose-fields label:has-text("Subject") input').pressSequentially('Sample break');
    await page.waitForSelector('.compose [role=alert]:has-text("This message could not be shown")');
    // Not while the reason is still there, and it is kept for the next time.
    await page.click('.compose button:has-text("Try again")'); await page.waitForSelector('.compose [role=alert]:has-text("This message could not be shown")');
    await page.evaluate(() => window.mend());
    await page.click('.compose button:has-text("Try again")'); await page.waitForSelector('.compose .editor-root');
    const again = {
      to: await page.inputValue('.compose [aria-label=To]'), bcc: await page.inputValue('.compose [aria-label=Bcc]'),
      subject: await page.inputValue('.compose-fields label:has-text("Subject") input'), text: (await page.textContent('.compose .editor-root')).includes('Hello from before.'), security: protects ? await security.inputValue() : 'encrypt',
    };
    expect(JSON.stringify(again) === JSON.stringify({ to: '"Doe, Jo" <jo@x.test>, b@x.test', bcc: 'c@x.test', subject: 'Sample break', text: true, security: 'encrypt' }), `after Try again, there is ${JSON.stringify(again)}`);
    await breakAt('Sample breaks');
    await page.locator('.compose-fields label:has-text("Subject") input').press('End'); await page.keyboard.type('s');
    await page.waitForSelector('.compose [role=alert]:has-text("This message could not be shown")');
    await page.evaluate(() => window.mend());
    await page.click('.compose button:has-text("Close")'); await page.waitForSelector('.compose', { state: 'detached' });
    // Another view, and what is left when everything fails.
    mend = await change('**/api/tasks*', (json) => { for (const list of [json, ...Object.values(json)]) if (Array.isArray(list)) list.forEach((one) => { one.summary = {}; }); });
    await go(page, '#/tasks', 'main [role=alert]:has-text("Tasks could not be shown")');
    expect(await page.isVisible('.rail a:has-text("Mail")'), 'a view takes the rest with it');
    await mend();
    mend = await change('**/api/identities', (list) => { list.push(null); });
    await page.reload(); await page.waitForSelector('[role=alert]:has-text("Webmail could not be shown")');
    await mend();
    await page.click('button:has-text("Start again")'); await page.waitForSelector('.message-list .row');
    expect(await hash(page) === '#/mail/INBOX', `after a new start, at ${await hash(page)}`);
    provoked = null;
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
    await until(page, (before) => document.querySelector('.list-count').textContent.trim() === before, before).catch(() => undefined); await settle(page);
    expect(await count() === before, `after Undo there are ${await count()}, not ${before}`);
    expect((await page.locator(`.message-list .subject:text-is(${JSON.stringify(subject)})`).count()) > 0, 'the message is not back');
    expect(!(await focused(page)).startsWith('BODY'), 'after Undo, the focus is nowhere');
    // By keyboard, on with the row that came back, or with the page of another view.
    const back = (subject) => document.activeElement.closest('.message-list .row')?.querySelector('.subject').textContent === subject;
    await page.keyboard.press('Escape'); await settle(page);
    const archive = async () => { await labelled(page, subject).first().locator('input').check({ force: true }); await page.keyboard.press('e'); await page.waitForSelector('.toast >> text=Archived: 1 message'); };
    await archive();
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.toast >> text=Moved back');
    await until(page, back, subject);
    // A message that was open is open again: the next key is for it, not for the one that took its place.
    await openRow(page, subject); await page.keyboard.press('e'); await page.waitForSelector('.toast >> text=Archived: 1 message');
    await until(page, (subject) => document.querySelector('.subject-line')?.textContent !== subject, subject);
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.toast >> text=Moved back');
    const again = (subject) => document.querySelector('.message-head') && document.activeElement.matches('.subject-line') && document.activeElement.textContent === subject && document.querySelector('.row.selected .subject')?.textContent === subject;
    await until(page, again, subject);
    await page.keyboard.press('e'); await page.waitForSelector('.toast >> text=Archived: 1 message'); await settle(page, 500);
    expect(await count() === `${Number(before) - 1}` || !/^\d+$/.test(before), `e after Undo leaves ${await count()} of ${before}`);
    expect((await ask(page, 'GET', '/api/folders/Archive/messages?limit=1')).messages[0].subject === subject, 'e after Undo is for another message');
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.toast >> text=Moved back');
    await until(page, again, subject);
    await page.keyboard.press('Escape'); await settle(page);
    // With a mouse the list stays where it is, here far from that row.
    await archive();
    await page.evaluate(() => { document.querySelector('.message-list').scrollTop = 1500; }); await settle(page);
    const seen = () => page.evaluate(() => { const box = document.querySelector('.message-list'); const edge = box.getBoundingClientRect().top; const row = [...box.querySelectorAll('.row')].find((one) => one.getBoundingClientRect().top > edge); return `${row.dataset.ref} ${Math.round(row.getBoundingClientRect().top)}`; });
    const place = await seen();
    await page.click('.toast-action'); await page.waitForSelector('.toast >> text=Moved back');
    await labelled(page, subject).first().waitFor({ state: 'attached' }); await settle(page, 1000);
    expect(await seen() === place, `after Undo with the mouse, ${await seen()} is on top, not ${place}`);
    expect(!(await focused(page)).startsWith('BODY'), 'Undo with the mouse loses the focus');
    await archive();
    await go(page, '#/tasks', '.task-row');
    await page.focus('.toast-action'); await page.keyboard.press('Enter'); await page.waitForSelector('.toast >> text=Moved back');
    expect((await focused(page)).startsWith('MAIN'), `after Undo in another view, the focus is at ${await focused(page)}`);
    // Also when the time of the notice is up.
    await go(page, '#/mail/INBOX', '.message-list .row');
    await archive();
    await page.focus('.toast-action'); await page.waitForSelector('.toast', { state: 'detached' });
    expect(!(await focused(page)).startsWith('BODY'), 'the notice takes the focus with it');
    await ask(page, 'GET', '/api/folders/Archive/messages?limit=5').then(({ uidvalidity, messages }) => ask(page, 'POST', '/api/folders/Archive/messages/bulk', { action: 'move', target: 'INBOX', uids: messages.filter((m) => m.subject === subject).slice(0, 1).map((m) => m.uid), uidvalidity }));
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
    // An event: Back, Escape and a click outside ask once there is something in it.
    await go(page, '#/calendar/week', '.week');
    await page.click('.calendar-bar button:has-text("New")'); await page.waitForSelector('.dialog');
    await page.keyboard.press('Escape'); await settle(page);
    expect(!(await page.isVisible('.dialog')), 'an empty event asks before it closes');
    await page.click('.calendar-bar button:has-text("New")');
    await page.fill('.dialog label:has-text("Title") input', 'Harbour');
    for (const leave of [() => page.goBack(), () => page.keyboard.press('Escape'), () => page.mouse.click(5, 5)]) {
      await leave(); await page.waitForSelector('.dialog:has-text("Discard your changes?")');
      await page.click('.dialog.small button:has-text("Cancel")'); await settle(page);
      expect(await page.inputValue('.dialog label:has-text("Title") input') === 'Harbour', 'Cancel loses the event');
    }
    await page.goBack(); await page.click('.dialog.small button:has-text("Discard")'); await settle(page);
    expect(!(await page.isVisible('.dialog')) && await hash(page) === '#/calendar/week', 'Discard does not close the event');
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

  /** Text typed while a draft is saved, and the draft that is being written opened again. */
  async drafts() {
    const { context, page } = await open(desktop);
    const inDrafts = async (subject) => (await ask(page, 'GET', '/api/folders/Drafts/messages?limit=100')).messages.filter((m) => m.subject === subject);
    const write = async (subject, text) => {
      await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
      await page.fill('.compose label:has-text("Subject") input', subject);
      await page.click('.compose .editor-root'); await page.keyboard.type(text);
    };
    const gone = async (subject) => { for (const { uid } of await inDrafts(subject)) await ask(page, 'POST', '/api/folders/Drafts/messages/bulk', { action: 'delete', uids: [uid] }); };
    // Closed, with a slow answer: what is typed meanwhile is in the draft too.
    for (const [subject, leave] of [
      ['Sample slow close', () => page.click('.compose button[aria-label^=Close]')],
      ['Sample slow save', () => page.keyboard.press('Control+s')],
    ]) {
      await write(subject, 'First.');
      const answer = await slow(page, '**/api/drafts');
      await leave(); await settle(page);
      await page.click('.compose .editor-root'); await page.keyboard.press('Control+End'); await page.keyboard.type(' And more.');
      answer();
      if (subject.endsWith('save')) { await page.waitForSelector('.save-state >> text=/^Saved/'); await page.click('.compose button[aria-label^=Close]'); }
      await page.waitForSelector('.compose', { state: 'detached' });
      const kept = await inDrafts(subject);
      expect(kept.length === 1 && kept[0].snippet.includes('First. And more.'), `${subject}: ${JSON.stringify(kept.map((m) => m.snippet))}`);
      expect(await focused(page) !== 'BODY', 'closing the message leaves the focus nowhere');
      await gone(subject);
    }
    // "Edit draft" for the one being written brings the window forward.
    await write('Sample twice', 'First version.'); await page.keyboard.press('Control+s'); await page.waitForSelector('.save-state >> text=/^Saved/');
    await page.click('.compose .editor-root'); await page.keyboard.press('Control+End'); await page.keyboard.type(' Newer text.');
    await page.click('.compose button[title=Minimize]');
    expect(await focused(page) === 'BUTTON Sample twice', `putting the message aside leaves the focus at ${await focused(page)}`);
    await page.click('.folders a:has-text("Drafts")'); await openRow(page, 'Sample twice');
    await page.click('.reader-actions button:has-text("Edit draft")'); await settle(page, 600);
    expect((await page.textContent('.compose .editor-root')).includes('Newer text.'), 'Edit draft brings back the older text');
    await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
    const kept = await inDrafts('Sample twice');
    expect(kept.length === 1 && kept[0].snippet.includes('Newer text.'), `there are ${kept.length} drafts`);
    await gone('Sample twice');
    // Asked for twice, as it takes long to open: what is typed in the first window counts.
    const { uid } = await ask(page, 'POST', '/api/drafts', { to: [], cc: [], bcc: [], subject: 'Sample opened twice', html: '<p>First.</p>', text: '' });
    await go(page, '#/mail/INBOX', '.message-list .row'); await go(page, '#/mail/Drafts', '.list-head h1:has-text("Drafts")'); await openRow(page, 'Sample opened twice');
    const late = await slow(page, `**/api/folders/Drafts/messages/${uid}/compose**`);
    const editDraft = () => page.click('.reader-actions button:has-text("Edit draft")');
    await editDraft(); await settle(page); await editDraft(); await page.waitForSelector('.compose .editor-root');
    await page.click('.compose .editor-root'); await page.keyboard.press('Control+End'); await page.keyboard.type(' Typed.');
    late(); await settle(page, 1500);
    expect((await page.textContent('.compose .editor-root')).includes('Typed.'), 'a draft that is opened twice loses what was typed');
    await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
    const once = await inDrafts('Sample opened twice');
    expect(once.length === 1 && once[0].snippet.includes('Typed.'), `opened twice, it is ${once.length} drafts`);
    await gone('Sample opened twice');
    // Notices keep off Send, and the focus comes back.
    await go(page, '#/mail/INBOX', '.message-list .row');
    for (const size of [desktop.viewport, laptop.viewport, { width: 900, height: 700 }, { width: 390, height: 844 }]) {
      await page.setViewportSize(size);
      await write('Sample notice', 'One.'); await page.keyboard.press('Control+s'); await page.waitForSelector('.save-state >> text=/^Saved/', { state: 'attached' });
      await page.evaluate(() => { document.querySelector('.toast-region').insertAdjacentHTML('beforeend', '<div class="toast probe"><span>The message you were writing is in Drafts</span></div>'); });
      const clear = await page.evaluate(() => { const [a, b] = ['.probe', '.send-group'].map((s) => document.querySelector(s).getBoundingClientRect()); return a.right <= b.left || a.left >= b.right || a.bottom <= b.top || a.top >= b.bottom; });
      expect(clear, `at ${size.width} px a notice covers Send`);
      await page.evaluate(() => { document.querySelector('.probe').remove(); });
      await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' }); await settle(page);
      expect(await focused(page) !== 'BODY', `at ${size.width} px discarding leaves the focus nowhere`);
    }
    await page.setViewportSize(desktop.viewport);
    // From every view, by key and by the button in the rail.
    for (const [to, selector] of [['#/calendar', '.calendar-bar'], ['#/contacts', '.split-item'], ['#/settings/general', '.section h2']]) {
      await go(page, to, selector);
      await page.click('.rail button:has-text("Write")'); await page.waitForSelector('.compose .editor-root'); await page.click('.compose button[aria-label=Discard]');
      await page.waitForSelector('.compose', { state: 'detached' }); await settle(page);
      expect(await focused(page) === 'BUTTON Write a new message', `after discarding, the focus is at ${await focused(page)}`);
      await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root'); await page.click('.compose button[aria-label=Discard]');
      await page.waitForSelector('.compose', { state: 'detached' });
    }
    await context.close();
  },

  /** 320 px, which is also a desktop at 400 %, and text set wide by the reader. */
  async narrow() {
    for (const options of [{ ...desktop, viewport: { width: 320, height: 640 } }, { ...phone, viewport: { width: 320, height: 640 } }, phone]) for (const wide of [false, true]) {
      const { context, page } = await open(options);
      if (wide) await page.addStyleTag({ content: '* { line-height: 1.5 !important; letter-spacing: .12em !important; word-spacing: .16em !important; }' });
      const fits = async (what) => {
        await settle(page);
        // A phone makes the page smaller until all of it fits.
        const grown = await page.evaluate((width) => innerWidth - width, options.viewport.width);
        expect(grown <= 0, `${options.viewport.width} px${wide ? ', wide text' : ''}, ${what}: ${grown} px too wide`);
        const over = await page.evaluate(() => [...document.querySelectorAll('main button, main a, main input, main span, .compose button, .compose input')]
          .filter((e) => e.getClientRects().length && !e.closest('.editor-toolbar, .sr-only') && (e.getBoundingClientRect().right > innerWidth + 1 || e.getBoundingClientRect().left < -1)).map((e) => e.getAttribute('aria-label') ?? (e.textContent.trim().slice(0, 30) || e.className)));
        expect(!over.length, `${options.viewport.width} px${options.hasTouch ? ' touch' : ''}${wide ? ', wide text' : ''}, ${what}: cut off: ${over.join(', ')}`);
      };
      await fits('list');
      await page.locator(`${row(1)} >> input`).check({ force: true }); await fits('selection'); await page.locator(`${row(1)} >> input`).uncheck({ force: true });
      await openRow(page, 'Sample claim'); await fits('message');
      await ask(page, 'POST', '/api/drafts', { to: [], cc: [], bcc: [], subject: 'Sample toolbar', text: 'First.' });
      await go(page, '#/mail/Drafts', '.message-list .row'); await openRow(page, 'Sample toolbar'); await fits('draft'); await tidy(page, 'Drafts');
      await go(page, '#/tasks', '.task-row'); await fits('tasks');
      await go(page, '#/mail/INBOX', '.message-list .row');
      await page.click('.compose-float'); await page.waitForSelector('.compose .editor-root'); await fits('writing');
      await page.click('.compose button[aria-label=Discard]');
      await context.close();
    }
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
    // A draft opened again and saved is another message: Back puts it aside, and shows the folder.
    const { uid } = await ask(page, 'POST', '/api/drafts', { to: [], cc: [], bcc: [], subject: 'Sample reopened', text: 'First.' });
    await go(page, '#/mail/Drafts', '.message-list .row'); await openRow(page, 'Sample reopened');
    await page.click('.reader-actions button:has-text("Edit draft")'); await page.waitForSelector('.compose');
    await page.fill('.compose textarea.compose-body, .compose label:has-text("Subject") input', 'Sample reopened again'); await page.keyboard.press('Control+s');
    await page.waitForSelector('.save-state >> text=/^Saved/', { state: 'attached' }); await settle(page, 500);
    await page.goBack(); await page.waitForSelector('.compose-bar'); await settle(page, 500);
    expect(!(await hash(page)).includes(`-${uid}`) && !(await page.isVisible('.reader-error')), `Back from a saved draft is at ${await hash(page)}`);
    await page.click('.compose-bar button[aria-label^=Close]'); await settle(page, 500);
    await go(page, '#/mail/Drafts', '.message-list .row');
    await ask(page, 'POST', '/api/folders/Drafts/messages/bulk', { action: 'delete', uids: (await ask(page, 'GET', '/api/folders/Drafts/messages?limit=100')).messages.filter((m) => /^Sample/.test(m.subject)).map((m) => m.uid) });
    await go(page, '#/mail/INBOX', '.message-list .row');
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
    await page.fill('.compose [aria-label=To]', '"Hansen, Bob" <bob@example.com>');
    await page.fill('.compose label:has-text("Subject") input', 'Sent too early');
    await page.click('.compose .editor-root'); await page.keyboard.type('Not yet.');
    await page.click('.compose button:has-text("Send")');
    await page.waitForSelector('.compose', { state: 'detached' });
    await page.click('.toast-action:has-text("Undo")'); await page.waitForSelector('.compose .editor-root');
    expect(await page.inputValue('.compose label:has-text("Subject") input') === 'Sent too early', 'Undo send brings back another message');
    expect(/Hansen, Bob.*<bob@example\.com>/.test(await page.inputValue('.compose [aria-label=To]')), `Undo send brings back ${await page.inputValue('.compose [aria-label=To]')}`);
    expect((await page.textContent('.compose .editor-root')).includes('Not yet.'), 'Undo send loses the text');
    await page.click('.compose button[aria-label=Discard]'); await settle(page);
    await undoSend('0');
    // Nothing can be changed while it is on its way: it would be in no draft and not in the message.
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com');
    await page.fill('.compose label:has-text("Subject") input', 'Sample on its way');
    await page.click('.compose .editor-root'); await page.keyboard.type('As sent.');
    const answered = await slow(page, '**/api/send');
    await page.keyboard.press('Control+Enter'); await page.waitForSelector('.compose button:has-text("Sending…")');
    await page.keyboard.type(' Typed later.');
    await page.click('.compose .editor-root', { force: true }); await page.keyboard.type(' And there.');
    const changes = await page.evaluate(() => [...document.querySelectorAll('.compose input, .compose textarea, .compose select, .compose [contenteditable=true], .compose footer button')]
      .filter((one) => !one.disabled && !one.closest('[inert]') && one.getClientRects().length).map((one) => one.getAttribute('aria-label') ?? one.textContent));
    expect(!changes.length, `while it is sent these can be used: ${changes}`);
    const text = await page.locator('.compose .editor-root').innerText();
    expect(text.includes('As sent.') && !/later|there/.test(text), `while it is sent the text becomes ${JSON.stringify(text)}`);
    await page.locator('.compose').evaluate((window) => { const data = new DataTransfer(); data.items.add(new File(['x'], 'late.txt')); window.dispatchEvent(new DragEvent('drop', { dataTransfer: data, bubbles: true, cancelable: true })); });
    await page.waitForSelector('.compose-error:has-text("nothing can be added")');
    expect(await page.locator('.compose [role=status]').allTextContents().then((all) => all.includes('Sending the message…')), 'nothing says that it is sent');
    expect(await page.evaluate(() => document.activeElement.matches('.compose')), `while it is sent the focus is at ${await focused(page)}`);
    // Nor can the window go: nobody would be told how it ended.
    for (const leave of [() => page.click('.compose button[aria-label^=Close]'), () => page.keyboard.press('Escape')]) {
      await leave(); await page.waitForSelector('.compose-error:has-text("Wait until the message has been sent")');
    }
    await page.click('.compose button[aria-label=Minimize]'); await page.click('.compose-bar button[aria-label^=Close]');
    await page.waitForSelector('.compose:visible .compose-error:has-text("Wait until the message has been sent")');
    if (process.env.SHOTS) for (const [name, width, height] of [['wide', 1440, 900], ['phone', 390, 844]]) { await page.setViewportSize({ width, height }); await settle(page, 300); await page.screenshot({ path: `${process.env.SHOTS}/sending-${name}.png` }); }
    await page.setViewportSize(desktop.viewport);
    answered(); await page.waitForSelector('.compose', { state: 'detached' });
    // When it cannot be sent, one goes on where one was.
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.click('.compose .editor-root'); await page.keyboard.type('Half');
    await page.route('**/api/send', (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy"}' })); provoked = /503/;
    await page.keyboard.press('Control+Enter'); await page.waitForSelector('.compose-error');
    await until(page, () => document.activeElement.matches('.compose .editor-root')); await page.keyboard.type(' a word');
    expect((await page.textContent('.compose .editor-root')).includes('Half a word'), `after a failure the text is ${await page.textContent('.compose .editor-root')}`);
    await page.unroute('**/api/send');
    // Whoever put it aside is told as well. Without an answer nobody knows whether it went out.
    let lose; const lost = new Promise((resolve) => { lose = resolve; });
    await page.route('**/api/send', async (route) => { await lost; await route.fulfill({ status: 502, contentType: 'text/html', body: '<html>Bad Gateway</html>' }); }); provoked = /502/;
    await page.keyboard.press('Control+Enter'); await page.waitForSelector('.compose button:has-text("Sending…")');
    await page.click('.compose button[aria-label=Minimize]'); lose();
    await page.waitForSelector('.compose:visible .compose-error:has-text("may have been sent. Look in Sent")');
    await page.unroute('**/api/send'); provoked = null;
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    // What is still being read is waited for, in the text and beside it, and goes with the message.
    await page.evaluate(() => { const read = FileReader.prototype.readAsDataURL; window.held = []; FileReader.prototype.readAsDataURL = function (file) { window.held.push(() => read.call(this, file)); }; });
    const release = () => page.evaluate(() => { for (const go of window.held.splice(0)) go(); });
    const boat = { name: 'boat.png', mimeType: 'image/png', buffer: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64') };
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample with a boat');
    await page.click('.compose .editor-root'); await page.keyboard.type('See:');
    for (const [input, there] of [['.editor-toolbar input[type=file]', '.compose .editor-root img'], ['.compose footer input[type=file]', '.compose .file-chip:has-text("boat.png")']]) {
      await page.setInputFiles(input, boat);
      for (const button of ['Send', 'Close', 'plain']) {
        await page.click(button === 'Send' ? '.compose .send-group button >> nth=0' : button === 'Close' ? '.compose button[aria-label^=Close]' : '.compose button[aria-label="Switch to plain text"]');
        await page.waitForSelector('.compose-error:has-text("Wait until the files have been attached")');
        expect(!(await page.locator(there).count()), `${button} does not wait for ${there}`);
      }
      await release(); await page.waitForSelector(there); await page.waitForSelector('.compose-error', { state: 'detached' });
    }
    const request = page.waitForRequest('**/api/send');
    await page.click('.compose .send-group button >> nth=0');
    const body = (await request).postDataJSON();
    expect(body.html.includes('<img') && body.attachments.length === 1, 'a picture or a file is left out');
    await page.waitForSelector('.compose', { state: 'detached' });
    // The link to a file that is being removed goes with no message.
    // The slow reading of before ends here.
    await page.reload(); await page.waitForSelector('.message-list .row');
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample without a link');
    await page.setInputFiles('.compose footer input[type=file]', { name: 'large.bin', mimeType: 'application/octet-stream', buffer: Buffer.alloc(40 << 20) });
    await page.click('.link-offer button:has-text("Send as link")'); await page.waitForSelector('.compose .file-chip.link');
    const removed = await slow(page, '**/api/files/*');
    await page.click('.compose button[aria-label="Remove large.bin"]');
    const without = page.waitForRequest('**/api/send');
    await page.click('.compose .send-group button >> nth=0');
    expect(!(await without).postDataJSON().html.includes('large.bin'), 'a message goes out with the link to a file that is being removed');
    removed(); await page.waitForSelector('.compose', { state: 'detached' });
    // One that is never answered holds nobody for ever: after a while one need not wait any longer.
    await ask(page, 'PUT', '/api/crypto', { storage: 'server' }); await ask(page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await page.clock.install(); await page.reload(); await page.waitForSelector('.message-list .row');
    const stop = '.compose button:has-text("Stop waiting")'; const own = '.compose .editor-root';
    const unanswered = async (path, subject, security) => {
      await page.keyboard.press('c'); await page.waitForSelector(own);
      await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', subject);
      await page.click(own); await page.keyboard.type('Half');
      if (security) await page.selectOption('.compose [aria-label="Sign or encrypt"]', security);
      const late = await slow(page, path); const asked = page.waitForRequest(path);
      await page.keyboard.press('Control+Enter'); await asked;
      expect(!(await page.isVisible(stop)), 'waiting can be ended at once');
      await page.clock.fastForward(31000); await page.waitForSelector(stop);
      return late;
    };
    const inFolder = async (folder, subject) => (await ask(page, 'GET', `/api/folders/${folder}/messages?limit=100`)).messages.filter((m) => m.subject === subject).length;
    let late = await unanswered('**/api/send', 'Sample unanswered');
    for (const [name, options] of [['wide', desktop], ['phone', phone]]) {
      await page.setViewportSize(options.viewport); await lookOver(page, false);
      const over = await page.locator('.compose').evaluate((window) => window.scrollWidth - window.clientWidth);
      expect(over <= 0, `${name}: while it takes long the window is ${over}px too narrow`);
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/unanswered-${name}.png` });
    }
    await page.setViewportSize(desktop.viewport);
    await page.click(stop); await page.waitForSelector('.compose-error:has-text("may have been sent. Look in Sent")');
    expect(!(await page.isVisible(stop)), 'one can stop waiting twice');
    await page.click(own); await page.keyboard.press('Control+End'); await page.keyboard.type(' a word');
    // It is saved by itself again, and an answer that comes after all changes nothing.
    const kept = page.waitForResponse((response) => response.url().endsWith('/api/drafts')); await page.clock.fastForward(21000); await kept;
    late(); await settle(page, 500);
    expect((await page.textContent(own)).includes('Half a word'), `after the late answer the text is ${await page.textContent(own)}`);
    expect(await inFolder('Drafts', 'Sample unanswered') === 1 && await inFolder('Sent', 'Sample unanswered') === 1, 'it is not once in Drafts and once in Sent');
    await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' });
    // Before it is signed the server has not been asked to send anything.
    const sends = []; page.on('request', (request) => { if (request.url().endsWith('/api/send')) sends.push(request); });
    late = await unanswered('**/api/compose/entity', 'Sample unsigned', 'sign');
    await page.click(stop); await page.waitForSelector('.compose-error:has-text("Nothing was sent, as you stopped waiting")');
    late(); await settle(page, 500);
    expect(!sends.length && !(await page.isVisible('.dialog')), 'it goes on after one stopped waiting');
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    await ask(page, 'DELETE', '/api/crypto/keys/OWN');
    await tidy(page, 'Sent'); await tidy(page, 'Drafts');
    await context.close();
  },

  /** A draft stays from whom it was written; from an address that is not the user's nothing is sent, and they choose. */
  async senders() {
    const { context, page } = await open(desktop);
    const all = await ask(page, 'GET', '/api/identities');
    const [usual, other] = ['alice@example.com', 'alice@north-wind.example'].map((email) => all.find((one) => one.email === email));
    const field = '.compose [aria-label=From]';
    const inFolder = async (folder, subject) => (await ask(page, 'GET', `/api/folders/${folder}/messages?limit=100`)).messages.filter((m) => m.subject === subject);
    const edit = async (subject) => {
      await go(page, '#/mail/INBOX', '.list-head h1:has-text("Inbox")'); await go(page, '#/mail/Drafts', '.list-head h1:has-text("Drafts")'); await openRow(page, subject);
      await page.click('.reader-actions button:has-text("Edit draft")'); await page.waitForSelector(field);
    };
    const saved = async () => { const done = page.waitForResponse((response) => response.url().endsWith('/api/drafts')); await page.click('.compose button:has-text("Save draft")'); await done; await page.waitForSelector('.save-state >> text=/^Saved/'); };
    const close = async () => { await page.click('.compose button[aria-label^=Close]'); await page.waitForSelector('.compose', { state: 'detached' }); };
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com'); await page.fill('.compose label:has-text("Subject") input', 'Sample sender');
    await page.selectOption(field, other.id); await close();
    await edit('Sample sender');
    expect(await page.inputValue(field) === other.id, 'a draft that is opened again is from another address');
    await page.click('.compose button:has-text("Send")'); await page.waitForSelector('.compose', { state: 'detached' });
    const [sent] = await inFolder('Sent', 'Sample sender');
    expect(sent?.from.includes(other.email), `it goes out from ${sent?.from}`);
    // From an address that the user does not have any more.
    const old = 'Old Name <old@example.com>';
    await ask(page, 'POST', '/api/drafts', { to: ['bob@example.com'], cc: [], bcc: [], subject: 'Sample stranger', text: 'Hello', draft_from: old });
    await edit('Sample stranger');
    const note = '.compose .to-note:has-text("This draft is from Old Name <old@example.com>, which is not one of your addresses. Choose who it is from")';
    await page.waitForSelector(note);
    expect(await page.locator(`${field} option:checked`).textContent() === old, 'another sender is chosen without a word');
    await page.fill('.compose textarea.compose-body', 'Hello again'); await saved();
    const [kept] = await inFolder('Drafts', 'Sample stranger');
    expect(kept.from.includes('old@example.com') && await page.isVisible(note), `saving makes the draft one from ${kept.from}`);
    await page.click('.compose button:has-text("Send")'); await page.waitForSelector('.compose-error:has-text("choose one of your addresses")');
    expect(await focused(page) === 'SELECT From', `the focus is at ${await focused(page)}`);
    expect(!(await inFolder('Sent', 'Sample stranger')).length, 'it is sent from somebody else');
    for (const [name, options] of [['wide', desktop], ['phone', phone]]) {
      await page.setViewportSize(options.viewport); await settle(page, 300); await lookOver(page, false);
      const over = await page.locator('.compose').evaluate((window) => window.scrollWidth - window.clientWidth);
      expect(over <= 0, `${name}: the window is ${over}px too narrow`);
      if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/stranger-${name}.png` });
    }
    await page.setViewportSize(desktop.viewport);
    await page.selectOption(field, usual.id); await page.waitForSelector(note, { state: 'detached' });
    expect(await page.locator(`${field} option`).count() === all.length, 'the address of before can still be chosen');
    await page.click('.compose button:has-text("Send")'); await page.waitForSelector('.compose', { state: 'detached' });
    const [chosen] = await inFolder('Sent', 'Sample stranger');
    expect(chosen?.from.includes(usual.email), `it goes out from ${chosen?.from}`);
    // Whatever else a From field can be is asked for as well, also once it was saved from here.
    const long = `${'Very long name '.repeat(20)} <${'jo.'.repeat(18)}holm@${'a-long-name.'.repeat(8)}test>`;
    for (const [n, from] of ['Alice <alice@example.com>, Jo <jo@x.test>', '"jo holm"@x.test', 'Jo <jo@[192.0.2.1]>', long, `Alice <alice@example.com>, ${long.repeat(3)}`, `${'x '.repeat(600)}<jo@x.test>`, `${'øæå'.repeat(200)} <jo@x.test>`].entries()) {
      await ask(page, 'POST', '/api/drafts', { to: ['bob@example.com'], cc: [], bcc: [], subject: `Sample odd ${n}`, text: 'Hello', draft_from: from });
      await edit(`Sample odd ${n}`);
      const shown = await page.textContent('.compose-from + .to-note');
      await page.fill('.compose textarea.compose-body', 'Hello again'); await saved(); await close();
      await edit(`Sample odd ${n}`);
      expect(await page.locator('.compose-from + .to-note').count() && await page.textContent('.compose-from + .to-note') === shown && await page.inputValue(field) === '', `once it is saved nothing asks about ${from.slice(0, 60)}`);
      expect(!from.endsWith('<jo@x.test>') || shown.includes('jo@x.test'), `the address is lost: ${shown}`);
      if (from === long) for (const [name, options] of [['wide', desktop], ['phone', phone]]) {
        await page.setViewportSize(options.viewport); await page.click('.compose .send-group button >> nth=0'); await page.waitForSelector('.compose-error'); await settle(page, 300);
        const [over, high] = await page.locator('.compose').evaluate((window) => [window.scrollWidth - window.clientWidth, window.querySelector('.to-note').getBoundingClientRect().height]);
        expect(over <= 0 && high < 130, `${name}: with a long sender the window is ${over}px too narrow, and the note ${high}px high`);
        if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/long-sender-${name}.png` });
      }
      await page.setViewportSize(desktop.viewport); await close();
    }
    await tidy(page, 'Sent'); await tidy(page, 'Drafts');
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
    // What was looked for and at is not in the history afterwards, nor for the next person.
    await go(page, '#/mail/Archive', '.list-head h1:has-text("Archive")');
    await go(page, '#/mail/INBOX', '.message-list .row');
    await page.fill('.search-field input', 'private matter'); await page.keyboard.press('Enter'); await page.waitForSelector('.list-head h1:has-text("Results")');
    await page.click('.rail a:has-text("Contacts")'); await page.click('.split-item >> nth=0'); await page.waitForSelector('.contact-details');
    expect(/^#\/contacts\/\w+$/.test(await hash(page)), `a contact is at ${await hash(page)}`);
    await page.reload(); await page.waitForSelector('.contact-details');
    const signOut = async () => { await page.click('.rail button:has-text("Account")'); await page.click('.menu button:has-text("Sign out")'); await page.waitForSelector('.login-panel'); await settle(page, 400); };
    await signOut();
    const seen = [await hash(page)];
    expect((await page.evaluate(() => JSON.stringify({ ...sessionStorage }))) === '{}', 'something is kept in the tab after signing out');
    await page.fill('input[autocomplete=username]', 'bob@example.com'); await page.fill('input[type=password]', password);
    await page.click('button[type=submit]'); await page.waitForSelector('.list-head h1:has-text("Inbox")');
    for (let i = 0; i < 6; i++) {
      await page.goBack().catch(() => undefined); await settle(page, 300);
      if (!page.url().startsWith(webmail)) break;
      seen.push(await hash(page));
      expect(!(await page.locator('body').textContent()).includes('private matter'), 'Back shows the search of the person before');
    }
    expect(seen.every((one) => one === '#/mail/INBOX'), `Back after signing out goes to ${seen.join(', ')}`);
    await context.close();
  },

  /** Nothing of a message that is to be encrypted goes to the writing suggestions. */
  async unsuggested() {
    const { context, page } = await open(desktop);
    await ask(page, 'PUT', '/api/crypto', { storage: 'server' });
    await ask(page, 'PUT', '/api/crypto/keys/OWN', { kind: 'pgp', label: 'Alice', data: alices.privateKey });
    await page.reload(); await page.waitForSelector('.message-list .row');
    let asked = 0;
    page.on('request', (request) => { if (request.url().endsWith('/api/compose/assist')) asked++; });
    const ghost = '.ghost-text:not([hidden])';
    const choose = (security) => page.selectOption('.compose [aria-label="Sign or encrypt"]', security);
    await page.keyboard.press('c'); await page.waitForSelector('.compose .editor-root');
    await page.fill('.compose [aria-label=To]', 'bob@example.com');
    for (const area of ['.compose .editor-root', '.compose textarea.compose-body']) {
      if (area.includes('textarea')) { await page.click('.compose [aria-label="Switch to plain text"]'); await page.waitForSelector(area); }
      const write = async (text) => { await page.click(area); await page.keyboard.press('Control+End'); await page.keyboard.type(text); };
      await choose('sign'); await write(' The boat is');
      await page.waitForSelector(ghost); await page.keyboard.press('Escape');
      expect(await page.isVisible('.compose [aria-label="Rewrite selection"]'), 'nothing can be rewritten');
      for (const security of ['encrypt', 'sign-encrypt']) {
        await choose(security); asked = 0;
        await write(' and the code is'); await settle(page, 1500);
        expect(!asked && !(await page.isVisible(ghost)), `with ${security} the text goes to the service (${area})`);
        expect(!(await page.isVisible('.compose [aria-label="Rewrite selection"]')), `with ${security} the text can be rewritten`);
      }
      // Chosen before the pause in typing is over.
      await choose('none'); await write(' that'); await choose('encrypt'); asked = 0; await settle(page, 1500);
      expect(!asked, 'the text goes to the service after Encrypt was chosen');
      await choose('none'); await write(' we'); await page.waitForSelector(ghost); await page.keyboard.press('Escape');
    }
    await page.click('.compose button[aria-label=Discard]'); await page.waitForSelector('.compose', { state: 'detached' });
    // Nor does the Assist menu do anything with its draft, and says why.
    for (const [security, kept] of [['sign', false], ['encrypt', true]]) {
      const subject = `Sample assist ${security}`;
      const { uid } = await ask(page, 'POST', '/api/drafts', { to: ['bob@example.com'], cc: [], bcc: [], subject, text: 'The boat leaves on 3 May 2031.', protection: { security, technology: 'pgp' } });
      for (const size of [desktop.viewport, phone.viewport]) {
        await page.setViewportSize(size);
        await go(page, '#/mail/INBOX', '.message-list .row'); await go(page, '#/mail/Drafts', '.list-head h1:has-text("Drafts")'); await openRow(page, subject);
        await page.click('.reader-actions button[aria-label=Assist]'); await page.waitForSelector('.menu-note');
        const items = page.locator('.menu [role=menuitem]');
        const [all, off] = [await items.count(), await page.locator('.menu [role=menuitem]:disabled').count()];
        expect(all >= 2 && off === (kept ? all : 0), `${off} of ${all} are off for a draft to ${security}`);
        expect((await page.textContent('.menu-note')).includes('to be encrypted, so nothing of it goes to an AI model') === kept, `a draft to ${security} has the note ${await page.textContent('.menu-note')}`);
        await lookOver(page, false);
        if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/assist-${security}-${size.width}.png` });
        await page.keyboard.press('Escape'); await page.waitForSelector('.menu-note', { state: 'detached' });
        expect(await focused(page) === 'BUTTON Assist', `closing the menu leaves the focus at ${await focused(page)}`);
      }
      await page.setViewportSize(desktop.viewport);
      if (!kept) continue;
      provoked = /status of 409/;
      const statuses = await page.evaluate(async (uid) => Promise.all(['summary', 'labels', 'extract'].map(async (action) => (await fetch(`/api/folders/Drafts/messages/${uid}/ai`, { method: 'POST', headers: { 'X-Rmail-Webmail': '1', 'Content-Type': 'application/json' }, body: JSON.stringify({ action }) })).status)), uid);
      expect(statuses.every((status) => status === 409), `the server answers ${statuses}`); await settle(page); provoked = null;
    }
    await tidy(page, 'Drafts');
    await ask(page, 'DELETE', '/api/crypto/keys/OWN');
    await ask(page, 'PUT', '/api/crypto', { storage: 'browser' });
    await context.close();
    await tidy(own.page, 'Drafts', () => true);
  },

  /** A message and its answers as one row, and all of them in the reader. */
  async conversations() {
    const tag = crypto.randomUUID().slice(0, 8);
    const subject = `Sample talk ${tag}`;
    const [one, two, three, late] = [1, 2, 3, 4].map((n) => `talk-${n}-${tag}`);
    const anna = 'Anna Berg <anna@checks.test>';
    await deliver([
      { id: one, from: anna, subject, body: 'Shall we meet on Tuesday?' },
      { from: 'A Stranger <stranger@checks.test>', subject, body: 'Not an answer to anything.' },
      { id: two, from: 'Ben Ode <ben@checks.test>', subject: `Re: ${subject}`, answers: [one], body: 'Tuesday is good.' },
      { id: three, from: 'Anna Berg <anna@elsewhere.test>', subject: `AW: ${subject}`, answers: [one, two], body: 'Please use my new address.' },
    ]);
    const { context, page } = await open(desktop);
    const rows = labelled(page, subject);
    const talk = page.locator(`.message-list .row:has(.many):has-text("${subject}")`);
    const refresh = () => page.click('button[aria-label=Refresh]');
    const many = async (when, wanted) => {
      try { await until(page, ([subject, wanted]) => [...document.querySelectorAll('.message-list .row')].some((row) => row.textContent.includes(subject) && row.querySelector('.many')?.firstChild.data === wanted), [subject, String(wanted)]); }
      catch { fail(`${when}, the row says ${await talk.locator('.many').allTextContents()} messages, not ${wanted}`); }
    };
    await refresh(); await rows.nth(grouped ? 1 : 3).waitFor();
    // Switched on in the settings, and there without a reload.
    await go(page, '#/settings/general', '.section h2');
    const choice = page.locator('[aria-label="Group messages into conversations"]');
    await choice.locator('button:has-text("Off")').click(); await settle(page);
    await go(page, '#/mail/INBOX', '.message-list .row'); await rows.nth(3).waitFor();
    expect(await rows.count() === 4 && !(await page.locator('.many').count()), 'with the setting off there are conversations');
    await rows.first().locator('.row-main').click(); await page.waitForSelector('.message-head');
    expect(await page.locator('.thread').count() === 0, 'with the setting off a conversation opens');
    await go(page, '#/settings/general', '.section h2');
    await choice.locator('button:has-text("On")').click(); await settle(page);
    // The message that was open belongs to it, but nobody has seen the others.
    const { messages: before } = await ask(page, 'GET', '/api/folders/INBOX/messages?limit=200');
    const seen = before.filter((m) => m.subject.includes(subject) && m.flags.includes('\\Seen')).length;
    expect(seen === 1, `behind the settings, ${seen} messages were read`);
    await go(page, '#/mail/INBOX', '.message-list .row'); await many('switched on', 3);
    expect(await rows.count() === 2, `the message of the stranger is not by itself: ${await rows.count()} rows`);
    expect(/^\d+ of \d+ conversations$|^\d+ conversations$/.test(await page.textContent('.list-count')), `the list counts ${await page.textContent('.list-count')}`);
    expect(/^Anna Berg.*Ben Ode/.test(await talk.locator('.from').textContent()), `the people are ${await talk.locator('.from').textContent()}`);

    await talk.locator('.row-main').click(); await page.waitForSelector('.thread'); await page.waitForSelector('.thread li:nth-child(3) .sheet');
    expect(await page.locator('.thread h1').count() === 1 && await page.locator('.thread ol > li').count() === 3, 'the conversation is not one heading and three messages');
    const tags = await page.locator('.thread .tag').allTextContents();
    expect(tags.some((text) => text.startsWith('New in this')) && tags.some((text) => text.includes('was anna@checks.test')), `about the people it says ${tags}`);
    for (const address of ['ben@checks.test', 'anna@elsewhere.test']) expect(await page.locator(`.thread:has-text("${address}")`).count() === 1, `${address} is not shown`);
    await lookOver(page);
    // Every heading is a message: the order is there for whoever hears it.
    expect(await page.locator('.thread li h2').count() === 3, 'a message has no heading');

    // Fold one, and unfold it, with the keyboard; the rest stays.
    await page.locator('.thread li').nth(2).locator('button[aria-label="Fold this message"]').focus(); await page.keyboard.press('Enter');
    await page.waitForSelector('.thread li:nth-child(3) button[aria-expanded=false]');
    expect(await page.evaluate(() => document.activeElement.closest('.thread li') === document.querySelector('.thread li:last-child')), `after folding, the focus is at ${await focused(page)}`);
    await page.keyboard.press('Enter'); await page.waitForSelector('.thread li:nth-child(3) .sheet');

    // One that comes in while it is open; what is unfolded stays so.
    await deliver([{ id: late, from: 'Ben Ode <ben@checks.test>', subject: `Re: ${subject}`, answers: [one, three], body: 'I took a note of it.' }]);
    await refresh(); await page.waitForSelector('.thread li:nth-child(4)'); await many('after a new one', 4);
    expect(await page.locator('.thread article').count() === 3 && await page.locator('.thread-line.unread').count() === 1, 'a new message changes what is unfolded');

    // The answer is to the newest that is unfolded.
    await page.click('.reader-actions .reply'); await page.waitForSelector('.compose');
    const to = await page.inputValue('.compose [aria-label=To]');
    expect(to.includes('anna@elsewhere.test'), `the answer goes to ${to}`);
    await page.keyboard.press('Escape'); await page.waitForSelector('.compose', { state: 'detached' });

    // One is moved away by itself: it stays in the conversation, with its folder.
    const { messages } = await ask(page, 'GET', `/api/folders/INBOX/messages/${/m\/\d+-(\d+)/.exec(await hash(page))[1]}/conversation`);
    expect(messages.length === 4, `the server knows ${messages.length} messages`);
    // It may just be marked as read where it was: that is done again where it is now.
    provoked = /status of 404/;
    await ask(page, 'POST', '/api/folders/INBOX/messages/bulk', { action: 'archive', uids: [messages[0].uid], uidvalidity: messages[0].uidvalidity });
    await refresh(); await page.waitForSelector('.thread .tag:has-text("Archive")');
    await settle(page); provoked = null;
    await until(page, () => !document.querySelector('.spin'));
    expect((await page.textContent('.thread-head p')).trim() === '4 messages. Archive, delete and move act on the 2 in Inbox, not on the one that has just arrived', `above it says ${await page.textContent('.thread-head p')}`);

    // Archive takes what was here when it was opened, says what is not, and Undo brings back exactly these.
    await page.focus('.reader-scroll'); await page.keyboard.press('e');
    await until(page, (subject) => document.querySelector('.toast')?.textContent.includes('2 messages. 1 that came later stays here. 1 in other folders stays there'));
    await page.click('.toast-action:has-text("Undo")'); await many('after Undo', 4);
    // What had come later is open now, and what came back belongs to it again.
    await until(page, () => document.querySelector('.thread-head p')?.textContent.trim() === '4 messages. Archive, delete and move act on the 3 in Inbox');
    const count = async (folder) => (await ask(page, 'GET', `/api/folders/${folder}/messages?limit=200`)).messages.filter((m) => m.subject.includes(subject)).length;
    expect(await count('INBOX') === 4 && await count('Archive') === 1, `after Undo ${await count('INBOX')} are in the Inbox and ${await count('Archive')} in the Archive`);

    // One message gets the star. It is taken off all, and Undo gives it back to exactly those.
    const listed = async () => (await ask(page, 'GET', '/api/folders/INBOX/messages?limit=200&conversations=1')).messages.find((m) => m.subject.includes(subject) && m.conversation.count > 1);
    await until(page, () => !document.querySelector('.spin'));
    await talk.locator('.star').click(); await talk.locator('.star.starred').waitFor();
    const { uid: newest, conversation: { uids: stars } } = await listed();
    expect(String((await listed()).conversation.flagged) === String(newest), `starred are ${(await listed()).conversation.flagged}, not ${newest}`);
    await ask(page, 'POST', '/api/folders/INBOX/messages/bulk', { action: 'flag', uids: [stars.at(-1)], uidvalidity: messages[0].uidvalidity });
    await refresh(); await until(page, () => !document.querySelector('.spin'));
    await talk.locator('.star').click(); await talk.locator('.star:not(.starred)').waitFor();
    expect(!(await listed()).conversation.flagged.length, 'a star is left');
    await page.click('.toast:has-text("Star removed: 2 messages") .toast-action'); await talk.locator('.star.starred').waitFor();
    expect(String((await listed()).conversation.flagged) === String([newest, stars.at(-1)]), `after Undo starred are ${(await listed()).conversation.flagged}`);

    // Ticked, the bar says how many messages that is, and what comes later is not among them.
    await talk.locator('.tick input').check();
    const bar = async (when) => expect(/1 selected \(3 messages\)/.test(await page.textContent('.bulk')), `${when}, the bar says ${await page.textContent('.bulk')}`);
    await bar('ticked');
    await deliver([{ from: anna, subject: `Re: ${subject}`, answers: [one, late], body: 'The last word.' }]);
    await refresh(); await many('after the last one', 5); await bar('after a new one');
    await talk.locator('.tick input').uncheck();

    // Deleting the newest shows the newest that is left, which is what the keys are for, also after a reload.
    await page.keyboard.press('Escape'); await page.waitForSelector('.thread', { state: 'detached' });
    await talk.locator('.row-main').click(); await page.waitForSelector('.thread li:nth-child(5) .sheet');
    const last = await hash(page);
    await page.locator('.thread li').nth(4).locator('button[aria-label="More for this message"]').click();
    await page.click('.menu button:has-text("Delete this message")');
    await many('after deleting one', 4);
    const present = async (when) => {
      try { await until(page, ([last, uid]) => window.location.hash !== last && window.location.hash.endsWith(`-${uid}`) && document.querySelectorAll('.thread ol > li').length === 4 && !document.querySelector('.reader').textContent.includes('The last word'), [last, newest]); }
      catch { fail(`${when}, ${await hash(page)} is open: ${(await page.textContent('.reader')).slice(0, 200)}`); }
    };
    await present('after deleting the newest');
    await page.reload(); await present('after a reload');

    // Back to one whose newest message was deleted elsewhere: what is left is open.
    await deliver([{ from: anna, subject: `Re: ${subject}`, answers: [one, late], body: 'The last word.' }]);
    await refresh(); await many('after another one', 5);
    await page.keyboard.press('Escape'); await page.waitForSelector('.thread', { state: 'detached' });
    await talk.locator('.row-main').click(); await page.waitForSelector('.thread li:nth-child(5) .sheet');
    const newer = await listed();
    await go(page, '#/calendar', '.calendar-bar');
    await ask(page, 'POST', '/api/folders/INBOX/messages/bulk', { action: 'delete', uids: [newer.uid], uidvalidity: messages[0].uidvalidity });
    await go(page, '#/mail/INBOX', '.message-list .row'); await refresh(); await many('after a deletion elsewhere', 4);
    provoked = /404/;
    await page.goBack(); await page.goBack(); await present('back again');
    await settle(page); provoked = null;

    // A long one stays in its pane, and only what was on screen is read.
    const long = `Sample tale ${tag}`;
    const parts = Array.from({ length: 12 }, (_, n) => ({ id: `tale-${n}-${tag}`, from: anna, subject: long, answers: n ? [`tale-0-${tag}`] : [], body: `Part ${n}\r\n${'Words and more words.\r\n'.repeat(40)}` }));
    await deliver(parts); await refresh();
    const tale = page.locator(`.message-list .row:has(.many):has-text("${long}")`);
    await tale.locator('.row-main').click(); await page.waitForSelector('.thread .sheet');
    await until(page, () => document.querySelectorAll('.thread li').length === 12 && document.querySelector('.reader-scroll').scrollTop > 0);
    const placed = () => page.evaluate(() => [document.documentElement.scrollTop, document.body.scrollTop, document.querySelector('.reader-actions').getBoundingClientRect().top >= 0]);
    expect(String(await placed()) === '0,0,true', `the page is pushed up: ${await placed()}`);
    await until(page, () => document.querySelectorAll('.thread li').length === 12 && !document.querySelector('.thread .part-loading'));
    await page.waitForTimeout(2000);
    const unread = async () => (await ask(page, 'GET', '/api/folders/INBOX/messages?limit=200')).messages.filter((m) => m.subject === long && !m.flags.includes('\\Seen')).length;
    const left = await unread();
    expect(left >= 9 && left < 12, `${left} of 12 are unread after the first was seen`);
    await page.evaluate(() => { const box = document.querySelector('.reader-scroll'); box.scrollTop = box.scrollHeight; });
    await page.waitForTimeout(2000);
    expect(await unread() < left && await unread() > 3, `${await unread()} are unread after the last was seen`);
    // What was seen of a signature is still said when the message is folded.
    await deliver([{ line: 'Bob Smith <bob@contoso.test>', subject: long, answers: [`tale-0-${tag}`], signed: mallory }]);
    await refresh(); const signed = page.locator('.thread li:nth-child(13)');
    await signed.locator('button[aria-expanded=false]').click(); await signed.locator('.banner.warn:has-text("The signer is not the sender")').waitFor();
    await signed.locator('button[aria-label="Fold this message"]').click(); await signed.locator('.tag.warn:has-text("Signature not confirmed")').waitFor();
    expect(String(await placed()) === '0,0,true', `at the end the page is pushed up: ${await placed()}`);
    await page.keyboard.press('Escape'); await page.waitForSelector('.thread', { state: 'detached' });

    // A search is for messages.
    await page.fill('.search-field input', tag); await page.keyboard.press('Enter');
    await page.waitForSelector('.list-head h1:has-text("Results")'); await rows.first().waitFor();
    expect(!(await page.locator('.many').count()) && await rows.count() === 4, `a search finds ${await rows.count()} rows`);
    await context.close();

    for (const theme of ['light', 'dark']) {
      const small = await open(phone, theme);
      const there = small.page.locator(`.message-list .row:has(.many):has-text("${subject}")`);
      await there.locator('.row-main').click(); await small.page.waitForSelector('.thread .sheet'); await settle(small.page);
      where = `conversations phone ${theme}`;
      await lookOver(small.page, true);
      where = 'conversations';
      await small.context.close();
    }
    await ask(own.page, 'PUT', '/api/conversations', { shown: grouped });
    await own.page.reload(); await own.page.waitForSelector('.message-list .row');
    await tidy(own.page, 'INBOX', (text) => text.includes(tag)); await tidy(own.page, 'Archive', (text) => text.includes(tag));
  },

  async offline() {
    const { context, page } = await open(desktop);
    provoked = /ERR_INTERNET_DISCONNECTED|ERR_FAILED/;
    await context.setOffline(true);
    await page.click('button[aria-label=Refresh]');
    await page.waitForSelector('.offline-bar');
    expect((await page.locator('.message-list .row').count()) > 10, 'the list is gone while offline');
    await context.setOffline(false);
    await page.waitForSelector('.offline-bar', { state: 'detached', timeout: 60000 });
    provoked = null;
    await context.close();
  },
};

/** What was seeded, or left by a run that broke off, away again. */
async function tidy(page, folder, which = () => true) {
  const { uidvalidity, messages } = await ask(page, 'GET', `/api/folders/${folder}/messages?limit=200`);
  const uids = messages.filter((m) => /^((Re|AW): )?Sample /.test(m.subject) && which(m.subject)).map((m) => m.uid);
  if (uids.length) await ask(page, 'POST', `/api/folders/${folder}/messages/bulk`, { action: 'delete', uids, uidvalidity });
}
async function withMore(check) {
  const theirs = (subject) => more.some((one) => one.subject === subject);
  await deliver(more);
  await own.page.click('button[aria-label=Refresh]'); await labelled(own.page, more.at(-1).subject).waitFor();
  try { await check(); } finally { await tidy(own.page, 'INBOX', theirs); }
}
where = 'preparing';
const own = await open(desktop);
await ask(own.page, 'PUT', '/api/conversations', { shown: grouped });
for (const folder of ['INBOX', 'Drafts', 'Archive', 'Junk']) await tidy(own.page, folder);
// A connection takes only so many commands.
for (let at = 0; at < seeded.length; at += 20) await deliver(seeded.slice(at, at + 20));
await own.page.click('button[aria-label=Refresh]');
await labelled(own.page, 'Sample long').waitFor();

for (const [name, check] of Object.entries(checks)) {
  if (only.length && !only.includes(name)) continue;
  const before = failures.length;
  where = name;
  try { await (['beside', 'rich', 'around'].includes(name) ? withMore(check) : check()); } catch (error) { fail(error.message.split('\n').slice(0, 3).join(' ')); }
  console.log(`${name}: ${failures.length === before ? 'good' : `${failures.length - before} problems`}`);
}
where = 'tidying';
await ask(own.page, 'PUT', '/api/conversations', { shown: true });
for (const folder of ['INBOX', 'Drafts', 'Archive', 'Junk']) await tidy(own.page, folder);
await browser.close();
if (failures.length) process.exit(1);
