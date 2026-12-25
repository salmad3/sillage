'use strict';

// Drive "Is something slow?" with fictional answers in both desktop hosts. Set
// SILLAGE_SHOTS to a folder to keep a picture of each result.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

const shots = process.env.SILLAGE_SHOTS;
const PARCEL = 'name:parcel cloud';
const TITLES = {
  clear: 'Nothing is slow right now', beyond: 'The way to Parcel Cloud is clear', them: 'The delay is at Parcel Cloud',
  some: 'Only Forge Hosting is slow', provider: 'The delay is at Maple Cable', past: 'The delay is beyond your router',
  home: 'The delay is at home', app: 'Rook Sync is filling your connection', either: 'The delay is on your side',
  silent: 'The delay is on your side', unseen: 'Parcel Cloud can’t be checked', unsure: 'Parcel Cloud is slow',
  offline: 'The internet doesn’t answer', blocked: 'This network blocks the check', busy: 'Nothing is slow right now',
  failed: 'The check could not run', patchy: 'The delay is on your side', half: 'Parcel Cloud, Lattice CDN, and Pages Edge are slow',
  pair: 'The delay is at Parcel Cloud', hidden: 'Parcel Cloud can’t be checked', new: 'Nothing is slow right now', short: 'Rook Sync may be filling your connection',
  gone: 'This Mac is offline',
};
const TEXT = {
  home: /5 of 6 companies behind it[\s\S]*restart it/, provider: /first router of Maple Cable doesn’t, and neither do 5 of 6 companies behind it\.\s+Restart your modem/,
  past: /first router of Maple Cable is quick too/, app: /sending 1\.68 MiB\/s, about 88% of the fastest rate on record\. Meanwhile, 5 of 6 companies answered late[\s\S]*Pause it/, busy: /nothing else has to wait/,
  either: /A VPN is on/, silent: /Your router ignores test messages/, offline: /Your router does/, failed: /could not be sent/, clear: /answered as usual/, new: /answered quickly/,
  patchy: /answered only some test messages/, pair: /Most other companies answer as usual, but Forge Hosting is slow too/, hidden: /but Forge Hosting is slow too/,
  short: /MiB\/s\. Meanwhile/, half: /doesn’t point to one place/,
};

function bridge({ f, windows }) {
  window.test = { check: f.check, state: 'idle', asked: [], copied: [], invalid: [], fail: false };
  let deliver;
  function check(m) {
    window.test.asked.push(m);
    if (m.start) window.test.state = 'routes';
    if (m.stop) window.test.state = 'idle';
    const page = f.check[window.test.state];
    return { ...page, choices: m.choices || m.start ? f.check.choices : null };
  }
  function postMessage(m) {
    let data;
    if (m.action === 'snapshot') data = { ...f.snapshot, appearance: 'system' };
    else if (m.action === 'icons') data = {};
    else if (m.action === 'map') data = { ...f.map.traced, connections: null };
    else if (m.action === 'check') data = check(m);
    else if (m.action === 'copy') data = window.test.copied.push(m.text);
    if (!data) window.test.invalid.push(m);
    const reply = data && !(window.test.fail && m.action === 'check') ? { ok: true, data: structuredClone(data) } : { ok: false, error: 'Resume monitoring to run the check.' };
    queueMicrotask(() => deliver({ id: m.id, ...reply }));
  }
  if (windows) {
    window.chrome ||= {};
    window.chrome.webview = { postMessage, addEventListener: (_, fn) => (deliver = (packet) => fn({ data: { packet } })) };
  } else {
    window.webkit = { messageHandlers: { bridge: { postMessage } } };
    deliver = (packet) => window.receive(packet);
  }
}

async function exercise(browser, f, { windows, width, height, colorScheme }) {
  const page = await browser.newPage({ viewport: { width, height }, colorScheme, timezoneId: 'UTC', offline: true, serviceWorkers: 'block' });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('request', (r) => errors.push(r.url()));
  page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date(f.snapshot.now * 1000));
  await page.evaluate(bridge, { f, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();

  const shot = async (name) => {
    if (shots) await page.screenshot({ path: path.join(shots, `check-${name}-${width}-${colorScheme}.png`) });
    assert.doesNotMatch(await page.locator('#content').innerHTML(), /undefined|NaN|Infinity|\[object/);
    const wide = await page.locator('#content, .ck, .mpHead, .ckRows li, .ckTime, .ckRows em').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.className || n.textContent));
    assert.deepEqual(wide, [], name);
  };
  const title = () => page.locator('.ck h1').innerText();
  const show = async (state) => {
    await page.evaluate((s) => ((test.state = s), fetchCheck()), state);
  };
  const messages = () => page.evaluate(() => test.asked.filter((m) => m.start).map((m) => m.company));
  const focused = () => page.evaluate(() => document.activeElement.dataset.act);

  // Opening the page sends nothing. It says what the check will do.
  await page.locator('#pages [data-val="map"]').click();
  await page.locator('.mpTools [data-act="checkOpen"]').click();
  await page.locator('.ckForm').waitFor();
  assert.equal(await title(), 'Is something slow?');
  assert.match(await page.locator('.ckForm').innerText(), /sends small test messages to up to six companies that your apps already use/);
  assert.deepEqual(await messages(), []);
  assert.equal(await page.locator('.ckChoices [aria-pressed="true"]').innerText(), 'Everything');
  await page.getByRole('button', { name: 'Parcel Cloud' }).click();
  assert.equal(await page.locator('.ckChoices [aria-pressed="true"]').innerText(), 'Parcel Cloud');
  await shot('idle');

  // Answers appear as they arrive.
  await page.getByRole('button', { name: 'Start the check' }).click();
  await page.getByRole('heading', { name: 'Checking your connection…' }).waitFor();
  assert.deepEqual(await messages(), [PARCEL]);
  assert.equal(await focused(), 'checkStop');
  await show('answers');
  await page.locator('.ckRows').waitFor();
  assert.deepEqual(await page.locator('.ckGroup').allInnerTexts(), ['Home', 'Provider', 'Companies', '', '', '', '', '']);
  await shot('answers');
  await page.locator('[data-act="checkStop"]').click();
  await page.locator('.ckForm').waitFor();
  assert.equal(await page.evaluate(() => test.asked.at(-1).stop), true);

  // Every result has a plain title, its reasons and its answers.
  for (const [state, expected] of Object.entries(TITLES)) {
    await show(state);
    await page.waitForFunction((t) => document.querySelector('.ck h1')?.textContent === t, windows ? expected.replace('This Mac', 'This PC') : expected);
    assert.match(await page.locator('.ck .mpHead').innerText(), TEXT[state] || /./, state);
    await shot(state);
  }
  assert.match(await page.locator('.ckSay[role="status"]').textContent(), /^This (PC|Mac) is offline\. /);
  await show('home');
  await page.locator('.blamed').waitFor();
  assert.equal(await page.locator('.blamed .ckGroup').innerText(), 'Home');
  assert.match(await page.locator('.ckRows li').first().getAttribute('aria-label'), /^Your router, Slow, \d+ ms$/);
  assert.match(await page.locator('.ckRows li').nth(2).getAttribute('aria-label'), /^Parcel Cloud, Slow, \d+ ms, usually 31 ms, 2 of 24 lost$/);

  await page.locator('[data-act="checkCopy"]').click();
  await page.waitForFunction(() => test.copied.length);
  const copied = await page.evaluate(() => test.copied[0]);
  assert.match(copied, /^The delay is at home\. Your router answers late[\s\S]*\nYour router: \d+ ms, slow\nMaple Cable: \d+ ms, slow\nParcel Cloud: \d+ ms \(usually 31 ms, 2 of 24 lost\), slow/);

  // "Check again" repeats the same question. A refusal returns to the form with its reason.
  await page.locator('[data-act="checkAgain"]').click();
  await page.waitForFunction(() => test.asked.filter((m) => m.start).length === 2);
  assert.deepEqual(await messages(), [PARCEL, PARCEL]);
  await page.evaluate(() => ((test.fail = true), checkAction('checkStart', '')));
  await page.getByRole('alert').getByText('Resume monitoring to run the check.').waitFor();
  assert.equal(await page.locator('.ckForm').count(), 1);
  // A first request that fails can be repeated.
  await page.evaluate(() => ((checkChoices = null), checkAction('checkOpen', '')));
  await page.getByRole('button', { name: 'Try again' }).waitFor();
  await page.evaluate(() => ((test.fail = false), (test.state = 'home')));
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.locator('.ckChoices').waitFor();

  // The map returns as it was. A company on it opens the check with that company chosen.
  await page.locator('[data-act="checkClose"]').click();
  await page.locator('.mpMap').waitFor();
  await page.locator('.mpRow[title="Forge Hosting"]').click();
  await page.locator('.mpDetail [data-act="checkOpen"]').click();
  await page.locator('.ckForm').waitFor(); // An earlier result does not answer a new question.
  assert.equal(await page.locator('.ckChoices [aria-pressed="true"]').innerText(), 'Forge Hosting');
  await page.locator('#pages [data-val="map"]').click();
  await page.locator('.mpMap').waitFor();

  // Names come from other computers, so they stay plain text.
  await page.evaluate(() => {
    const swap = (value) => JSON.parse(JSON.stringify(value).replaceAll('Parcel Cloud', '<img src=x onerror=alert(1)>' + 'LongName'.repeat(12)));
    test.check.long = swap(test.check.them);
    test.check.choices = swap(test.check.choices);
    checkAction('checkOpen', 'name:parcel cloud');
  });
  await page.locator('.ckForm').waitFor();
  await shot('longform');
  await show('long');
  await page.locator('.ckRows').waitFor();
  assert.equal(await page.locator('#content img').count(), 0);
  await shot('long');
  assert.deepEqual(await page.evaluate(() => test.invalid), []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const f = dashboardInput();
  const browser = await chromium.launch({ executablePath: process.env.MACSCOPE_CHROMIUM || process.env.CHROME_PATH || chromium.executablePath() });
  try {
    await Promise.all([
      { windows: false, width: 1440, height: 900, colorScheme: 'light' },
      { windows: false, width: 880, height: 600, colorScheme: 'dark' },
      { windows: true, width: 960, height: 620, colorScheme: 'light' },
      { windows: true, width: 1920, height: 1080, colorScheme: 'dark' },
    ].map((size) => exercise(browser, f, size)));
    console.log('The check explains every result in both desktop hosts.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
