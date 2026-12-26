'use strict';

// Drive Provider history with a fictional record in both desktop hosts. Set
// SILLAGE_SHOTS to a folder to keep a picture of each state.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

const shots = process.env.SILLAGE_SHOTS;
const TITLES = {
  started: 'Recording has started', history: 'Your internet went down 3 times in the last 14 days', young: 'No trouble so far',
  calm: 'No trouble beyond your router in the last 14 days', slow: 'Your internet was slow twice in the last 14 days', now: 'Your internet is down',
  both: 'Your internet went down 3 times in the last 14 days', stopped: 'Your internet went down 3 times in the last 14 days',
  tunnel: 'Your internet went down 3 times in the last 14 days', unknown: 'Your internet went down once in the last 14 days', unclear: 'Your internet went down twice in the last 14 days',
};
const TEXT = {
  started: /Finding your router and provider/, history: /44 min without internet and 5 h 37 min slow beyond your router, out of \d+ days[\s\S]*It all came between 19:00 and 23:00\. 1 more may have begun at home\./, young: /Watched for \d+ h/,
  now: /9 min so far/, stopped: /Not recording/, tunnel: /On hold while a VPN is on/, unclear: /15 min without internet, out of[\s\S]*may have begun at home/, unknown: /Your router answered\. Nothing beyond it did\./, calm: /Rook Sync was filling the connection/,
};

function bridge({ f, windows }) {
  window.test = { pages: f.provider, state: 'new', asked: [], copied: [], invalid: [], fail: false };
  let deliver;
  function history(m) {
    window.test.asked.push(m);
    if ('enabled' in m) window.test.state = m.enabled ? (window.test.state === 'stopped' ? 'history' : 'started') : 'stopped';
    if (m.days === 90) return f.provider.long;
    return m.provider?.includes('birch') ? f.provider.birch : window.test.pages[window.test.state];
  }
  function postMessage(m) {
    let data;
    if (m.action === 'snapshot') data = { ...f.snapshot, appearance: 'system' };
    else if (m.action === 'icons') data = {};
    else if (m.action === 'map') data = { ...f.map.traced, connections: null };
    else if (m.action === 'provider') data = history(m);
    else if (m.action === 'copy') data = window.test.copied.push(m.text);
    if (!data && m.action !== 'rules') window.test.invalid.push(m); // Settings asks for the alert rules.
    const reply = data && !(window.test.fail && m.action === 'provider') ? { ok: true, data: structuredClone(data) } : { ok: false, error: 'The record is busy.' };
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
    if (shots) await page.screenshot({ path: path.join(shots, `provider-${name}-${width}-${colorScheme}.png`) });
    assert.doesNotMatch(await page.locator('#content').innerHTML(), /undefined|NaN|Infinity|\[object|Invalid/);
    const wide = await page.locator('#content, .pv, .pv .mpHead, .mpHead, .mpTools, .pvDay, .pvList, .pvFoot').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.className || n.id));
    assert.deepEqual(wide, [], name);
    // Older styles use short class names. None may cut the text or squeeze the rows.
    const cut = await page.locator('.pvList td, .pvList tbody th, .pvDay > span').evaluateAll((nodes) => nodes.filter((n) => getComputedStyle(n).textOverflow === 'ellipsis' || n.scrollHeight > n.clientHeight + 3).map((n) => n.textContent));
    assert.deepEqual(name === 'long' ? [] : cut, [], name);
  };
  const title = () => page.locator('.pv h1').innerText();
  const show = (state) => page.evaluate((s) => ((test.state = s), fetchProvider(true)), state);
  const turned = () => page.evaluate(() => test.asked.filter((m) => 'enabled' in m).map((m) => m.enabled));

  // Opening the page starts nothing. It says what will be sent.
  await page.locator('#pages [data-val="map"]').click();
  await page.locator('.mpMap').waitFor();
  await shot('map');
  await page.locator('.mpTools [data-act="pvOpen"]').click();
  await page.getByRole('heading', { name: 'How steady is your internet?' }).waitFor();
  assert.match(await page.locator('.ckForm').innerText(), /small test messages to your router, your provider and a few companies your apps already use[\s\S]*never sites or addresses/);
  assert.deepEqual(await turned(), []);
  await shot('new');
  await page.getByRole('button', { name: 'Start recording' }).click();
  await page.getByRole('heading', { name: 'Recording has started' }).waitFor();
  assert.deepEqual(await turned(), [true]);
  assert.equal(await page.evaluate(() => document.activeElement.dataset.act), 'pvOff');

  for (const [state, expected] of Object.entries(TITLES)) {
    await show(state);
    await page.waitForFunction((t) => document.querySelector('.pv h1')?.textContent === t, expected);
    assert.match(await page.locator('.pv').innerText(), TEXT[state] || /./, state);
    await shot(state);
  }

  // Every day has a row, and every spell a mark and a line in the list.
  await show('history');
  await page.locator('.pvList').waitFor();
  assert.equal(await page.locator('.pvDay').count(), 14);
  assert.deepEqual([await page.locator('.pvDay .pvDown').count(), await page.locator('.pvDay .pvSlow').count(), await page.locator('.pvDay .pvOther').count()], [3, 4, 4]);
  assert.equal(await page.locator('.pvDay').nth(1).locator('> span').last().innerText(), '27 min down');
  const [track, mark] = await page.locator('.pvDay').nth(1).evaluate((n) => [n.children[1], n.querySelector('.pvDown')].map((x) => x.getBoundingClientRect().toJSON()));
  assert.ok(Math.abs((mark.left - track.left) / track.width - (20 * 60 + 14) / 1440) < 0.002);
  assert.match(await page.locator('.pvGrid').getAttribute('aria-label'), /^One row for each day\. Your internet went down 3 times/);
  assert.equal(await page.locator('.pvList tbody tr').count(), 6);
  assert.match(await page.locator('.pvList tbody tr').first().innerText(), /^Dec 9, 20:14 to 20:41\s+Down\s+27 min\s+Your router answered\. The first router of Maple Cable didn’t, and nothing beyond it did\.$/);
  await page.getByRole('button', { name: 'Show all 11' }).click();
  assert.equal(await page.locator('.pvList tbody tr').count(), 11);
  await page.locator('.pvFoot').scrollIntoViewIfNeeded();
  await shot('all');

  // The copy is for the provider, so trouble at home stays out.
  await page.locator('[data-act="pvCopy"]').click();
  await page.waitForFunction(() => test.copied.length);
  const copied = await page.evaluate(() => test.copied[0]);
  assert.match(copied, /^Internet connection record: Maple Cable\nNov 27 to Dec 10, 2026, watched for [\s\S]*\nDown 3 times, 44 min in all\. Slow 4 times/);
  assert.match(copied, /\nDec 9, 20:14 to 20:41 UTC: down for 27 min\. My router answered\. Your first router didn’t, and nothing beyond it did\.$/);
  assert.doesNotMatch(copied, /Rook Sync|so this began at home/);
  assert.equal(copied.split('\n').length, 5 + 7);

  await page.getByRole('button', { name: '90 days' }).click();
  await page.locator('.pvGrid.pvDense').waitFor();
  assert.equal(await page.locator('.pvDay').count(), 80);
  await shot('long');
  await page.getByRole('button', { name: '14 days' }).click();
  await show('both');
  await page.getByRole('button', { name: 'Birch Mobile' }).click();
  await page.locator('.pvChoices [aria-pressed="true"]').getByText('Birch Mobile').waitFor();
  assert.equal(await title(), 'No trouble so far');
  await page.getByRole('button', { name: 'Maple Cable' }).click();

  // Stopping keeps the record. A failure leaves the page as it was.
  await show('history');
  await page.getByRole('button', { name: 'Stop recording' }).click();
  await page.getByText('Not recording').waitFor();
  assert.deepEqual(await turned(), [true, false]);
  assert.equal(await page.locator('.pvList').count(), 1);
  await page.evaluate(() => ((test.fail = true), fetchProvider(true)));
  await page.getByRole('alert').getByText('The record is busy.').waitFor();
  assert.equal(await page.locator('.pvList').count(), 1);
  await page.locator('[data-act="pvClose"]').click();
  await page.locator('.mpMap').waitFor();
  await page.locator('.mpTools [data-act="pvOpen"]').click();
  await page.getByRole('button', { name: 'Try again' }).waitFor();
  await page.evaluate(() => ((test.fail = false), (test.state = 'short')));
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.getByRole('heading', { name: 'Provider history needs seven days of history' }).waitFor();
  await shot('short');
  await page.evaluate(() => {
    test.pages.short.enabled = true;
    return fetchProvider(true);
  });
  assert.match(await page.locator('.pv').innerText(), /resume.*seven days/i);
  await page.getByRole('button', { name: 'Stop recording' }).click();
  await page.getByText('Not recording').waitFor();
  assert.deepEqual(await turned(), [true, false, false]);
  await show('short');
  await page.getByRole('button', { name: 'Open Settings' }).click();
  await page.locator('#content [data-act="pvOpen"]').click();
  await page.locator('.pv').waitFor();

  // Names come from other computers, so they stay plain text.
  await page.evaluate(() => {
    const swap = (value) => JSON.parse(JSON.stringify(value).replaceAll('Maple Cable Inc.', '<img src=x onerror=alert(1)>' + 'LongName'.repeat(12)));
    test.pages.odd = swap(test.pages.both);
    test.state = 'odd';
    return fetchProvider(true);
  });
  await page.locator('.pvList').waitFor();
  assert.equal(await page.locator('#content img').count(), 0);
  await shot('odd');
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
    console.log('Provider history reads every state in both desktop hosts.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
