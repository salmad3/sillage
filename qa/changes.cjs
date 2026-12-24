'use strict';

// Replay two weeks from the real record in both desktop hosts. Set
// SILLAGE_SHOTS to a folder to keep a picture of each state.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

const shots = process.env.SILLAGE_SHOTS;

function bridge({ f, windows }) {
  const changes = structuredClone(f.changes);
  window.test = { changes, asked: [], invalid: [], reply: null };
  let deliver;
  function postMessage(m) {
    let data;
    if (m.action === 'snapshot') data = f.snapshot;
    else if (m.action === 'icons') data = {};
    else if (m.action === 'history') data = { rows: [], total: 0, offset: 0 };
    else if (m.action === 'changes') {
      window.test.asked.push(m.day ?? null);
      data = window.test.reply ?? changes.days[m.day || changes.today];
    }
    if (!data) window.test.invalid.push(m);
    const reply = data && !data.fail ? { ok: true, data: structuredClone(data) } : { ok: false, error: 'The record could not be read.' };
    queueMicrotask(() => deliver({ id: m.id, ...reply }));
  }
  if (windows) {
    window.chrome ||= {};
    window.chrome.webview = {
      postMessage,
      addEventListener: (_, fn) => (deliver = (packet) => fn({ data: { packet } })),
    };
  } else {
    window.webkit = { messageHandlers: { bridge: { postMessage } } };
    deliver = (packet) => window.receive(packet);
  }
}

async function exercise(browser, f, { windows, width, height, colorScheme }) {
  const page = await browser.newPage({
    viewport: { width, height }, colorScheme, timezoneId: 'UTC', offline: true, serviceWorkers: 'block',
  });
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
    if (shots) await page.screenshot({ path: path.join(shots, `${name}-${width}-${colorScheme}.png`) });
    assert.doesNotMatch(await page.locator('#content').innerText(), /undefined|NaN|Infinity|\[object/);
    const wide = await page.locator('#content, .ch, .chRow, .chWhat, .chSide, .chRest > div').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.id || n.className));
    assert.deepEqual(wide, []);
  };
  const title = () => page.locator('.chHead h1').innerText();
  const row = (app) => page.locator('.chRow').filter({ has: page.getByRole('heading', { name: app, exact: true }) });
  const show = (reply) => page.evaluate((r) => ((test.reply = r), fetchChanges(true)), reply);

  // Changes sits beside Monitor. Every number key still opens the same page.
  assert.deepEqual((await page.locator('#pages button').allInnerTexts()).slice(0, 4), ['Monitor', 'Changes', 'Map', 'Investigate']);
  await page.locator('#pages [data-val="changes"]').click();
  await page.locator('.chRow').first().waitFor();
  assert.equal(await page.locator('#pages [aria-current="page"]').innerText(), 'Changes');
  assert.equal(await page.locator('#pages [data-val="changes"]').getAttribute('title'), 'Changes');
  assert.match(await page.locator('#pages [data-val="runs"]').getAttribute('title'), /0\)$/);
  const edge = await page.locator('#toggle').boundingBox();
  assert.ok(edge.x + edge.width <= width, 'The pause button stays inside the window');

  assert.equal(await title(), '3 apps did something new today');
  assert.match(await page.locator('.chHead p').innerText(), /^Watched for 5 h 23 min\. Compared with the record since November 27\.$/);
  assert.deepEqual(await page.locator('.chWhat > h2').allInnerTexts(), ['Prism Roll', 'Rook Sync', 'Hollow Paint']);
  assert.deepEqual(await page.locator('.chWhat h3').allInnerTexts(),
    ['Contacted 2 new companies after an update', 'Sent much more than usual', 'Seen online for the first time']);
  assert.match(await row('Prism Roll').innerText(), /Updated from 4\.1 to 4\.2[\s\S]*Meridian Audience Network[\s\S]*39\.9 MiB/);
  assert.match(await row('Rook Sync').innerText(), /Sent 183 MiB in all\. About [\d.]+ MiB is typical for a day\./);
  assert.match(await row('Rook Sync').locator('.chStrip').getAttribute('aria-label'), /^Used on 13 of the last 14 days, sending at most 183 MiB/);
  const bars = await row('Rook Sync').locator('.chStrip i').evaluateAll((nodes) => nodes.map((n) => n.getBoundingClientRect().height));
  assert.ok(bars.at(-1) > 3 * Math.max(...bars.slice(0, -1)), 'A bar is as tall as the amount sent');
  const rest = await page.locator('.chRest').innerText();
  assert.match(rest, /Updated, nothing new[\s\S]*Cedar Edit 2\.9\.1 → 2\.10[\s\S]*New in macOS services[\s\S]*weathersyncd · Pages Edge[\s\S]*New companies most days[\s\S]*Loam Browser[\s\S]*Quill Notes · 2 earlier days/);
  // Marks line up with the day above them.
  const centers = (selector) => page.locator(selector).evaluateAll((nodes) =>
    nodes.map((n) => { const b = n.getBoundingClientRect(); return b.x + b.width / 2; }));
  const [days, marks] = [await centers('.chDays button'), await centers('.chRow:nth-of-type(1) .chStrip i')];
  assert.equal(marks.length, 14);
  days.forEach((x, i) => assert.ok(Math.abs(x - marks[i]) < 1.5, 'The bars line up with their days'));
  await shot('changes');

  // A list expands from the keyboard, and the refresh keeps it open.
  const more = page.locator('.chRest button');
  await more.focus();
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => changeLists.size === 1);
  assert.equal(await more.innerText(), 'Show fewer');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.act), 'changeList');
  await page.evaluate(() => fetchChanges(true));
  assert.match(await page.locator('.chRest').innerText(), /Trellis Chat/);

  // An earlier day shows whether the contact came back.
  const day = page.locator('.chDays button').nth(8);
  assert.equal(await day.getAttribute('aria-label'), 'Saturday, December 5. 1 app did something new');
  await day.focus();
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => changeData.day !== changeData.today);
  assert.equal(await title(), '1 app did something new on December 5');
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute('aria-pressed')), 'true');
  assert.equal(await page.locator('.chWhat h3').innerText(), 'First recorded contact with a device on your network');
  assert.equal(await page.locator('.chStrip .again').count(), 2);
  await shot('changes-earlier');
  // The detailed history is shorter than this record.
  await page.locator('.chDays button').nth(4).click();
  await page.waitForFunction(() => changeData.today - changeData.day === 9);
  assert.equal(await page.locator('.chSide button').count(), 0);
  await page.locator('.chDays button').nth(6).click();
  await page.waitForFunction(() => changeData.today - changeData.day === 7);
  assert.equal(await title(), 'No record for December 3');
  assert.match(await page.locator('.chHead p').innerText(), /^Sillage was not running\./);
  await shot('changes-off');
  await page.locator('.chDays button').nth(9).click();
  await page.waitForFunction(() => changeData.today - changeData.day === 4);
  assert.equal(await title(), 'Nothing new on December 6');

  // The first day, a short history, a failure and hostile names.
  await page.locator('.chDays button').last().click();
  await page.waitForFunction(() => changeData.day === changeData.today);
  assert.deepEqual(await page.evaluate(() => test.asked.slice(-1)), [null]);
  await show(f.changes.first);
  assert.equal(await title(), 'Learning what’s normal');
  assert.match(await page.locator('.chHead p').innerText(), /^Watched for 42 min\. Changes appear once an app has been used on 3 earlier days, each watched for half an hour or more\.$/);
  assert.match(await page.locator('.chDays button').last().getAttribute('aria-label'), /Still learning$/);
  await shot('changes-first');
  await show({ ...f.changes.first, kept: false });
  assert.match(await page.locator('.chEmpty').innerText(), /Changes need seven days of history/);
  await shot('changes-short');
  await show({ fail: true });
  assert.match(await page.locator('#content').innerText(), /The record could not be read\./);
  const today = f.changes.days[f.changes.today];
  // The same reply after a failure still removes the error.
  await page.evaluate(() => (test.reply = null));
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.locator('.chRow').first().waitFor();
  await page.evaluate(() => (test.reply = { fail: true }));
  await page.evaluate(() => fetchChanges(true));
  await page.evaluate(() => { test.reply = null; changeRead = 0; return fetchChanges(); });
  assert.equal(await page.locator('.chRow').count(), 3);
  // A monitored day without any app is not a day of learning.
  await show({ ...today, changed: [], system: [], usual: [], roaming: [], learning: [] });
  assert.equal(await title(), 'Nothing new today');
  // A new system service alone is not news about an app.
  await show({ ...today, changed: [], usual: [], roaming: [] });
  assert.equal(await title(), 'Nothing new today');
  // Saved sessions show who was contacted and never how much moved.
  const [prism] = today.changed;
  await show({ ...today, changed: [{ ...prism, order: 'before', places: prism.places.slice(0, 1).map((p) => ({ ...p, rx: null, tx: null })),
    strip: prism.strip.map((mark) => ({ ...mark, tx: null })) }] });
  assert.equal(await page.locator('.chWhat h3').innerText(), 'First recorded contact with Meridian Audience Network');
  assert.match(await page.locator('.chUpdate').innerText(), /The new contact came first\.$/);
  assert.deepEqual(await page.locator('.chPlaces td').allInnerTexts(), ['10:30', '—', '—']);
  assert.equal(await page.locator('.chSide p').innerText(), 'Days with network use');
  await shot('changes-saved');
  await show({ fail: true });
  const name = '<img src=x onerror=alert(1)>' + 'LongName'.repeat(12);
  await page.evaluate((r) => (test.reply = r), {
    ...today, usual: [{ ...today.usual[0], app: name }],
    changed: [{ ...today.changed[0], app: name, more: 4, order: 'mixed', update: { ...today.changed[0].update, after: name },
      places: today.changed[0].places.map((place, i) => ({ ...place, name, afterUpdate: !i })) }],
  });
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.locator('.chRow').waitFor();
  assert.equal(await page.locator('#content img').count(), 0);
  assert.equal(await page.locator('.chWhat h3').innerText(), 'Contacted 6 new companies');
  assert.equal(await page.locator('.chPlaces small').count(), 1);
  await shot('changes-long');

  // The evidence is one click away, and the page starts from today again.
  await show(null);
  await row('Prism Roll').getByRole('button', { name: 'Connections of Prism Roll' }).click();
  // Windows can store a marked copy of the name, so it searches for the name instead.
  assert.deepEqual(await page.evaluate(() => [view, filterApp, q]), ['history', ...(windows ? ['', 'Prism Roll'] : ['Prism Roll', ''])]);
  assert.deepEqual(await page.evaluate(() => test.invalid), []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const f = dashboardInput();
  const browser = await chromium.launch({
    executablePath: process.env.MACSCOPE_CHROMIUM || process.env.CHROME_PATH || chromium.executablePath(),
  });
  try {
    await Promise.all([
      { windows: false, width: 1360, height: 900, colorScheme: 'light' },
      { windows: true, width: 960, height: 620, colorScheme: 'dark' },
      { windows: false, width: 880, height: 600, colorScheme: 'light' },
    ].map((host) => exercise(browser, f, host)));
  } finally {
    await browser.close();
  }
  console.log('Changes page passed in both hosts');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
