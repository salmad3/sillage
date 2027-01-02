'use strict';

// Replay records from the real run store in both desktop hosts. Set
// SILLAGE_SHOTS to a folder to keep a picture of each state.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

const shots = process.env.SILLAGE_SHOTS;
const LATEST = '20261210-100005-000005';

function bridge({ f, windows }) {
  const saved = structuredClone(f.runs);
  window.test = { saved, copied: [], removed: [], invalid: [] };
  let deliver;
  function postMessage(m) {
    let data;
    if (m.action === 'snapshot') data = f.snapshot;
    else if (m.action === 'rules') data = f.rules;
    else if (m.action === 'clear') {
      saved.listing.runs = [];
      data = Object.assign(f.snapshot, { live: false, sample: null, apps: [], series: [] });
    }
    else if (m.action === 'icons') data = {};
    else if (m.action === 'runs') data = saved.listing;
    else if (m.action === 'run') data = saved.details[m.run + m.against];
    else if (m.action === 'copy') data = window.test.copied.push(m.text) > 0;
    else if (m.action === 'removeRun') {
      window.test.removed.push(m.run);
      saved.listing.runs = saved.listing.runs.filter((run) => run.id !== m.run);
      data = saved.listing;
    }
    if (!data) window.test.invalid.push(m);
    const reply = data ? { ok: true, data: structuredClone(data) } : { ok: false, error: 'That run is no longer saved.' };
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
  page.on('dialog', (dialog) => dialog.accept());
  page.setDefaultTimeout(5000);
  // A wall-clock poll can recover the list before Playwright clicks Try again.
  // Advance the real refresh timer explicitly, independent of runner speed.
  await page.clock.install({ time: new Date((f.snapshot.now - 60) * 1000) });
  await page.clock.pauseAt(new Date(f.snapshot.now * 1000));
  await page.evaluate(bridge, { f, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();
  const shot = async (name) => {
    if (shots) await page.screenshot({ path: path.join(shots, `${name}-${width}-${colorScheme}.png`) });
    const text = await page.locator('#content').innerText();
    assert.doesNotMatch(text, /undefined|NaN|Infinity|\[object/);
    const wide = await page.locator('#rnDetail, #rnItems, .rnTable').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.id || n.className));
    assert.deepEqual(wide, []);
  };
  const reread = () => page.evaluate(() => fetchRuns(true));
  const names = page.locator('.rnTable .rnName');
  const row = (name) => page.locator('.rnTable tbody tr:not(.rnMore)').filter({ hasText: name });

  // The tenth page opens with 0 and leaves the first nine shortcuts alone.
  if (windows) await page.keyboard.press('Control+0');
  else await page.evaluate(() => window.__go(10));
  await page.locator('.rnTable').waitFor();
  assert.equal(await page.locator('#pages [aria-current="page"]').innerText(), 'Runs');
  assert.equal(await page.locator('.rnItem').count(), 5);
  // Only a run that went wrong carries a label.
  assert.deepEqual(await page.locator('.rnItem .rnState').allInnerTexts(), ['EXIT 22']);
  assert.equal(await page.locator('#rnDetail .rnState').count(), 0);
  // Any part of a row opens it, and the keyboard keeps its place.
  const lane = page.locator('.rnTable tbody tr:not(.rnMore)').nth(1);
  const opened = await lane.locator('button').getAttribute('aria-expanded');
  await lane.locator('.rnLane').click();
  assert.notEqual(await lane.locator('button').getAttribute('aria-expanded'), opened);
  await lane.locator('button').focus();
  await page.keyboard.press('Enter');
  assert.equal(await lane.locator('button').getAttribute('aria-expanded'), opened);
  assert.equal(await lane.locator('button:focus').count(), 1);
  assert.equal(await page.locator('.rnItem.chosen strong').innerText(), 'npm');
  assert.equal(await page.locator('.rnVerdict h2').innerText(), '2 new destinations');
  assert.deepEqual(await names.allInnerTexts(), ['Pages Edge', 'Parcel Cloud', 'Lattice CDN', 'Forge Hosting']);
  assert.match(await row('Pages Edge').innerText(), /New/);
  assert.match(await row('Lattice CDN').innerText(), /443\/tcp[\s\S]*3 of 3/);
  assert.equal(await row('Lattice CDN').locator('svg rect').count(), 3);
  assert.match(await page.locator('.rnAbsent').innerText(), /Mirror Network[\s\S]*3 of 3/);
  await shot('runs');

  // Expansion works from the keyboard and survives the periodic refresh.
  const toggle = row('Pages Edge').locator('button');
  await toggle.focus();
  await page.keyboard.press('Enter');
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  assert.match(await page.locator('.rnMore:visible').innerText(), /node › sh › curl[\s\S]*192\.0\.2\.77/);
  const ticket = await page.evaluate(() => runTicket);
  await page.clock.runFor(3000);
  assert.ok(await page.evaluate((before) => runTicket > before, ticket), 'Periodic refresh did not read Runs');
  await reread();
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  assert.ok(await toggle.evaluate((n) => n === document.activeElement), 'Refresh moved focus');
  await shot('runs-open');

  await page.locator('.rnTrace button').click();
  assert.deepEqual(await page.evaluate(() => test.copied), ['4bf92f3577b34da6a3ce929d0e0e4736']);
  await page.locator('#runAgainst').selectOption({ index: 1 });
  await page.waitForFunction(() => runReport?.earlier.length === 1);
  assert.match(await row('Lattice CDN').innerText(), /1 of 1/);

  // A poll that overtakes a slow report must still fetch it.
  await page.evaluate(() => {
    const send = request;
    let held = true;
    request = (action, options) =>
      action === 'run' && held ? ((held = false), new Promise(() => {})) : send(action, options);
  });
  await page.locator('#runAgainst').selectOption({ index: 0 });
  await page.evaluate(() => fetchRuns());
  assert.match(await row('Lattice CDN').innerText(), /3 of 3/);

  // A chosen run can be deleted from a terminal at any time.
  await page.evaluate(async () => {
    runAgainst = '20200101-000000-000000';
    await fetchRuns();
  });
  assert.equal(await page.locator('#runAgainst').inputValue(), '');
  assert.match(await row('Lattice CDN').innerText(), /3 of 3/);

  await page.locator('.rnItem').nth(1).click();
  await page.waitForFunction(() => runReport?.run.name === 'curl');
  assert.equal(await page.locator('.rnVerdict h2').innerText(), 'First recorded run');
  assert.equal(await page.locator('#runAgainst').count(), 0);
  assert.match(await page.locator('#rnDetail .rvTitle').innerText(), /exit 22/i);

  // A partial record must say what it could have missed.
  await page.evaluate((id) => {
    const { listing, details } = test.saved;
    const changes = {
      name: '<img src=x>', status: 'interrupted', updated: 1,
      coverage: { protocols: ['TCP'], lost: true, truncated: true, unknown: 2, unaddressed: 1, surviving: 1 },
    };
    Object.assign(listing.runs.find((run) => run.id === id), changes);
    Object.assign(details[id].run, changes);
    details[id].rows[0].name = '<b>Edge</b>';
  }, LATEST);
  await page.locator('.rnItem').first().click();
  await page.waitForFunction(() => runReport?.run.status === 'interrupted');
  assert.equal(await page.locator('.rnGaps li').count(), 7);
  assert.equal(await page.locator('.rn img, .rnTable b:not(.rnNew)').count(), 0);
  await shot('runs-partial');

  await page.evaluate((id) => delete test.saved.details[id], LATEST);
  await reread();
  assert.match(await page.locator('#content').innerText(), /no longer saved[\s\S]*Try again/);
  assert.ok(await page.evaluate(() => runReport === null), 'Failed read retained the old report');
  await page.evaluate(() => (test.saved.listing.runs = test.saved.listing.runs.slice(1)));
  await page.locator('[data-act="runReload"]').click();
  await page.locator('.rnTable').waitFor();

  for (let left = 4; left; left--) {
    if (left === 1) await page.locator('.rnTable button').first().click();
    await page.locator('[data-act="runRemove"]').click();
    await page.waitForFunction((n) => runList?.runs.length === n, left - 1);
  }
  const stale = () => page.evaluate(() => !!(runReport || runShown || runOpen.size || runAgainst));
  assert.equal(await stale(), false, 'Deleted run retained after removing the last record');
  await page.locator('.rnCommand').waitFor();
  await page.locator('.rnCommand button').click();
  assert.equal(await page.evaluate(() => test.copied.at(-1)), f.runs.listing.command + ' run -- npm install');
  assert.equal(await page.locator('.rnNote').count(), Number(windows));
  await shot('runs-empty');

  // A CLI deletion changes the baseline without touching the selected run.
  await page.evaluate(async (fixture) => {
    Object.assign(test.saved, fixture);
    await fetchRuns();
  }, f.runs);
  assert.match(await row('Lattice CDN').innerText(), /3 of 3/);
  await page.evaluate(async (id) => {
    const { listing, details } = test.saved;
    const first = listing.runs.at(-1).id;
    listing.runs = listing.runs.filter((run) => run.id === id || run.id === first);
    details[id] = details[id + first];
    await fetchRuns();
  }, LATEST);
  assert.match(await row('Lattice CDN').innerText(), /1 of 1/);

  // A report already in transit must not survive Settings → Clear history.
  await toggle.click();
  await page.evaluate(() => {
    const send = request;
    request = (action, options) => {
      if (action !== 'run') return send(action, options);
      request = send;
      const response = send(action, options);
      return new Promise((resolve) => (test.finish = () => resolve(response)));
    };
    test.slow = fetchRuns(true);
  });
  await page.waitForFunction(() => !!test.finish);
  await page.evaluate(() => go('settings'));
  assert.ok(await page.evaluate(() => !runReport && !runList && !runShown && !runOpen.size));
  assert.equal(await page.evaluate(() => runID), LATEST, 'Leaving Runs lost the selection');
  await page.locator('[data-act="clear"]').click();
  await page.waitForFunction(() => !S.live && !S.sample);
  await page.evaluate(async () => {
    test.finish();
    await test.slow;
  });
  assert.equal(await stale(), false, 'History clear retained the old comparison');
  assert.equal(await page.evaluate(() => !!(runList || runID || runError)), false);
  await page.evaluate(() => go('runs'));
  await page.locator('.rnCommand').waitFor();
  assert.equal(await page.evaluate(() => test.invalid.length), 1);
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
      { windows: true, width: 880, height: 620, colorScheme: 'dark' },
      { windows: false, width: 1728, height: 1024, colorScheme: 'dark' },
    ].map((host) => exercise(browser, f, host)));
  } finally {
    await browser.close();
  }
  console.log('Runs page passed in both hosts');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
