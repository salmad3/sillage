'use strict';

// The table and inspector share the same selection at every width. Resizing
// must neither save a new pane preference nor obscure the time axis.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ snapshot, rules, windows }) {
  let deliver;
  window.transitions = [];
  function postMessage({ action, id, live }) {
    if (action === 'snapshot' && window.blockSnapshots) {
      window.readAgain = true;
      return;
    }
    if (windows && action === 'trayText') {
      window.trayLive = live;
      return;
    }
    if (action === 'pause' || action === 'resume' || action === 'clear') {
      window.transitions.push(action);
      snapshot.live = action === 'resume';
      if (action === 'clear' && window.deferTransition) {
        const data = {
          ...snapshot, sample: null, apps: [], signals: [], series: [], new: 0, preferences: { pins: [], saved: [] },
        };
        window.reply = () => deliver({ id, ok: true, data });
        return;
      }
      const error = { id, ok: false, error: 'History busy', live: snapshot.live };
      if (window.deferTransition) window.reply = () => deliver(error);
      else queueMicrotask(() => deliver(error));
      return;
    }
    if (!['snapshot', 'icons', 'rules'].includes(action)) throw Error('Unexpected request ' + action);
    const data = action === 'snapshot' ? snapshot : action === 'rules' ? rules : {};
    queueMicrotask(() => deliver({ id, ok: true, data: structuredClone(data) }));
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

async function exercise(browser, { snapshot, rules }, windows) {
  const page = await browser.newPage({
    viewport: { width: 390, height: 844 },
    colorScheme: windows ? 'dark' : 'light',
    reducedMotion: 'reduce',
    timezoneId: 'UTC',
    offline: true,
    serviceWorkers: 'block',
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('request', (r) => errors.push(r.url()));
  await page.clock.setFixedTime(new Date(snapshot.now * 1000));
  // Cover both clock labels and the longer multiday date labels.
  if (windows) {
    const span = 7 * 86400;
    const series = snapshot.series.map((p, i, rows) => ({
      ...p,
      t: snapshot.now - span + Math.round((span * i) / (rows.length - 1)),
    }));
    snapshot = { ...snapshot, span, series };
  }
  await page.evaluate(bridge, { snapshot, rules, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();
  await page.evaluate(() => document.fonts.ready);
  const box = (selector) => page.locator(selector).boundingBox();
  const rows = page.locator('#content tbody tr');
  const selected = page.locator('#inspector .selectedName strong');
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 844 });
    await page.waitForFunction(() => {
      const svg = document.querySelector('#sharedPlot svg');
      return svg && svg.clientWidth === svg.parentElement.clientWidth;
    });
    const ticks = await page.locator('#sharedPlot svg text').evaluateAll((nodes) =>
      nodes.map((n) => n.getBoundingClientRect().toJSON()),
    );
    assert.ok(ticks.length >= 2, 'Missing axis endpoints');
    for (let i = 1; i < ticks.length; i++)
      assert.ok(ticks[i].left >= ticks[i - 1].right + 4, 'Overlapping time labels at ' + width);
    const list = await box('#content');
    const details = await box('#inspector');
    assert.ok(list.width >= width - 50 && list.height >= 100, 'Clipped table at ' + width);
    assert.ok(details.width >= width - 50 && details.y >= list.y + list.height - 1);
    assert.ok(details.height >= 110 && details.y + details.height <= 845);
    assert.equal(await page.locator('#sash').isVisible(), false);
    const clipped = await page.locator('#chart, #values, .trackTools, #inspector, #controls .deskTabs > div').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.id || n.className),
    );
    assert.deepEqual(clipped, [], 'Clipped Monitor controls at ' + width);
    await rows.nth(1).locator('td').first().click();
    assert.equal(await selected.innerText(), 'Rook Sync');
    await rows.nth(1).press('ArrowUp');
    assert.equal(await selected.innerText(), 'Loam Browser');
    await page.locator('#chart').press('ArrowLeft');
    assert.ok(await page.locator('#stamp').isVisible());
    await page.keyboard.press('Escape');
  }
  await page.setViewportSize({ width: 880, height: 640 });
  await page.locator('#sash').waitFor();
  assert.ok((await box('#content')).width > 400);
  assert.equal(await selected.innerText(), 'Loam Browser');
  // The engine can change state even if the snapshot that follows fails.
  // The next native menu action must use the new state on both platforms.
  await page.evaluate(() => window.__freeze());
  for (const action of ['pause', 'resume', 'pause']) {
    await page.evaluate(() => window.__pause());
    assert.equal(await page.evaluate(() => window.transitions.at(-1)), action);
    assert.equal(await page.locator('#toggle').getAttribute('aria-label'), action === 'pause' ? 'Resume' : 'Pause');
    assert.equal(await page.locator('#toast').innerText(), 'History busy');
    if (windows) assert.equal(await page.evaluate(() => window.trayLive), action === 'resume');
  }
  assert.deepEqual(await page.evaluate(() => window.transitions), ['pause', 'resume', 'pause']);
  await page.evaluate(() => window.__go(9));
  await page.locator('#cpu_threshold').fill('97');
  // A late reply is the only way a paused, hidden window can learn it resumed.
  const late = (action) => page.evaluate(async (action) => {
    window.deferTransition = true;
    const timeout = window.setTimeout;
    window.setTimeout = (fn, ms) => timeout(fn, ms === 18000 ? 0 : ms);
    if (action === 'clear') await refresh('clear');
    else await window.__pause();
    window.setTimeout = timeout;
    window.deferTransition = false;
    if (action === 'clear') window.blockSnapshots = true;
    window.reply();
    if (action === 'clear') return [S.sample === null, S.apps.length, S.signals.length, S.series.length, !!window.readAgain];
  }, action);
  await late('resume');
  assert.equal(await page.locator('#collectionToggle').innerText(), 'Pause');
  await page.evaluate(() => refresh('clear'));
  assert.equal(await page.locator('#collectionToggle').innerText(), 'Resume');
  assert.equal(await page.locator('#cpu_threshold').inputValue(), '97');
  // A confirmed deletion must replace the old data even if no read follows.
  assert.deepEqual(await late('clear'), [true, 0, 0, 0, false]);
  assert.equal(await page.locator('#toast').innerText(), 'History cleared. Monitoring paused.');
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const fixture = dashboardInput();
  const browser = await chromium.launch({ executablePath: process.env.MACSCOPE_CHROMIUM });
  try {
    await exercise(browser, fixture, false);
    await exercise(browser, fixture, true);
    console.log('Narrow Monitor layout, keyboard, time labels and recording controls passed on both bridges.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
