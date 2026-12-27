'use strict';

// The table and inspector share the same selection at every width. Resizing
// must neither save a new pane preference nor obscure the time axis.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ snapshot, windows }) {
  let deliver;
  function postMessage({ action, id }) {
    if (action !== 'snapshot' && action !== 'icons') throw Error('Unexpected request ' + action);
    const data = action === 'snapshot' ? snapshot : {};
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

async function exercise(browser, snapshot, windows) {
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
  await page.evaluate(bridge, { snapshot, windows });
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
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const { snapshot } = dashboardInput();
  const browser = await chromium.launch({ executablePath: process.env.MACSCOPE_CHROMIUM });
  try {
    await exercise(browser, snapshot, false);
    await exercise(browser, snapshot, true);
    console.log('Narrow Monitor selection, inspector, keyboard and time labels passed on both bridges.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
