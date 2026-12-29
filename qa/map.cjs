'use strict';

// Drive the live map with fictional routes in both desktop hosts. Set
// SILLAGE_SHOTS to a folder to keep a picture of each state.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

const shots = process.env.SILLAGE_SHOTS;

function bridge({ f, windows }) {
  window.test = { map: f.map, state: 'fresh', asked: [], invalid: [], fail: false, history: [] };
  let deliver;
  function map(m) {
    window.test.asked.push({ span: m.span, trace: m.trace, app: m.app, company: m.company });
    if (m.trace) window.test.state = 'running';
    const page = f.map[window.test.state];
    return { ...page, span: m.span, connections: f.map.chosen[m.app ? 'app:' + m.app : 'company:' + m.company] || null };
  }
  function postMessage(m) {
    let data;
    if (m.action === 'snapshot') data = { ...f.snapshot, appearance: 'system' };
    else if (m.action === 'icons') data = {};
    else if (m.action === 'map') data = map(m);
    else if (m.action === 'clear') {
      test.state = 'empty';
      data = { ...f.snapshot, live: false, sample: null, apps: [], signals: [], series: [], new: 0 };
    } else if (m.action === 'history') {
      window.test.history.push(m);
      data = { rows: [], total: 0, offset: 0 };
    }
    if (!data) window.test.invalid.push(m);
    const reply = data && !window.test.fail ? { ok: true, data: structuredClone(data) } : { ok: false, error: 'The record could not be read.' };
    const send = () => deliver({ id: m.id, ...reply });
    if (m.action === 'map' && test.hold) test.held.push(send);
    else queueMicrotask(send);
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
    if (shots) await page.screenshot({ path: path.join(shots, `map-${name}-${width}-${colorScheme}.png`) });
    assert.doesNotMatch(await page.locator('#content').innerHTML(), /undefined|NaN|Infinity|\[object/);
    const wide = await page.locator('#content, .mp, .mpHead, .mpDetail, .mpRoute li').evaluateAll((nodes) =>
      nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.className || n.id));
    assert.deepEqual(wide, []);
    const names = await page.locator('.mpNode span').evaluateAll((nodes) => nodes.map((n) => {
      const { left, right, top, bottom } = n.getBoundingClientRect();
      return { name: n.textContent, left, right, top, bottom };
    }));
    for (const [i, a] of names.entries())
      for (const b of names.slice(i + 1))
        assert.ok(a.right <= b.left || b.right <= a.left || a.bottom <= b.top || b.bottom <= a.top, `${a.name} covers ${b.name}`);
  };
  const show = (state) => page.evaluate((s) => ((test.state = s), fetchMap(true)), state);
  const title = () => page.locator('.mpHead h1').innerText();
  const row = (name) => page.locator('.mpRow').filter({ hasText: name });
  const last = () => page.evaluate(() => test.asked.at(-1));
  const traces = () => page.evaluate(() => test.asked.map((m) => m.trace).filter((v) => v !== undefined));

  // The page opens without sending anything into the network.
  assert.deepEqual((await page.locator('#pages button').allInnerTexts()).slice(0, 4), ['Monitor', 'Changes', 'Map', 'Investigate']);
  await page.locator('#pages [data-val="map"]').click();
  await page.locator('.mpMap').waitFor();
  assert.equal(await title(), '7 apps in touch with 8 companies');
  assert.equal(await page.locator('.mpNode').innerText(), windows ? 'This PC' : 'This Mac');
  assert.deepEqual(await traces(), []);
  assert.match(await page.locator('.mpInvite').innerText(), /It sends a few small test messages to up to 7 companies/);
  assert.equal(await page.locator('.mpApps .mpRow').count(), 7);
  assert.equal(await page.locator('.mpCompanies .mpRow').count(), 8);
  const edge = await page.locator('#toggle').boundingBox();
  assert.ok(edge.x + edge.width <= width, 'The pause button stays inside the window');
  await shot('fresh');

  // Tracing reports its progress and shows every route when it ends.
  await page.locator('.mpInvite [data-act="mapTrace"]').click();
  await page.locator('.mpBusy').waitFor();
  assert.ok(await page.evaluate(() => document.activeElement.matches('.mpBusy')), 'Focus stays with the trace');
  // Progress polls may already have followed the user's one trace command.
  assert.deepEqual(await traces(), ['new']);
  assert.equal(await page.locator('.mpBusy').innerText(), 'Tracing 3 of 7');
  assert.equal(await page.locator('.mpInvite').count(), 0);
  await shot('running');
  await page.evaluate(() => (test.state = 'traced'));
  await page.locator('.mpNode.provider').waitFor();
  assert.equal(await title(), 'Routes traced through Maple Cable');
  assert.match(await page.locator('.mpNode.provider').innerText(), /Your ISP\s+Maple Cable/);
  assert.equal(await page.locator('.mpNode.fixed').innerText(), 'Your router');
  assert.deepEqual((await page.locator('.mpNode.network').allInnerTexts()).sort(), ['Long Haul Transit', 'Northern Exchange']);
  // Companies behind one network sit together.
  const order = (await page.locator('.mpCompanies .mpRow').evaluateAll((n) => n.map((b) => b.title)));
  assert.deepEqual(order.slice(0, 3).sort(), ['Forge Hosting', 'Parcel Cloud', 'Quarry Objects']);
  assert.equal(order.at(-1), 'Unlisted network');
  assert.equal(await page.locator('.mpTools [data-act="mapTrace"]').innerText(), 'Trace again');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.act), 'mapTrace');
  await shot('traced');

  // An app shows its share of each line and its own connections.
  await row('Loam Browser').click();
  await page.locator('.mpDetail .mpTable').waitFor();
  assert.equal((await last()).app, 'Loam Browser');
  assert.match(await row('Lattice CDN').innerText(), /59\.5 MiB/);
  assert.match(await row('Parcel Cloud').getAttribute('class'), /off/);
  assert.match(await page.locator('.mpDetail').innerText(), /Received 87\.1 MiB, sent 2\.91 MiB, 14 open connections[\s\S]*Lattice CDN[\s\S]*tcp 443/);
  await shot('app');
  // A new reading keeps the choice, the order and the keyboard focus.
  const before = await page.locator('.mpRow').evaluateAll((n) => n.map((b) => b.title));
  await row('Loam Browser').focus();
  await page.evaluate(() => fetchMap(true));
  assert.deepEqual(await page.locator('.mpRow').evaluateAll((n) => n.map((b) => b.title)), before);
  assert.equal(await page.evaluate(() => document.activeElement.title), 'Loam Browser');
  assert.equal(await row('Loam Browser').getAttribute('aria-pressed'), 'true');

  // A company shows the way there, with the unknown part named as such.
  await row('Parcel Cloud').click();
  await page.locator('.mpRoute').waitFor();
  assert.deepEqual(await page.locator('.mpRoute b').allInnerTexts(), ['Your router', 'Maple Cable', 'Long Haul Transit', 'No answer', 'Parcel Cloud']);
  assert.match(await page.locator('.mpRoute').innerText(), /3 routers\s+16 ms[\s\S]*1 router\s+—[\s\S]*31 ms/);
  await page.locator('[data-act="mapRouters"]').click();
  const routers = await page.locator('.mpDetail .mpTable').first().innerText();
  assert.match(routers, /192\.168\.1\.1\s+Private address\s+3\.0 ms/);
  assert.match(routers, /203\.0\.113\.77\s+Maple Cable Inc\.\s+16\.0 ms[\s\S]*No answer/);
  await shot('company');
  // A new reading leaves the details where they were, and waits while text is selected.
  const moved = await page.locator('.mpDetail').evaluate(async (panel) => {
    panel.scrollTop = 60;
    const from = panel.scrollTop;
    mapData = { ...mapData, now: mapData.now + 3, waiting: 1 };
    drawMap();
    return [from, document.querySelector('.mpDetail').scrollTop, panel.isConnected];
  });
  assert.ok(moved[0] > 0 && moved[0] === moved[1] && !moved[2], String(moved));
  assert.deepEqual(await page.evaluate(() => {
    const panel = document.querySelector('.mpDetail');
    getSelection().selectAllChildren(panel.querySelector('.mpAbout span'));
    mapData = { ...mapData, waiting: 2 };
    drawMap(true);
    const kept = panel.isConnected;
    getSelection().removeAllRanges();
    drawMap(true);
    const drawn = document.querySelector('.mpDetail');
    drawMap(true);
    return [kept, panel.isConnected, drawn.isConnected];
  }), [true, false, true]);
  await row('Harbor Mail').click();
  await page.locator('.mpRoute').getByText('Harbor Mail').waitFor();
  assert.match(await page.locator('.mpRoute').innerText(), /Nothing further answered[\s\S]*Not reached/);

  // A network lists the companies behind it. Its line and its name both open it.
  await page.locator('.mpNode.network').filter({ hasText: 'Long Haul' }).click();
  assert.match(await page.locator('.mpDetail').innerText(), /On the way to (Parcel Cloud|Quarry Objects|Forge Hosting)/);
  await page.locator('[data-act="mapNone"]').click();
  assert.equal(await page.locator('.mpDetail').count(), 0);
  assert.match(await page.evaluate(() => document.activeElement.title), /Long Haul/);
  await page.locator('.mpMap g[data-act]').first().dispatchEvent('click');
  await page.locator('.mpDetail').waitFor();

  await page.locator('[data-act="mapSpan"][data-val="3600"]').click();
  await page.waitForFunction(() => test.asked.at(-1).span === 3600);
  assert.match(await page.locator('.mpHead p').innerText(), /in the last hour/);
  await page.locator('[data-act="mapSpan"][data-val="300"]').click();

  // Partial, hidden and silent routes never claim more than is known.
  await show('some');
  assert.equal(await page.locator('.mpTools [data-act="mapTrace"]').innerText(), 'Trace 3 more');
  await show('tunnel');
  assert.equal(await title(), 'Routes traced through a VPN or tunnel');
  assert.equal(await page.locator('.mpNode.provider').count(), 0);
  assert.match(await page.evaluate(() => mapStop({ kind: 'private', name: 'Private network', hops: 1, silent: 0, ms: 9 }, true)), /Inside the tunnel/);
  await shot('tunnel');
  // A progress reply can invalidate every old route, even for the same companies.
  await show('running');
  assert.equal(await title(), '7 apps in touch with 8 companies');
  assert.equal(await page.evaluate(() => mapTraced(mapData).length), 0);
  await show('silent');
  assert.equal(await page.locator('.mpNode').innerText(), windows ? 'This PC' : 'This Mac');
  assert.match(await page.locator('.mpFoot').innerText(), /No router answered/);
  await shot('silent');
  await page.evaluate(() => {
    test.map.empty = { ...test.map.fresh, links: [], apps: [], companies: [], waiting: 0 };
    return ((test.state = 'empty'), mapAction('mapNone', ''));
  });
  await page.getByText('Apps appear here as they use the internet.').waitFor();
  assert.equal(await title(), 'No internet traffic');
  await shot('empty');

  // Windows can list a connection without its byte counts.
  await page.evaluate(() => {
    const none = (row) => ({ ...row, rx: 0, tx: 0, down: 0, up: 0, open: 2, unmeasured: 2 });
    const { fresh } = test.map;
    test.map.uncounted = { ...fresh, links: fresh.links.map(none), apps: fresh.apps.map(none), companies: fresh.companies.map(none), waiting: 0 };
    test.state = 'uncounted';
    return fetchMap(true);
  });
  assert.match(await row('Rook Sync').innerText(), /—/);
  assert.equal(await row('Rook Sync').getAttribute('aria-label'), 'Rook Sync, Not measured');
  assert.equal(await page.locator('.mpInvite').count(), 0);
  assert.equal(await page.getByText('Open Sillage as administrator').count(), windows ? 1 : 0);
  await row('Rook Sync').click();
  await page.locator('.mpDetail').getByText('2 open connections, amounts not measured').waitFor();
  await shot('uncounted');
  await page.locator('[data-act="mapNone"]').click();

  // A long list folds, and opens in place.
  await page.evaluate(() => {
    const many = (rows, id) => Array.from({ length: 30 }, (_, i) => ({ ...rows[i % rows.length], [id]: `Example ${i + 1}`, name: `Example ${i + 1}` }));
    const { traced } = test.map;
    test.map.many = { ...traced, apps: many(traced.apps, 'name'), companies: many(traced.companies, 'key') };
    test.state = 'many';
    return fetchMap(true);
  });
  assert.deepEqual(await page.locator('.mpMore').allInnerTexts(), ['19 more', '17 more']);
  await page.locator('.mpMore').first().click();
  assert.equal(await page.locator('.mpApps .mpRow').count(), 30);
  await page.getByRole('button', { name: 'Show fewer apps' }).click();
  await shot('many');

  // Names come from other computers, so they stay plain text and stay in place.
  await page.evaluate(() => {
    const name = '<img src=x onerror=alert(1)>' + 'LongName'.repeat(12);
    const swap = (value) => JSON.parse(JSON.stringify(value).replaceAll('Loam Browser', name.replaceAll('"', '')).replace(/(?<="name": ?")(Maple Cable Inc\.|Long Haul Transit|Lattice CDN)(?=")/g, name));
    test.map.long = swap(test.map.traced);
    test.state = 'long';
    return fetchMap(true);
  });
  await page.locator('.mpCompanies .mpRow').first().click();
  await page.locator('.mpDetail').waitFor();
  assert.equal(await page.locator('#content img').count(), 0);
  await shot('long');

  // A failed reading must not present old routes as the current network.
  await show('traced');
  await page.evaluate(() => {
    getSelection().selectAllChildren(document.querySelector('.mpDetail'));
    test.fail = true;
    return fetchMap();
  });
  assert.match(await page.getByRole('alert').innerText(), /Map unavailable[\s\S]*could not be read/);
  assert.equal(await page.locator('.mpNode.provider').count(), 0);
  assert.equal(await page.evaluate(() => mapData), null);
  // A refresh that fails again leaves the button in place, so a click is never lost.
  assert.ok(await page.locator('[data-act="mapReload"]').evaluate(async (button) => (await fetchMap(true), button.isConnected)));
  const tries = await page.evaluate(() => test.asked.length);
  await page.getByRole('button', { name: 'Try again' }).click();
  await page.waitForFunction((n) => test.asked.length > n, tries);
  await page.evaluate(() => ((test.fail = false), fetchMap(true)));
  await page.locator('.mpMap').waitFor();

  // Reopening must wait for a fresh reading, even when the previous one succeeded.
  await row('Parcel Cloud').click();
  await page.locator('.mpRoute').waitFor();
  const pending = () => page.evaluate(() => [mapData, mapPicked, el('content').textContent]);
  await page.evaluate(() => {
    test.hold = true;
    test.held = [];
    go('overview');
    go('map');
  });
  assert.deepEqual(await pending(), [null, null, 'Reading recent traffic…']);
  // A reply started before Clear cannot restore a route or its selected company.
  await page.evaluate(() => refresh('clear'));
  await page.evaluate(() => test.held.shift()());
  assert.deepEqual(await pending(), [null, null, 'Reading recent traffic…']);
  await page.evaluate(() => {
    test.hold = false;
    for (const send of test.held.splice(0)) send();
  });
  assert.equal(await title(), 'No internet traffic');
  await show('traced');
  await row('Rook Sync').click();
  await page.locator('[data-act="mapRecords"]').click();
  await page.waitForFunction(() => test.history.length);
  assert.equal(await page.evaluate(() => test.history.at(-1).app), 'Rook Sync');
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
    console.log('The live map works in both desktop hosts, before and after tracing.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
