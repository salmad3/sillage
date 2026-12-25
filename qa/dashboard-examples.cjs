'use strict';

// Run node qa/dashboard-examples.cjs with the locked qa dependencies and
// a cached Playwright Chromium headless shell. Set MACSCOPE_CHROMIUM to
// its executable path if needed. No live app or saved data.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const { dashboardInput, fixtureEnv } = require('./dashboard-input.cjs');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const root = path.resolve(process.argv[2] || path.join(__dirname, '..'));
const out = path.resolve(process.argv[3] || path.join(root, 'figures'));
const viewport = { width: 1360, height: 900 };
const target = pathToFileURL(path.join(root, 'scope/index.html')).href;

// Substitute only the host bridge. Hand the app its normal engine replies,
// never add text to its DOM, and fail on unexpected native requests.
function syntheticBridge(f) {
  function postMessage(m) {
    let data;
    switch (m.action) {
      case 'icons':
        data = {};
        break;
      case 'snapshot':
        if (m.span === f.snapshot.span) data = f.snapshot;
        break;
      case 'triage':
        data = f.triage;
        break;
      case 'eventDetail':
        data = f.cases[m.note];
        break;
      case 'spikeDetail':
        if (m.revision === f.traffic.source.revision) data = f.traffic.spikes[m.t];
        break;
      case 'siteTrafficTick':
        return; // The example clock stays fixed on the last three-second poll.
      case 'siteTraffic': {
        const report = m.tabKey ? f.traffic.selected : f.traffic[m.group];
        if (
          report &&
          m.browser === report.browser &&
          m.group === report.group &&
          (m.span === report.span || (m.start === report.start && m.end === report.end)) &&
          (!m.select || m.select === report.selected.key) &&
          m.tabKey === report.selectedTab?.key
        )
          data = report;
        break;
      }
      case 'changes':
        data = f.changes.days[f.changes.today];
        break;
      case 'check':
        data = { ...f.check.provider, choices: f.check.choices };
        break;
      case 'provider':
        data = f.provider.history;
        break;
      case 'map':
        data = { ...f.map.traced, connections: f.map.chosen['company:' + m.company] || null };
        break;
      case 'runs':
        data = f.runs.listing;
        break;
      case 'run':
        data = f.runs.details[m.run + m.against];
        break;
      case 'investigate':
        data = m.app
          ? Object.values(m.scope ? f.publicEvidence : f.reviewEvidence).find(
              (r) => r.start === m.start && r.end === m.end && r.apps.some((a) => a.app === m.app),
            )
          : f.investigate;
        break;
    }
    if (!data) throw Error('Unexpected dashboard request ' + m.action);
    queueMicrotask(() => window.receive({ id: m.id, ok: true, data: structuredClone(data) }));
  }
  window.webkit = { messageHandlers: { bridge: { postMessage } } };
}

function size(n) {
  const i = n >= 2 ** 20 ? 2 : n >= 1024 ? 1 : 0;
  const v = n / 1024 ** i;
  return v.toFixed(!i || v >= 100 ? 0 : v >= 10 ? 1 : 2) + ['B', 'KiB', 'MiB'][i];
}

async function render(browser, f, colorScheme) {
  const context = await browser.newContext({
    viewport,
    colorScheme,
    locale: 'en-US',
    timezoneId: 'UTC',
    deviceScaleFactor: 2,
    offline: true,
    serviceWorkers: 'block',
    reducedMotion: 'reduce',
  });
  const errors = [];
  try {
    await context.route('**/*', (route) => {
      if (route.request().url() === target) return route.continue();
      errors.push('Unexpected request');
      return route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    page.on('pageerror', (e) => errors.push(e.message));
    await page.clock.setFixedTime(new Date(f.snapshot.now * 1000));
    await page.addInitScript(syntheticBridge, f);
    await page.goto(target);
    const all = (sel) => page.locator(sel).allTextContents();
    const shot = async (name, region = page) => {
      await page.mouse.move(0, 0);
      await page.evaluate(async () => {
        await document.fonts.ready;
        await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      });
      assert.equal(await page.locator('html').getAttribute('data-ink'), colorScheme);
      const text = await page.locator('body').innerText();
      assert.doesNotMatch(
        text,
        /\/Users\/|\/home\/|@|Safari|Dropbox|Slack|Spotify|Xcode|Tailscale|Visual Studio Code/i,
      );
      for (const ip of text.match(/(?:\d{1,3}\.){3}\d{1,3}/g) || [])
        assert.match(ip, /^(192\.0\.2|198\.51\.100)\./);
      assert.deepEqual(errors, []);
      const bounds = region === page ? page.viewportSize() : await region.boundingBox();
      const png = await region.screenshot({ animations: 'disabled', scale: 'device' });
      assert.equal(png.readUInt32BE(16), 2 * bounds.width);
      assert.equal(png.readUInt32BE(20), 2 * bounds.height);
      const file = name + '-' + colorScheme + '.png';
      fs.writeFileSync(path.join(out, file), png);
      console.log(file, png.length);
    };

    await page.locator('#sharedPlot svg').waitFor();
    const sample = f.snapshot.sample;
    assert.deepEqual(
      await all('#values strong'),
      [sample.down, sample.up].map((v) => size(v) + '/s'),
    );
    assert.equal(await page.locator('#content tbody tr').count(), f.snapshot.apps.length);
    await page.locator('#content tbody tr').filter({ hasText: 'Loam Browser' }).first().click();
    const browserFlows = sample.flows.filter((r) => r.app === 'Loam Browser');
    assert.equal(await page.locator('#inspector button.peerRow').count(), browserFlows.length);
    const displayed = await all('#inspector button.peerRow > span:first-child');
    assert.deepEqual(
      displayed.sort(),
      browserFlows.map((r) => (r.family === 6 ? '[' + r.remote + ']' : r.remote) + ':' + r.rport).sort(),
    );
    await shot('monitor');

    await page.locator('#pages [data-val="signals"]').click();
    await page.locator('#caseInline .cfFinding').waitFor();
    const queue = f.triage;
    assert.deepEqual(await all('.rvLevels b'), [queue.total, ...Object.values(queue.counts)].map(String));
    assert.equal(await page.locator('.rvHeader h1').innerText(), queue.groups[0].app);
    const event = await page
      .locator('.cf [data-act="casePick"][aria-pressed="true"]')
      .getAttribute('data-val');
    const detail = f.cases[event];
    const matrix = page.locator('.cfMatrix .cfCols:not(.cfKey)');
    for (const [i, w] of [detail.before, detail.during, detail.after].entries()) {
      const cells = await matrix.nth(i).locator(':scope > span').allTextContents();
      assert.deepEqual(cells.slice(1, 6), [String(w.active), String(w.new), size(w.rx), size(w.tx), '100%']);
    }
    await shot('review');

    await page.locator('[data-act="caseTab"][data-val="nets"]').click();
    await page.locator('[data-act="caseFilter"][data-val="new"]').click();
    const fresh = detail.peers.filter((peer) => peer.new);
    const total = (key) => fresh.reduce((sum, peer) => sum + peer[key], 0);
    const cells = await all('button.cfNet > span');
    assert.deepEqual(cells.slice(1).map((value) => value.replace(' ', '')), ['39', '39', size(total('rx')), size(total('tx'))]);
    assert.equal(total('tx'), 175032);
    await page.locator('button.cfNet').click();
    assert.equal(await page.locator('.cfPeer').count(), fresh.length);
    const fourth = await page.locator('.cfPeer').nth(3).boundingBox();
    const pane = await page.locator('#rvDetail').boundingBox();
    await page.setViewportSize({ width: viewport.width, height: viewport.height + Math.round(
      fourth.y + fourth.height - pane.y - pane.height,
    ) });
    await shot('destinations');

    await page.setViewportSize({ width: viewport.width, height: 720 });
    await page.locator('#pages [data-val="changes"]').click();
    await page.locator('.chRow').first().waitFor();
    const today = f.changes.days[f.changes.today];
    assert.deepEqual(await all('.chWhat > h2'), today.changed.map((row) => row.app));
    assert.deepEqual(await all('.chPlaces tbody .clip'), today.changed.flatMap((row) => row.places.map((p) => p.name)));
    await shot('changes');
    await page.setViewportSize({ width: viewport.width, height: 960 });
    await page.locator('#pages [data-val="map"]').click();
    await page.locator('.mpNode.provider').waitFor();
    assert.deepEqual((await all('.mpApps .mpRow .clip')).sort(), f.map.traced.apps.map((row) => row.name).sort());
    await page.locator('.mpRow[title="Parcel Cloud"]').click();
    await page.locator('.mpDetail .mpTable').waitFor();
    await page.mouse.move(0, 0);
    await shot('map');
    await page.setViewportSize({ width: viewport.width, height: 860 });
    await page.evaluate(() => (checkAction('checkOpen', ''), checkAction('checkStart', '')));
    await page.locator('.ckKey').waitFor();
    assert.deepEqual(await all('.ckRows b.clip'), f.check.provider.tracks.map((row) => row.name.replace(' Inc.', '')));
    await shot('slow');
    await page.evaluate(() => pvAction('pvOpen'));
    await page.locator('.pvList').waitFor();
    assert.equal(await page.locator('.pvDay').count(), 14);
    await shot('provider');
    await page.setViewportSize({ width: viewport.width, height: 720 });
    await page.locator('#pages [data-val="runs"]').click();
    await page.locator('.rnTable').waitFor();
    const run = f.runs.details[f.runs.listing.runs[0].id];
    assert.deepEqual(await all('.rnTable .rnName'), run.rows.map((row) => row.name));
    await page.locator('.rnTable button').first().click();
    await shot('runs');

    // Leave room for both tables and the engine's accounting notes.
    await page.setViewportSize({ width: 1440, height: 1140 });
    await page.locator('#pages [data-val="explore"]').click();
    await page.locator('.interval #chart svg').waitFor();
    const totals = f.investigate.totals;
    assert.deepEqual(
      (await all('.interval .between .row span')).map((v) => v.replace(/[^0-9.a-z]/gi, '')),
      [size(totals.rx), size(totals.tx)],
    );
    const comparisons = page.locator('.comparison:not(.hint)');
    for (const [i, key] of ['rx', 'tx', 'apps', 'connections', 'destinations', 'alerts'].entries()) {
      const curr = totals[key],
        prev = f.investigate.previous[key];
      const display = key === 'rx' || key === 'tx' ? size : String;
      const percent = Math.round(100 * (curr / prev - 1));
      const change = !prev ? 'New' : (percent > 0 ? '+' : '') + percent + '%';
      const values = await comparisons.nth(i).locator(':scope > *').allTextContents();
      assert.deepEqual(
        values.slice(1).map((s) => s.replace(/\s/g, '')),
        [display(curr), display(prev), change],
      );
    }
    const foot = await page.locator('.sourceNote').boundingBox();
    assert.ok(foot && foot.y + foot.height <= page.viewportSize().height, 'Accounting notes clipped');
    const tabs = page.locator('.analysisTabs .segments button');
    const padded = await tabs.evaluateAll((buttons) =>
      buttons.length > 0 && buttons.every((b) => parseFloat(getComputedStyle(b).paddingInlineStart) >= 6),
    );
    assert.ok(padded, 'Investigate tabs need room around their labels');
    await shot('investigate');

    await page.setViewportSize(viewport);
    await trafficFigures(page, f.traffic, shot);
  } finally {
    await context.close();
  }
}

async function trafficFigures(page, { source, selected }, shot) {
  const panel = page.locator('#transportDialog');
  const compact = (s) => s.replace(/\s/g, '');
  const values = async (selector) => (await panel.locator(selector).allTextContents()).map(compact);
  const time = (t) => new Date(t * 1000).toISOString().slice(11, 19);
  const peak = source.timeline.points.reduce((a, b) =>
    (a.rx + a.tx) / a.elapsed > (b.rx + b.tx) / b.elapsed ? a : b,
  );
  const rate = (bytes) => size(bytes / peak.elapsed) + '/s';
  // Keep the numbers in the README and its image descriptions reproducible.
  assert.deepEqual(
    [time(peak.t), rate(peak.rx), rate(peak.tx), peak.newConnections],
    ['14:28:15', '2.33MiB/s', '109KiB/s', 2],
  );
  assert(peak.peers.find((p) => p.name === 'imagery.example').rx > peak.rx / 2);
  assert(peak.peers.find((p) => p.name === 'sync.example').tx > peak.tx / 2);
  const tab = selected.selectedTab;
  assert.deepEqual([size(selected.selected.rx), size(tab.rx), tab.matches], ['47.7MiB', '23.6MiB', 82]);
  await page.getByRole('button', { name: 'Site traffic', exact: true }).click();
  await page.click('#stPeak');
  assert.equal(await page.textContent('#trState'), 'Live · ' + time(source.end));
  assert.equal(await page.innerText('#sgSite'), source.selected.name);
  assert.equal(await page.locator('#stGraph').getAttribute('data-time'), String(peak.t));
  assert.equal(await page.locator('#stGraph').getAttribute('data-pinned'), 'true');
  assert.deepEqual(await values('.sgLabels strong'), [
    rate(peak.rx), rate(peak.tx), String(peak.newConnections),
  ]);
  assert.deepEqual(
    await values('#stContributors .sgEntry:not(.sgKeys) span'),
    peak.peers.flatMap((p) => [p.name, rate(p.rx), rate(p.tx), String(p.newConnections)]),
  );
  assert.deepEqual(
    await values('#stSummary strong'),
    ['public', 'assigned', 'shared', 'unmatched'].map((key) => size(source.summary[key].traffic)),
  );
  await shot('site-traffic', panel);

  await page.click('#sgInvestigate');
  const investigation = page.locator('#ivDialog');
  await investigation.locator('[data-iv-section="peers"]').nth(1).click();
  assert.match(await investigation.locator('tr[aria-current="true"]').innerText(), /sync\.example/);
  assert.match(await investigation.locator('[data-iv-section="comparison"]').innerText(), /9 matching/);
  assert.match(await investigation.locator('[data-iv-section="measured"]').innerText(), /2 measured tabs/);
  await shot('investigation', investigation);
  await page.click('#ivClose');

  await page.click('[data-act="transportSiteGroup"][data-val="measured"]');
  await panel.locator('.msTab').first().click();
  await panel.locator('.msTab[aria-pressed="true"]').waitFor();
  assert.equal(await page.innerText('#stDetail h2'), source.selected.name);
  const s = selected.summary;
  assert.deepEqual(
    await values('.msOverview strong'),
    [size(s.rx), s.requests, s.sites, s.tabs, s.profiles].map(String),
  );
  assert.equal(await panel.locator('.msTab[aria-pressed="true"]').getAttribute('data-key'), tab.key);
  assert.deepEqual(await values('.stRow[aria-pressed="true"] .stVolume'), [size(selected.selected.rx)]);
  assert.deepEqual(await values('.msTab strong'), selected.details.map((row) => size(row.rx)));
  assert.deepEqual(
    await values('.tmDest span'),
    selected.hosts.flatMap((row) => [row.name, size(row.rx)]),
  );
  await shot('measured', panel);
  await page.keyboard.press('Escape');
  await panel.waitFor({ state: 'hidden' });
  assert.equal(await page.evaluate(() => document.activeElement.id), 'siteTraffic');
  assert.equal(await page.locator('#pages [aria-current="page"]').getAttribute('data-val'), 'explore');
}

async function main() {
  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sillage-example-'));
  let browser;
  try {
    const f = dashboardInput(root);
    browser = await chromium.launch({
      headless: true,
      executablePath: process.env.MACSCOPE_CHROMIUM,
      env: fixtureEnv(tmp),
      args: [
        '--disable-background-networking',
        '--disable-sync',
        '--disable-component-update',
        '--no-first-run',
        '--host-resolver-rules=MAP * ~NOTFOUND',
      ],
    });
    for (const scheme of ['light', 'dark']) await render(browser, f, scheme);
  } finally {
    await browser?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
