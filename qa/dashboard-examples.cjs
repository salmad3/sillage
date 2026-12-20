'use strict';

// Run node qa/dashboard-examples.cjs with the locked qa dependencies and
// a cached Playwright Chromium headless shell. Set MACSCOPE_CHROMIUM to
// its executable path if needed. No live app or saved data.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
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
    const shot = async (name) => {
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
      const png = await page.screenshot({ animations: 'disabled', scale: 'device' });
      assert.equal(png.readUInt32BE(16), 2 * page.viewportSize().width);
      assert.equal(png.readUInt32BE(20), 2 * page.viewportSize().height);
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
    await shot('investigate');
  } finally {
    await context.close();
  }
}

async function main() {
  fs.mkdirSync(out, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sillage-example-'));
  const env = { HOME: tmp, CFFIXED_USER_HOME: tmp, TMPDIR: tmp, TZ: 'UTC', PATH: process.env.PATH };
  let browser;
  try {
    const f = JSON.parse(
      execFileSync(process.env.PYTHON || '/usr/bin/python3', ['-IBS', path.join(__dirname, 'dashboard-fixture.py'), root], {
        cwd: tmp,
        env,
        encoding: 'utf8',
        maxBuffer: 8 * 1024 * 1024,
      }),
    );
    browser = await chromium.launch({
      headless: true,
      executablePath: process.env.MACSCOPE_CHROMIUM,
      env,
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
