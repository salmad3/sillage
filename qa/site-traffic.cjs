'use strict';
// Exercise the bundled dashboard against a synthetic bridge, never a live DB.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  path = require('node:path');
const { chromium } = require('playwright-core');
const fixture = require('./fixture.json');
const load = (name) => fs.readFileSync(path.resolve(__dirname, '..', name), 'utf8');
let html = load('scope/index.html');
if (process.argv.includes('--source')) {
  const start = html.indexOf('// The activity sheet is a snapshot.');
  const end = html.indexOf('installHotkeys();', start);
  assert(start > 0 && end > start);
  html =
    html.slice(0, start) +
    load('web/transport.js') +
    '\n' +
    load('web/traffic.js') +
    '\n' +
    html.slice(end);
  html = html.replace('</style>', () => load('web/transport.css') + load('web/traffic.css') + '</style>');
}
const exe = path.join(
  process.env.HOME,
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(exe) ? exe : chromium.executablePath()),
  });
  try {
    const p = await browser.newPage({
      viewport: { width: 1336, height: 864 },
      timeZoneId: 'America/New_York',
      colorScheme: 'dark',
    });
    const errors = [];
    p.on('pageerror', (e) => errors.push(e.message));
    p.setDefaultTimeout(3000);
    await p.route(/^https?:/, (r) => {
      errors.push('Unexpected external request');
      return r.abort();
    });
    await p.evaluate((f) => {
      const now = Date.parse('2026-12-20T19:21:20-05:00') / 1000;
      const link = { enabled: true, listening: true, last: now - 1 };
      const browsers = ['Brave Browser', 'Google Chrome', 'Chromium', 'Microsoft Edge', 'Vivaldi'];
      window.observed = [];
      const data = (i, kind, name) => ({
        key: kind + ':' + name,
        kind,
        name,
        first: now - 365 - i,
        last: now - ((i * 53 + 7) % 349),
        matches: i < 9 ? 48 - i * 3 : i > 59 ? 82 + (i % 13) : 35 - (i % 9),
        peers: i > 59 ? 64 : 4 + (i % 7),
        connections: i === 7 ? 24 : 19 - ((i * 7) % 16),
        rx: Math.floor(6585777 / (1 + i * 0.52) ** 2),
        tx: Math.floor(382081 / (1 + i * 0.39) ** 2),
        get traffic() {
          return this.tx + this.rx;
        },
        sharedConnections: (i * 3 + 1) % 6,
      });
      const sources = Array.from({ length: 68 }, (_, i) =>
        data(
          i,
          'site',
          [
            'shop.example',
            'video.example',
            'news.example',
            'mail.example',
            'notes.example',
            'maps.example',
            'calendar.example',
            'source-7.example',
            'docs.example',
            'account.example',
            'studio.example',
            'music.example',
            'reader.example',
            'archive.example',
            'chat.example',
            'library.example',
            'payments.example',
            'long-address-that-does-not-fit.example',
          ][i] || 'source-' + i + '.example',
        ),
      );
      const destinations = Array.from({ length: 64 }, (_, i) =>
        data(
          i,
          'destination',
          ['images.example', 'assets.example', 'media.example', 'metrics.example'][i] ||
            'cdn' + i + '.example',
        ),
      );
      const count = (traffic) => ({ connections: 30, traffic, rx: traffic - 100, tx: 100 });
      const report = (q) => {
        window.observed.push(q);
        const groups = q.group === 'source' ? sources : destinations;
        const all = q.browser ? groups.slice(q.browser === 'Google Chrome' ? 1 : 2) : groups;
        const rows = all
          .filter((r) => r.name.includes(q.search || ''))
          .sort(
            (a, b) =>
              (q.desc ? -1 : 1) *
              (q.sort === 'name' ? a.name.localeCompare(b.name) : a[q.sort] - b[q.sort]),
          );
        const page = rows.slice(q.offset, q.offset + 60);
        const selected = page.find((r) => r.key === q.select) || page[0] || null;
        const detailOffset = q.detailOffset || 0;
        const peers = selected
          ? (q.group === 'source' ? destinations : sources).slice(0, selected.peers).map((r, i) => {
              const traffic = Math.floor(selected.traffic * (0.46 / (i + 1) ** 2));
              const tx = Math.floor(traffic * 0.15);
              return { ...r, traffic, tx, rx: traffic - tx, matches: 1 };
            })
          : [];
        const total = all.reduce((v, row) => v + row.traffic, 0);
        return {
          browsers,
          browser: q.browser,
          link,
          live: true,
          group: q.group,
          start: q.start ?? now - q.span,
          end: q.end ?? now,
          asOf: now,
          total: all.length,
          filtered: rows.length,
          offset: q.offset,
          hasMore: rows.length > q.offset + 60,
          rows: page,
          selected,
          details: peers.slice(detailOffset, detailOffset + 60),
          detailOffset,
          detailTotal: peers.length,
          detailHasMore: peers.length > detailOffset + 60,
          summary: {
            matches: all.reduce((v, row) => v + row.matches, 0),
            sites: sources.length,
            destinations: destinations.length,
            extensions: 0,
            public: count(total + 26000000),
            assigned: count(total),
            shared: count(6335455),
            unmatched: count(19664545),
          },
        };
      };
      const checks = (q) => {
        window.lastChecks = q;
        const requests = browsers.slice(0, 2).map((app, i) => ({
          app,
          t: now - 1,
          kind: 'site',
          source: i ? 'video.example' : 'shop.example',
          host: 'assets.example',
          ip: '192.0.2.1',
          port: 443,
        }));
        const matches = requests.filter((r) => !q.browser || r.app === q.browser);
        const rows = matches.map((r) => ({
          ...r,
          signal: 'ERR_CERT_AUTHORITY_INVALID',
          category: 'cert',
          note: 31,
          noteTime: now,
        }));
        return {
          settings: { enabled: true, cert: true, tls: true, redirect: true, http: false },
          limits: { repeat: [2, 20], hosts: [2, 20], window: [10, 300] },
          link,
          browsers,
          selectedBrowser: q.browser,
          live: true,
          span: q.span,
          now,
          rows,
          counts: { cert: rows.length },
          sources: window.mixed ? requests : matches,
          offset: 0,
          total: rows.length,
          filteredTotal: rows.length,
        };
      };
      window.webkit = {
        messageHandlers: {
          bridge: {
            postMessage(q) {
              if (q.action === 'eventDetail') window.incident = q;
              const data =
                q.action === 'siteTraffic'
                  ? report(q)
                  : q.action === 'transportReport'
                    ? checks(q)
                    : q.action === 'icons'
                      ? {}
                      : q.action === 'rules'
                        ? f.rules
                        : f.snapshot;
              setTimeout(
                () => window.receive({ id: q.id, ok: true, data: structuredClone(data) }),
                q.search === 'stale' || q.browser === 'Microsoft Edge' ? 250 : 6,
              );
            },
          },
        },
      };
    }, fixture);
    await p.setContent(html);
    await p.waitForSelector('#chart svg');
    const click = (a, v) =>
      p
        .locator('[data-act="transport' + a + '"]' + (v == null ? '' : '[data-val="' + v + '"]'))
        .first()
        .click();
    const latest = () => p.evaluate(() => window.observed.at(-1));
    const ready = async () => {
      await p.waitForSelector('#trBody:not([aria-busy]) #stDetail');
      assert.deepEqual(
        await p.evaluate(() =>
          [
            ...document.querySelectorAll(
              '#transportDialog,.trFrame,.trHead,.trCommands,.trTabs,#trBody,.stView,.stTools,.stDates,#stList,.stGrid,#stDetail',
            ),
          ]
            .filter((n) => n.scrollWidth > n.clientWidth + 1)
            .map((n) => [n.id, n.className, n.scrollWidth, n.clientWidth]),
        ),
        [],
      );
    };
    await p.evaluate(() => openTransport('sources'));
    assert.equal(await p.evaluate(() => window.observed.length), 0);
    assert.equal(await p.inputValue('#trApp'), '');
    assert.equal(await p.locator('#trRows button').count(), 2);
    assert.match(await p.innerText('#trRows'), /Brave.*Chrome/s);
    await click('Row', 1);
    assert.match(await p.innerText('#trInspector'), /Google Chrome/);
    await click('Host');
    await p.waitForSelector('#trInspector');
    assert.equal(await p.inputValue('#trApp'), 'Google Chrome');
    assert.equal(await p.inputValue('#trSearch'), 'assets.example');
    assert.equal(await p.evaluate(() => window.lastChecks.browser), 'Google Chrome');
    assert.match(await p.innerText('#trInspector'), /Google Chrome/);
    await click('Incident');
    assert.equal(await p.evaluate(() => window.incident.app), 'Google Chrome');
    await p.keyboard.press('Escape');
    await p.evaluate(() => openTransport('sources'));
    await click('Tab', 'traffic');
    await ready();
    assert.equal((await latest()).sort, 'traffic');
    assert.match(await p.innerText('.stOverview'), /\d+\.\d%/);
    if (process.argv.includes('--preview')) {
      await p.mouse.move(0, 0);
      await p.evaluate(() => {
        document.getElementById('status').textContent = 'Synthetic sample';
        return document.fonts.ready;
      });
      await p.screenshot({ path: path.join(__dirname, 'site-traffic.png') });
      await p.setViewportSize({ width: 880, height: 600 });
      await p.screenshot({ path: path.join(__dirname, 'site-traffic-small.png') });
      await p.setViewportSize({ width: 1336, height: 864 });
    }
    assert.match(await p.innerText('#stDetail'), /shop\.example/);
    assert.match(await p.innerText('.stOverview'), /Matched estimate.*Shared.*Unmatched/s);
    for (const sort of ['tx', 'rx', 'peers', 'matches', 'traffic', 'connections']) {
      await click('SiteSort', sort);
      await ready();
      assert.equal((await latest()).sort, sort);
      assert.equal((await latest()).desc, true);
    }
    assert.match(await p.innerText('#stDetail'), /source-7.example/);
    await click('SiteSort', 'connections');
    await ready();
    assert.equal((await latest()).desc, false);
    await click('SiteRow', 3);
    await ready();
    assert.equal(await p.locator('#stRow-3').getAttribute('aria-pressed'), 'true');
    await p.keyboard.press('ArrowDown');
    await ready();
    assert.equal(await p.locator('#stRow-4').getAttribute('aria-pressed'), 'true');
    await click('SiteSort', 'traffic');
    await ready();
    await click('SitePage', 'next');
    await ready();
    assert.equal((await latest()).offset, 60);
    await click('SitePeers', 'next');
    await ready();
    assert.equal((await latest()).detailOffset, 60);
    await click('SitePeer', '0');
    await ready();
    assert.equal((await latest()).group, 'destination');
    assert.equal((await latest()).search, 'cdn60.example');
    await click('SiteBack');
    await ready();
    assert.equal((await latest()).group, 'source');
    await click('SiteGroup', 'destination');
    await ready();
    assert.equal((await latest()).group, 'destination');
    await p.fill('#stSearch', 'missing');
    await p.waitForTimeout(250);
    await ready();
    assert.equal(await p.locator('.stRow').count(), 0);
    await click('SiteClear');
    await ready();
    await p.selectOption('#stSpan', '420');
    await ready();
    assert.equal((await latest()).span, 420);
    await p.fill('#stStart', '2026-02-29 19:10:31');
    const n = await p.evaluate(() => window.observed.length);
    await click('SiteApply');
    assert.equal(await p.evaluate(() => window.observed.length), n);
    await p.fill('#stStart', '2026-12-20 19:10:31');
    await p.fill('#stEnd', '2026-12-20 19:17:52');
    await click('SiteApply');
    await ready();
    const q = await latest();
    assert.equal(q.start, Date.parse('2026-12-20T19:10:31-05:00') / 1000);
    assert.equal(q.end - q.start, 441);
    assert.equal(q.span, undefined);
    // Browser changes keep the date interval, retiring previous row and peer selections.
    await click('SitePage', 'next');
    await ready();
    await click('SitePeers', 'next');
    await ready();
    await p.selectOption('#trApp', 'Microsoft Edge');
    assert.equal(await p.locator('#stDetail').count(), 0);
    await p.selectOption('#trApp', 'Google Chrome');
    await ready();
    await p.waitForTimeout(300);
    const filtered = await latest();
    assert.equal(filtered.browser, 'Google Chrome');
    assert.equal(filtered.start, q.start);
    assert.equal(filtered.end, q.end);
    assert.equal(filtered.offset, 0);
    assert.equal(filtered.select, undefined);
    assert.equal(filtered.detailOffset, undefined);
    assert.match(await p.innerText('#stDetail'), /assets\.example/);
    await click('SitePeer', 0);
    await ready();
    assert.equal((await latest()).browser, 'Google Chrome');
    await click('SiteBack');
    await ready();
    assert.equal((await latest()).browser, 'Google Chrome');
    for (const width of [1180, 1090, 1030, 880, 760]) {
      await p.setViewportSize({ width, height: 600 });
      await ready();
    }
    await click('SiteChecks');
    await p.waitForSelector('#trSearch');
    assert.match(await p.inputValue('#trSearch'), /example/);
    assert.equal(await p.evaluate(() => window.lastChecks.browser), 'Google Chrome');
    await click('Tab', 'controls');
    assert(await p.isDisabled('#trApp'));
    assert.equal(await p.inputValue('#trApp'), '');
    await click('Tab', 'sources');
    assert(await p.isEnabled('#trApp'));
    assert.equal(await p.inputValue('#trApp'), 'Google Chrome');
    assert.equal(await p.locator('#trRows button').count(), 1);
    assert.match(await p.innerText('#trInspector'), /video\.example/);
    await p.evaluate(() => (window.mixed = true));
    await p.selectOption('#trApp', 'Brave Browser');
    await p.waitForSelector('#trBody [role=alert]');
    assert.equal(await p.locator('#trRows').count(), 0);
    await p.evaluate(() => (window.mixed = false));
    await p.selectOption('#trApp', '');
    await p.waitForSelector('#trRows');
    assert.equal(await p.locator('#trRows button').count(), 2);
    await click('Tab', 'traffic');
    await ready();
    await p.fill('#stSearch', 'stale');
    await p.waitForTimeout(220);
    await click('Tab', 'sources');
    await p.waitForTimeout(300);
    assert.equal(await p.locator('#stDetail').count(), 0);
    assert.equal(await p.locator('.trSources').count(), 1);
    await p.keyboard.press('Escape');
    await p.evaluate(() => openTransport('traffic'));
    await ready();
    assert.deepEqual(errors, []);
    console.log(
      'Site traffic passed. Verified browser selection, alert identity, sorting, filters, keyboard, pivots, pagination, exact local dates, stale results and narrow layouts.',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
