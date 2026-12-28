'use strict';
// Exercise the bundled dashboard against a synthetic bridge, never a live DB.
const assert = require('node:assert/strict');
const fs = require('node:fs'),
  os = require('node:os'),
  path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');
const { snapshot, rules } = dashboardInput();
const load = (name) => fs.readFileSync(path.resolve(__dirname, '..', name), 'utf8');
let html = load('scope/index.html');
if (process.argv.includes('--source')) {
  const start = html.indexOf('// Browser activity. Only Site traffic');
  const end = html.indexOf('// A finding and its evidence', start);
  assert(start > 0 && end > start);
  html =
    html.slice(0, start) +
    load('web/transport.js') +
    '\n' +
    load('web/traffic.js') +
    '\n' +
    load('web/sitegraph.js') +
    '\n' +
    load('web/tabs.js') +
    '\n' +
    load('web/measured.js') +
    '\n' +
    html.slice(end);
  html = html.replace(
    '</style>',
    () =>
      load('web/transport.css') +
      load('web/traffic.css') +
      load('web/sitegraph.css') +
      load('web/tabs.css') +
      load('web/measured.css') +
      '</style>',
  );
}
const exe = path.join(
  os.homedir(),
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(exe) ? exe : chromium.executablePath()),
  });
  try {
    // The fixture's December dates use New York local time, even on UTC runners.
    const timezoneId = 'America/New_York';
    const p = await browser.newPage({
      viewport: { width: 1336, height: 864 },
      timezoneId,
      colorScheme: 'dark',
    });
    assert.equal(await p.evaluate(() => Intl.DateTimeFormat().resolvedOptions().timeZone), timezoneId);
    const errors = [];
    p.on('pageerror', (e) => errors.push(e.message));
    if (!process.env.CI) p.setDefaultTimeout(3000);
    await p.route(/^https?:/, (r) => {
      errors.push('Unexpected external request');
      return r.abort();
    });
    await p.clock.install();
    await p.evaluate((f) => {
      let now = Date.parse('2026-12-20T19:21:20-05:00') / 1000;
      const link = { enabled: true, listening: true, last: now - 1 };
      const browsers = ['Brave Browser', 'Google Chrome', 'Chromium', 'Microsoft Edge', 'Vivaldi'];
      window.observed = [];
      const data = (i, kind, name) => ({
        key: kind + ':' + name,
        kind,
        name,
        first: now - 365 - i,
        last: i ? now - ((i * 53 + 7) % 349) : now,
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
      window.changeSite = (i, patch) => {
        now += 3;
        Object.assign(sources[i], patch, { last: now });
      };
      const destinations = Array.from({ length: 64 }, (_, i) =>
        data(
          i,
          'destination',
          ['images.example', 'assets.example', 'media.example', 'metrics.example'][i] ||
            'cdn' + i + '.example',
        ),
      );
      const count = (traffic) => ({ connections: 30, traffic, rx: traffic - 100, tx: 100 });
      // Split integers without losing bytes to rounding. Both the graph and
      // the peer table draw from the same synthetic transfers.
      function distribute(total, rows, key, weight) {
        let remaining = rows.reduce((s, r, i) => s + weight(r, i), 0);
        rows.forEach((r, i) => {
          const w = weight(r, i);
          r[key] = remaining ? Math.round((total * w) / remaining) : 0;
          remaining -= w;
          total -= r[key];
        });
      }
      function timeline(selected, peers, start, end) {
        if (!selected) return null;
        const steps = [6, 9, 12, 15, 20, 30, 45, 60, 90, 120, 180, 300, 600, 900, 1200, 1800, 3600];
        const span = end - start;
        const step = span <= 420 ? 3 : steps.find((s) => 180 * s >= span);
        const points = [];
        const last = step === 3 ? end : Math.floor(end / step) * step;
        const first = step === 3 ? last - Math.floor(span / step) * step : Math.floor(start / step) * step;
        for (let t = first; t <= last; t += step) {
          const age = (last - t) / step - (window.quiet ? 1 : 0);
          if (age >= 62 && age < 70) continue; // No samples, distinct from a quiet poll.
          const pulse = (at, width) => (age < 0 ? 0 : Math.max(0, width - Math.abs(age - at)));
          const rx =
            pulse(118, 3) +
            pulse(89, 6) +
            pulse(84, 2) +
            pulse(43, 2) +
            3 * pulse(30, 4) +
            pulse(25, 3) +
            pulse(2, 4);
          const tx =
            pulse(120, 1) + pulse(98, 2) + 3 * pulse(77, 3) + pulse(31, 2) + pulse(7, 3) + pulse(0, 2);
          points.push({
            t,
            elapsed: age === 0 ? 2.5 : step,
            rx,
            tx,
            newConnections: age === 89 ? 5 : [120, 98, 84, 77, 43, 31, 30, 7, 0].includes(age) ? 1 : 0,
          });
        }
        const fields = ['rx', 'tx', 'newConnections'];
        for (const k of fields)
          distribute(k === 'newConnections' ? selected.connections : selected[k], points, k, (r) => r[k]);
        for (const p of points) {
          const items = peers.map(({ name, key }) => ({ name, key }));
          p.unresolved = {};
          p.other = {};
          for (const k of fields) {
            distribute(p[k], [...items, p.unresolved], k, (r, i) =>
              r === p.unresolved ? 3 : i === (k === 'tx' ? 1 : 0) ? 14 : i < 3 ? 4 : 1,
            );
            items.forEach((r, i) => (peers[i][k] += r[k]));
            p.other[k] = items.slice(5).reduce((s, r) => s + r[k], 0);
          }
          p.peers = items
            .slice(0, 5)
            .filter((r) => r.rx + r.tx)
            .sort((a, b) => b.rx + b.tx - a.rx - a.tx);
        }
        for (const peer of peers) peer.traffic = peer.rx + peer.tx;
        return { step, points };
      }
      const pageStart = (items, offset) =>
        offset < items.length ? offset : Math.floor(Math.max(0, items.length - 1) / 60) * 60;
      const report = (q) => {
        window.observed.push(q);
        if (q.group === 'measured') return siteMeasurements(q);
        const groups = q.group === 'source' ? sources : destinations;
        const scoped = q.browser ? groups.slice(q.browser === 'Google Chrome' ? 1 : 2) : groups;
        const all = scoped.filter((r) => !r.expired);
        const rows = all
          .filter((r) => r.name.includes(q.search || ''))
          .sort(
            (a, b) =>
              (q.desc ? -1 : 1) * (q.sort === 'name' ? a.name.localeCompare(b.name) : a[q.sort] - b[q.sort]),
          );
        let offset = pageStart(rows, q.offset);
        const rank = q.select ? rows.findIndex((r) => r.key === q.select) : offset;
        if (rank >= 0 && (rank < offset || rank >= offset + 60)) offset = Math.floor(rank / 60) * 60;
        const selected = rows[rank] || null;
        const peers = selected
          ? (q.group === 'source' ? destinations : sources)
              .slice(0, selected.peers)
              .map((r) => ({ ...r, tx: 0, rx: 0, newConnections: 0, matches: 1 }))
          : [];
        const start = q.start ?? now - q.span,
          end = q.end ?? now;
        const series = timeline(selected, peers, start, end);
        window.series = series;
        const detailOffset = q.select ? pageStart(peers, q.detailOffset || 0) : 0;
        const total = all.reduce((v, row) => v + row.traffic, 0);
        return {
          browsers,
          browser: q.browser,
          link,
          live: true,
          group: q.group,
          start,
          end,
          timeline: series,
          asOf: now,
          total: all.length,
          filtered: rows.length,
          offset,
          hasMore: rows.length > offset + 60,
          rows: rows.slice(offset, offset + 60),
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
            reasons: { parallel: count(6200000), conflict: count(130000), navigation: count(5455) },
            parallelLeader: { name: 'shop.example', traffic: 6180000 },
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
      // Deliberately reuse a tab token under two profiles and a profile
      // token in two browsers. Only the full key identifies these totals.
      const measured = [
        ['Google Chrome', 'ca11ab1e', '0be1cafe', 'maps.example', 8048564, 39],
        ['Google Chrome', 'fea57e15', '0be1cafe', 'maps.example', 3452789, 16],
        ['Brave Browser', 'ca11ab1e', '0be1cafe', 'news.example', 765241, 23],
        ['Google Chrome', 'ca11ab1e', 'a1337eed', 'mail.example', 98763, 6],
        [
          'Brave Browser',
          'ca11ab1e',
          'd7a6f12b',
          'very-long-hostname-that-may-wrap-on-a-narrow-window.example',
          3845,
          2,
        ],
      ].map(([app, profile, tab, site, rx, requests]) => ({
        app,
        profile: profile.repeat(3),
        tab: tab.repeat(3),
        site,
        rx,
        requests,
        first: now - 260,
        last: now - requests,
      }));
      function measurements(q) {
        window.lastTabQuery = q;
        const scope = measured.filter((r) => !q.browser || r.app === q.browser);
        const rows = scope.filter((r) => !q.profile || r.profile === q.profile);
        const selected = rows.filter((r) => !q.tab || r.tab === q.tab);
        const aggregate = (list) => ({
          tabs: list.length,
          rx: list.reduce((sum, r) => sum + r.rx, 0),
          requests: list.reduce((sum, r) => sum + r.requests, 0),
          profiles: new Set(list.map((r) => r.app + r.profile)).size,
        });
        const profiles = [];
        for (const { app, profile } of scope)
          if (!profiles.some((p) => p.app === app && p.profile === profile))
            profiles.push({
              app,
              profile,
              ...aggregate(scope.filter((r) => r.app === app && r.profile === profile)),
            });
        const r = selected[0];
        const name = r?.profile.startsWith('fea57e15') ? 'charts.example' : 'tiles.example';
        const destinations =
          q.tab && r
            ? [
                { host: name, protocol: 'h2', rx: r.rx - 500, requests: r.requests - 1 },
                { host: 'static.example', protocol: 'h3', rx: 500, requests: 1 },
              ]
            : [];
        return {
          browsers,
          browser: q.browser,
          span: q.span,
          profile: q.profile,
          tab: q.tab && window.wrongTab ? '1'.repeat(24) : q.tab,
          end: now,
          start: now - q.span,
          live: true,
          link,
          summary: aggregate(selected),
          rows: window.wrongApp ? measured : rows,
          destinations,
          profiles,
          truncated: false,
          limited: q.browser === 'Vivaldi' || q.span === 3600,
        };
      }
      function siteMeasurements(q) {
        const tabs = measured
          .filter((r) => !q.browser || r.app === q.browser)
          .filter((r) => !window.expireTab || !r.profile.startsWith('fea57e15'))
          .map((r) => ({ ...r, key: [r.app, r.profile, r.tab].join(':'), matches: r.requests, peers: 1 }));
        const sum = (a, key) => a.reduce((n, r) => n + r[key], 0);
        const all = [...new Set(tabs.map((r) => r.site))].map((name) => {
          const t = tabs.filter((r) => r.site === name);
          return {
            name,
            key: 'site:' + name,
            rx: sum(t, 'rx'),
            matches: sum(t, 'matches'),
            peers: t.length,
            tabs: t.length,
            first: t[0].first,
            last: t[0].last,
          };
        });
        const rows = all.filter((r) => r.name.includes(q.search));
        const selected = rows.find((r) => !q.select || r.key === q.select);
        const details = tabs.filter((t) => t.site === selected?.name);
        if (window.flipRank) details.reverse();
        const selectedTab = details.find((t) => t.key === q.tabKey);
        const hosts = details
          .filter((r) => !q.tabKey || r.key === q.tabKey)
          .map((r) => ({
            name: r.profile.startsWith('fea57e15') ? 'charts.example' : 'tiles.example',
            h3Rx: r.profile.startsWith('fea57e15') ? 500 : 0,
            h3Requests: r.profile.startsWith('fea57e15') ? 1 : 0,
            matches: r.matches,
            rx: r.rx,
          }));
        return {
          browsers,
          browser: q.browser,
          group: 'measured',
          link,
          live: true,
          start: q.start ?? now - q.span,
          end: q.end ?? now,
          asOf: now,
          summary: {
            sites: all.length,
            tabs: tabs.length,
            profiles: new Set(tabs.map((r) => r.app + r.profile)).size,
            rx: sum(tabs, 'rx'),
            requests: sum(tabs, 'requests'),
            destinations: 2,
          },
          rows,
          selected,
          filtered: rows.length,
          total: all.length,
          offset: 0,
          details,
          selectedTab,
          detailOffset: 0,
          detailTotal: details.length,
          hosts,
          hostOffset: 0,
          hostTotal: hosts.length,
        };
      }
      window.webkit = {
        messageHandlers: {
          bridge: {
            postMessage(q) {
              if (q.action === 'siteTrafficTick') {
                clearTimeout(window.tickTimer);
                window.tickDelay = q.delay;
                window.tickTimer = setTimeout(() => window.__siteTrafficTick(q.id), q.delay);
                return;
              }
              if (q.action === 'eventDetail') window.incident = q;
              const data =
                q.action === 'tabTraffic'
                  ? measurements(q)
                  : q.action === 'siteTraffic'
                    ? report(q)
                    : q.action === 'transportReport'
                      ? checks(q)
                      : q.action === 'icons'
                        ? {}
                        : q.action === 'rules'
                          ? f.rules
                          : f.snapshot;
              const reply = () => window.receive({ id: q.id, ok: true, data: structuredClone(data) });
              if (q.action === 'siteTraffic' && window.failSite) {
                window.receive({ id: q.id, ok: false, error: 'Temporary read failure' });
                return;
              }
              if (q.action === 'siteTraffic' && window.holdSite) {
                window.releaseSite = reply;
                return;
              }
              setTimeout(
                reply,
                q.search === 'stale' || q.browser === 'Microsoft Edge' || (q.tab && window.slowTab) ? 250 : 6,
              );
            },
          },
        },
      };
    }, { snapshot, rules });
    await p.setContent(html);
    await p.waitForSelector('#chart svg');
    const click = (a, v) =>
      p
        .locator('[data-act="transport' + a + '"]' + (v == null ? '' : '[data-val="' + v + '"]'))
        .first()
        .click();
    const latest = () => p.evaluate(() => window.observed.at(-1));
    // The page waits briefly after typing, so watch for the search itself.
    const search = async (text) => {
      await p.fill('#stSearch', text);
      await p.waitForFunction((text) => window.observed.at(-1).search === text, text);
    };
    const graph = p.locator('#stGraph');
    const checkSample = async (age = 0, pinned = false) => {
      const expected = await p.evaluate((age) => {
        const { points, step } = window.series;
        const point = points.find((r) => r.t === points.at(-1).t - step * age);
        return [
          point.t,
          rate(point.rx / point.elapsed),
          rate(point.tx / point.elapsed),
          N(point.newConnections),
        ];
      }, age);
      assert.equal(await graph.getAttribute('data-pinned'), String(pinned));
      assert.deepEqual(
        await p.evaluate(() => [
          +document.querySelector('#stGraph').dataset.time,
          ...['#stDown', '#stUp', '#stNew'].map((id) => document.querySelector(id).textContent.trim()),
        ]),
        expected,
      );
    };
    const noPoll = async () => {
      const before = await p.evaluate(() => window.observed.length);
      await p.clock.runFor(6500);
      assert.equal(await p.evaluate(() => window.observed.length), before);
    };
    const ready = async () => {
      await p.waitForSelector('#trBody:not([aria-busy]) #stDetail');
      assert.deepEqual(
        await p.evaluate(() =>
          [
            ...document.querySelectorAll(
              '#transportDialog,.trFrame,.trHead,.trCommands,.trTabs,#trBody,.stView,.stTools,.stDates,#stList,.stGrid,#stDetail,#stGraph,.sgTrace,#stPlot,#stContributors',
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
    const activeView = p.locator('[role=tab][aria-selected=true][tabindex="0"]:focus');
    assert.equal(await activeView.innerText(), 'Connection checks');
    assert.equal(await p.inputValue('#trApp'), 'Google Chrome');
    assert.equal(await p.inputValue('#trSearch'), 'assets.example');
    assert.equal(await p.evaluate(() => window.lastChecks.browser), 'Google Chrome');
    assert.match(await p.innerText('#trInspector'), /Google Chrome/);
    await click('Incident');
    assert.equal(await p.evaluate(() => window.incident.app), 'Google Chrome');
    await p.keyboard.press('Escape');
    await p.keyboard.press('Meta+k');
    await p.locator('#query').fill('site traffic');
    await p.keyboard.press('Enter');
    await ready();
    await p.keyboard.press('Escape');
    await p.evaluate(() => openTransport('sources'));
    // Enter each group at the current choice. Arrows wrap within that group.
    await p.keyboard.press('Tab');
    assert.equal(await activeView.innerText(), 'Request sources');
    await p.keyboard.press('End');
    assert.equal(await activeView.innerText(), 'Controls');
    await p.keyboard.press('ArrowRight');
    assert.equal(await activeView.innerText(), 'Connection checks');
    await p.keyboard.press('ArrowRight');
    await ready();
    assert.equal(await activeView.innerText(), 'Site traffic');
    assert.equal(await p.getByRole('tabpanel', { name: 'Site traffic' }).count(), 1);
    await p.keyboard.press('Tab');
    assert.equal(await p.locator('#trApp:focus').count(), 1);

    // A slow report must not take focus back from the search field.
    const mode = p.locator('[role=radio][aria-checked=true][tabindex="0"]:focus');
    await p.getByRole('radio', { name: 'Sources' }).focus();
    await p.evaluate(() => (window.holdSite = true));
    await p.keyboard.press('ArrowLeft');
    assert.equal(await mode.innerText(), 'Measured');
    await p.keyboard.press('Tab');
    await p.evaluate(() => {
      window.holdSite = false;
      window.releaseSite();
    });
    await ready();
    await p.keyboard.press('ArrowRight');
    assert.equal(await p.locator('#stSearch:focus').count(), 1);
    assert.equal((await latest()).group, 'measured');
    await p.keyboard.press('Shift+Tab');
    assert.equal(await mode.innerText(), 'Measured');
    await p.keyboard.press('Home');
    await ready();
    await p.clock.runFor(3300);
    assert.equal(await mode.innerText(), 'Sources');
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
    assert(await graph.isVisible());
    await checkSample();
    assert.equal(await p.locator('#sgDrawing i').count(), 1);
    assert.equal(await p.locator('#sgDrawing .sg-rx polyline').count(), 2);
    assert.equal(await p.evaluate(() => sgRate(0.25)), '<1 B/s');
    assert.match(await p.innerText('#stContributors'), /images\.example/);
    assert.match(await p.innerText('#stContributors'), /Unresolved/i);
    const plot = await p.locator('#stPlot').boundingBox();
    await p.mouse.move(plot.x + plot.width / 2, plot.y + plot.height / 2);
    await checkSample(70);
    await p.mouse.down();
    await p.mouse.up();
    await p.mouse.move(0, 0);
    await checkSample(70, true);
    await p.keyboard.press('ArrowRight');
    await checkSample(61, true); // Skip the eight missing polls.
    // Isolate each kind of peak. The last poll covers 2.5 seconds.
    for (const [metric, age] of [
      ['rx', 30],
      ['tx', 77],
      ['newConnections', 89],
    ]) {
      await p.click(`[data-peak="${metric}"]`);
      await checkSample(age, true);
      if (metric === 'tx')
        assert.match(await p.innerText('#stContributors'), /assets\.example.*images\.example/s);
    }
    await p.click('#stLatest');
    await checkSample();
    if (process.argv.includes('--preview')) {
      await p.click('#stPeak');
      await p.mouse.move(0, 0);
      await p.screenshot({ path: path.join(__dirname, 'site-traffic-spike.png') });
      await p.click('#stLatest');
    }
    await p.focus('#stPlot');
    await p.keyboard.press('ArrowLeft');
    await checkSample(1, true);
    await p.keyboard.press('Space');
    await checkSample();
    await p.keyboard.press('Enter');
    await checkSample(0, true);
    await p.keyboard.press('End');
    await checkSample();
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
    await checkSample();
    assert.match(await p.innerText('#stContributors'), /shop\.example/);
    await search('missing');
    await ready();
    assert.equal(await p.locator('.stRow').count(), 0);
    assert(await graph.isHidden());
    await click('SiteClear');
    await ready();
    await p.selectOption('#stSpan', '420');
    await ready();
    assert.equal((await latest()).span, 420);
    await p.fill('#stStart', '2026-02-29 19:10:31');
    await noPoll();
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
    assert(await p.isHidden('#stLive'));
    await noPoll();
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
    for (const width of [1281, 1225, 1180, 1090, 1030, 880, 760]) {
      await p.setViewportSize({ width, height: 600 });
      await ready();
      const singleLine = await p.locator('#trTitle').evaluate(
        (e) => e.clientHeight <= Math.ceil(parseFloat(getComputedStyle(e).lineHeight)),
      );
      assert.ok(singleLine, 'Browser activity title wrapped at ' + width);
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
    await search('stale');
    await click('Tab', 'sources');
    await p.waitForTimeout(300);
    assert.equal(await p.locator('#stDetail').count(), 0);
    assert.equal(await p.locator('.trSources').count(), 1);
    await p.keyboard.press('Escape');
    await p.evaluate(() => openTransport('traffic'));
    await ready();
    await p.setViewportSize({ width: 1336, height: 864 });
    await p.click('button.stMetric[data-val="shared"]');
    assert.match(
      await p.innerText('#stNote'),
      /Parallel sockets.*Competing names.*Direct visits.*shop\.example/s,
    );
    assert.match(await p.innerText('#stNote'), /stay unassigned/);
    if (process.argv.includes('--preview'))
      await p.screenshot({ path: path.join(__dirname, 'site-shared.png') });
    await click('SiteGroup', 'measured');
    await ready();
    assert.equal((await latest()).sort, 'rx');
    assert(await graph.isHidden());
    assert.equal(await p.locator('.stOverview').count(), 0);
    assert.match(await p.innerText('#stSummary'), /Measured downloads/i);
    assert.match(
      await p.innerText('#stDetail'),
      /maps.example.*CA11AB1E.*FEA57E15.*tiles.example.*charts.example/s,
    );
    await p.fill('#stStart', '2026-12-20 19:10:31');
    await p.fill('#stEnd', '2026-12-20 19:20:31');
    await click('SiteSession', 1);
    await ready();
    assert.equal(await p.inputValue('#stStart'), '2026-12-20 19:10:31');
    assert.equal(await p.inputValue('#stEnd'), '2026-12-20 19:20:31');
    await p.selectOption('#stSpan', '420');
    await ready();
    const pinnedTab = (await latest()).tabKey;
    assert(pinnedTab.startsWith('Google Chrome:fea57e15'));
    assert.doesNotMatch(await p.innerText('#stDetail'), /tiles.example/);
    assert.match(await p.innerText('#stDetail'), /charts.example.*HTTP\/3 500 B/s);
    if (process.argv.includes('--preview'))
      await p.screenshot({ path: path.join(__dirname, 'site-measured.png') });
    for (const width of [1336, 1100, 1030, 880, 760]) {
      await p.setViewportSize({ width, height: 620 });
      await ready();
    }
    await p.evaluate(() => (window.flipRank = true));
    await p.clock.runFor(3800);
    assert.equal((await latest()).tabKey, pinnedTab);
    assert.equal(await p.locator('.msTab').first().getAttribute('aria-pressed'), 'true');
    assert.doesNotMatch(await p.innerText('#stDetail'), /tiles.example/);
    await p.evaluate(() => (window.expireTab = true));
    await p.clock.runFor(3800);
    assert.match(await p.innerText('#stDetail'), /session has left/);
    assert.equal(await p.locator('#stDetail .tmDest').count(), 0);
    await click('SiteAllSessions');
    await ready();
    assert.match(await p.innerText('#stDetail'), /tiles.example/);
    await click('SiteSession', 0);
    await ready();
    await p.selectOption('#trApp', 'Vivaldi');
    await ready();
    assert.equal((await latest()).tabKey, undefined);
    assert.match(await p.innerText('#stRows'), /No measured downloads/);
    await p.selectOption('#trApp', '');
    await ready();
    await click('SiteGroup', 'source');
    await ready();
    assert.equal((await latest()).sort, 'traffic');
    assert(await graph.isVisible());
    await click('Tab', 'tabs');
    await noPoll();
    const measuredReady = async () => {
      await p.waitForSelector('#tmDetail:not([aria-busy]) .tmDest');
      assert.deepEqual(
        await p.evaluate(() =>
          [
            ...document.querySelectorAll(
              '#transportDialog,.trFrame,.trHead,.trCommands,.trTabs,#trBody,.tmTools,.tmSplit,#tmList,#tmDetail,.tmColumns',
            ),
          ]
            .filter((el) => el.scrollWidth > el.clientWidth + 1)
            .map((el) => el.id || el.className),
        ),
        [],
      );
    };
    const tabQuery = () => p.evaluate(() => window.lastTabQuery);
    await measuredReady();
    assert.equal(await p.locator('#tmList button').count(), 5);
    assert.equal(await p.locator('#tmProfile option').count(), 4);
    assert.match(await p.innerText('#tmDetail'), /tiles\.example/);
    assert.match(await p.innerText('#tmDetail'), /Profile CA11AB1E/);
    assert.match(await p.innerText('#tmDetail'), /8,048,564/);
    assert.equal((await tabQuery()).end, Date.parse('2026-12-20T19:21:20-05:00') / 1000);
    assert.equal((await tabQuery()).span, 300);
    for (const width of [1336, 1100, 1030, 880, 760]) {
      await p.setViewportSize({ width, height: 620 });
      await measuredReady();
    }
    await click('Measure', 1);
    await measuredReady();
    assert.match(await p.innerText('#tmDetail'), /charts\.example/);
    assert.equal((await tabQuery()).profile, 'fea57e15'.repeat(3));
    await p.keyboard.press('ArrowDown');
    await measuredReady();
    assert.equal((await tabQuery()).browser, 'Brave Browser');
    assert.equal((await tabQuery()).profile, 'ca11ab1e'.repeat(3));
    assert.match(await p.innerText('#tmDetail'), /news\.example/);
    await p.selectOption('#tmProfile', '0');
    await measuredReady();
    assert.equal(await p.inputValue('#trApp'), 'Google Chrome');
    assert.equal(await p.locator('#tmList button').count(), 2);
    await p.selectOption('#tmSpan', '3600');
    await measuredReady();
    assert.equal((await tabQuery()).span, 3600);
    assert.match(await p.innerText('.stAbout'), /Some responses may be missing/);
    await p.evaluate(() => (window.wrongTab = true));
    await click('Measure', 1);
    await p.waitForSelector('#tmDetail [role=alert]');
    assert.equal(await p.locator('.tmDest').count(), 0);
    await p.evaluate(() => (window.wrongTab = false));
    await click('Reload');
    await measuredReady();
    await p.evaluate(() => (window.slowTab = true));
    await click('Measure', 0);
    await p.evaluate(() => (window.slowTab = false));
    await p.selectOption('#trApp', 'Brave Browser');
    await measuredReady();
    await p.waitForTimeout(300);
    assert.equal(await p.inputValue('#tmProfile'), '');
    assert.match(await p.innerText('#tmDetail'), /news\.example/);
    await p.evaluate(() => (window.wrongApp = true));
    await click('Reload');
    await p.waitForSelector('#trBody [role=alert]');
    assert.equal(await p.locator('#tmList').count(), 0);
    await p.evaluate(() => (window.wrongApp = false));
    await p.selectOption('#trApp', 'Vivaldi');
    await p.waitForSelector('.trEmpty');
    assert.match(await p.innerText('.trEmpty'), /Start measuring/);
    assert.match(await p.innerText('.stAbout'), /Some responses may be missing/);
    await p.selectOption('#trApp', 'Microsoft Edge');
    await click('Tab', 'sources');
    await p.waitForSelector('.trSources');
    assert.equal(await p.locator('#tmDetail').count(), 0);

    // New traffic moves the inspected site from page two to the top of page one.
    await p.evaluate(() => openTransport('traffic', null, 'Google Chrome'));
    await ready();
    assert.equal((await latest()).span, 420);
    assert.equal(await p.getAttribute('#stLive', 'aria-label'), 'Pause live updates');
    await click('SitePage', 'next');
    await ready();
    await p.locator('.stRow', { hasText: 'source-63.example' }).click();
    await ready();
    const key = 'site:source-63.example';
    assert.equal((await latest()).select, key);
    const end = await p.inputValue('#stEnd');
    await p.evaluate(() => {
      document.getElementById('stDetail').scrollTop = 120;
      window.changeSite(63, { rx: 4194304, connections: 42 });
    });
    await p.clock.runFor(3300);
    await ready();
    const live = await latest();
    assert.equal(live.browser, 'Google Chrome');
    assert.equal(live.select, key);
    assert.equal(live.span, 420);
    assert.notEqual(await p.inputValue('#stEnd'), end);
    assert.match(await p.innerText('#stRow-0:focus[aria-pressed=true]'), /source-63\.example/);
    assert.match(await p.innerText('#stDetail'), /source-63\.example.*4\.00 MiB.*42 attributed/s);
    assert.equal(await p.locator('#stDetail').evaluate((n) => n.scrollTop), 120);
    await checkSample();
    assert.match(await p.innerText('#stContributors'), /Other/i);

    // A gap in activity leaves the same site pinned without showing stale numbers.
    await p.focus('#stSearch');
    await p.evaluate(() => window.changeSite(63, { expired: true }));
    await p.clock.runFor(3300);
    assert.equal((await latest()).offset, 0);
    assert.equal(await p.locator('.stRow[aria-pressed=true], #stDetail .stPair').count(), 0);
    assert(await graph.isHidden());
    assert.match(await p.innerText('#stDetail'), /source-63\.example/);
    assert.equal(await p.locator('#stSearch:focus').count(), 1);
    await p.selectOption('#stSpan', '900');
    await ready();
    assert.equal((await latest()).select, key);
    assert.match(await p.innerText('#stDetail'), /source-63\.example/);

    // A slow read cannot start a second poll or replace a paused inspection.
    await p.evaluate(() => {
      window.holdSite = true;
      window.changeSite(63, { expired: false, connections: 43 });
    });
    await p.clock.runFor(3300);
    await noPoll();
    await p.click('#stLive');
    assert.equal(await p.getAttribute('#stLive', 'aria-label'), 'Resume live updates');
    await p.evaluate(() => {
      window.holdSite = false;
      window.releaseSite();
    });
    await noPoll();
    assert.equal(await p.locator('#stDetail .stPair').count(), 0);
    await p.click('#stLive');
    await ready();
    assert.equal((await latest()).select, key);
    assert.match(await p.innerText('#stDetail'), /source-63\.example.*43 attributed/s);

    // A failed tick keeps the last good reading, then catches up on its own.
    await p.evaluate(() => {
      window.failSite = true;
      window.changeSite(63, { connections: 44 });
    });
    await p.clock.runFor(3300);
    assert.match(await p.textContent('#trState'), /Retrying/);
    assert.match(await p.innerText('#stDetail'), /43 attributed/);
    await p.evaluate(() => (window.failSite = false));
    await p.clock.runFor(10300);
    assert.match(await p.textContent('#trState'), /Live/);
    assert.match(await p.innerText('#stDetail'), /source-63\.example.*44 attributed/s);

    // A browser covering the Mac window can hide the document from WebKit.
    await p.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('visibilitychange'));
      window.changeSite(63, { connections: 45 });
    });
    await p.clock.runFor(3300);
    assert.match(await p.innerText('#stDetail'), /source-63\.example.*45 attributed/s);
    await p.evaluate(() => delete document.hidden);

    // A slow opening read delays the next poll. Follow the host timer and
    // verify that the series moves forward while the pin stays at its time.
    await p.evaluate(() => {
      window.holdSite = true;
      openTransport('traffic');
    });
    await p.clock.runFor(500);
    await p.evaluate(() => {
      window.holdSite = false;
      window.releaseSite();
    });
    await ready();
    await p.click('#stPeak');
    await checkSample(30, true);
    const [delay, lastPoint] = await p.evaluate(() => {
      window.quiet = true;
      window.changeSite(0, {});
      return [window.tickDelay, window.series.points.at(-1).t];
    });
    assert.ok(delay >= 5000);
    await p.clock.runFor(delay + 300);
    assert.equal(await p.evaluate(() => window.series.points.at(-1).t), lastPoint + 3);
    await checkSample(31, true);
    await p.click('#stLatest');
    await checkSample();
    assert.match(await p.innerText('#sgLast'), /Last active/);
    await p.click('#sgLast');
    await checkSample(1, true);
    await p.locator('.stRow', { hasText: 'source-63.example' }).click();
    await ready();
    await checkSample();
    await p.focus('#stPlot');
    await p.keyboard.press('Home');
    await checkSample(140, true);
    await p.evaluate(() => window.changeSite(63, {}));
    await p.clock.runFor(3300);
    await checkSample();
    // A busy interval can still have no defensibly assigned bytes.
    await p.evaluate(() => {
      window.changeSite(63, { rx: 0, tx: 0, connections: 0, sharedConnections: 4 });
    });
    await p.clock.runFor(3300);
    assert.equal(await p.innerText('#stDown'), '—');
    assert.match(await p.innerText('#stContributors'), /Only shared activity/);
    assert(await p.isDisabled('#stPeak'));
    await p.keyboard.press('Escape');
    await noPoll();
    assert.deepEqual(errors, []);
    console.log(
      'Site traffic passed. Verified measured site and session filtering, shared reasons, per-site rates, peak contributors, pinned samples, live updates, pause and resume, browser selection, alert identity, tab and profile isolation, sorting, filters, keyboard, pivots, pagination, exact local dates, stale results and narrow layouts.',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
