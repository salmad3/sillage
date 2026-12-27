const { chromium } = require('playwright-core');
const path = require('node:path'),
  fs = require('node:fs'),
  os = require('node:os');
const assert = require('node:assert/strict'),
  { pathToFileURL } = require('node:url');
const root = __dirname,
  fixture = require('./fixture.json');

function executable() {
  const override =
    process.env.MACSCOPE_CHROMIUM || process.env.CHROME_PATH || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  if (override) return override;
  const candidates = [chromium.executablePath()];
  const cache = process.env.PLAYWRIGHT_BROWSERS_PATH || path.join(os.homedir(), 'Library/Caches/ms-playwright');
  if (fs.existsSync(cache)) {
    const versions = fs.readdirSync(cache).filter((v) => v.startsWith('chromium_headless_shell-'));
    for (const version of versions.sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))) {
      const arch = process.platform === 'darwin' ? 'mac-' + process.arch : 'linux64';
      candidates.push(path.join(cache, version, 'chrome-headless-shell-' + arch, 'chrome-headless-shell'));
    }
  }
  for (const base of ['/Applications', path.join(os.homedir(), 'Applications')]) {
    for (const app of ['Google Chrome', 'Chromium'])
      candidates.push(path.join(base, app + '.app', 'Contents/MacOS', app));
  }
  return candidates.find((p) => fs.existsSync(p)); // Otherwise use Playwright's default browser.
}

// Injected before loading the packed app. No real app data, clipboard or native actions.
function mockBridge(f) {
  const qa = (window.__qa = { requests: [], errors: [], waiting: 0 });
  const s = f.snapshot,
    shortSeries = s.series;
  // Received errors alone would put the second interface ahead of the first.
  Object.assign(s.sample.interfaces[0], { rxErrors: 1, txErrors: 100 });
  Object.assign(s.sample.interfaces[1], { rxErrors: 2, txErrors: 0 });
  s.menuBar = false;
  s.alertSnapshots = { mode: 'totals', count: 2, limit: 256, skipped: false, revision: 0, seconds: s.retention };
  function matches(row, m) {
    return (
      (!m.app || row.app === m.app) &&
      (!m.remote || row.remote === m.remote) &&
      (!m.scope || row.scope === m.scope) &&
      (!m.onlyNew || !row.reviewed) &&
      (!m.search || JSON.stringify(row).toLowerCase().includes(m.search.toLowerCase()))
    );
  }
  // Use the real fixture aggregates for period comparisons. Narrow rows and
  // chart samples for drilldowns without duplicating engine accounting here.
  function investigate(m) {
    if (m.app && !m.remote && (!m.scope || m.scope === 'Internet') && !m.search) {
      for (const group of f.triage.groups) {
        const evidence = (m.scope ? f.publicEvidence : f.reviewEvidence)[group.key];
        if (group.app === m.app && evidence.start === m.start && evidence.end === m.end) return evidence;
      }
    }
    const r = structuredClone(m.start < f.investigate.start ? f.investigateLong : f.investigate);
    r.start = m.start;
    r.end = m.end;
    const within = (t) => t >= m.start && t <= m.end;
    r.series = r.series.filter((p) => within(p.t));
    r.signals = r.signals.filter((n) => within(n.t) && (!m.app || n.app === m.app));
    r.flows = r.flows.filter((row) => row.first <= m.end && row.last >= m.start && matches(row, m));
    if (m.app || m.remote || m.scope || m.search) {
      const apps = new Set(r.flows.map((row) => row.app)),
        remotes = new Set(r.flows.map((row) => row.remote));
      if (m.app) apps.add(m.app);
      r.apps = r.apps.filter((row) => apps.has(row.app));
      r.processes = r.processes.filter((row) => apps.has(row.app));
      r.destinations = r.destinations.filter((row) => remotes.has(row.remote));
      r.basis = 'sockets';
    }
    return r;
  }
  // Reuse the engine's synthetic groups. A single event review can leave a
  // group in a lower priority tier, while undo restores its original evidence.
  function triage(m = {}, limit = 40) {
    const span = Math.min(Math.max(m.span ?? s.retention, 1), s.retention);
    const offset = Math.max(m.offset || 0, 0);
    const query = (m.search || '').trim().toLowerCase();
    const pending = new Set(f.signals.rows.filter((n) => !n.reviewed && n.t >= s.now - span).map((n) => n.id));
    const counts = { urgent: 0, review: 0, info: 0 };
    const priorityByApp = {};
    const all = [];
    let noteCount = 0;
    for (const group of f.triage.groups) {
      if (m.app && group.app !== m.app) continue;
      const notes = group.notes.filter((n) => pending.has(n.id));
      if (!notes.length) continue;
      const kinds = [...new Set(notes.map((n) => n.kind))];
      const has = (kind) => kinds.includes(kind);
      let level = group.level;
      if (notes.length !== group.notes.length) {
        if (has('burst') && ['spread', 'listen'].some(has)) level = 'urgent';
        else if (['burst', 'upload', 'spread', 'listen'].some(has) || (has('cpu') && has('ram'))) level = 'review';
        else level = 'info';
      }
      const fields = [group.app, level, ...notes.flatMap((n) => [n.kind, n.title, n.body, n.level])];
      if (query && !fields.some((v) => v.toLowerCase().includes(query))) continue;
      counts[level]++;
      noteCount += notes.length;
      if (level === 'urgent' || (level === 'review' && !priorityByApp[group.app]))
        priorityByApp[group.app] = level;
      const key = notes[0].t + '-' + notes[0].id;
      all.push({ ...group, key, first: notes[0].t, last: notes.at(-1).t, level, kinds, notes });
    }
    const rank = { urgent: 0, review: 1, info: 2 };
    all.sort((a, b) => rank[a.level] - rank[b.level] || b.last - a.last || b.notes.at(-1).id - a.notes.at(-1).id);
    const filtered = all.filter((g) => !m.level || m.level === 'all' || m.level === g.level);
    return {
      ...f.triage,
      span,
      counts,
      noteCount,
      priorityByApp,
      total: all.length,
      filteredTotal: filtered.length,
      groups: filtered.slice(offset, offset + limit),
      offset,
      hasMore: filtered.length > offset + limit,
      live: s.live,
      enabled: Object.values(f.rules.rules).filter((rule) => rule.enabled).length,
      coverage: s.sample ? Math.min(f.triage.coverage, s.retention) : 0,
      baselineApps: s.live ? f.triage.baselineApps : 0,
      baselineReady: s.live ? f.triage.baselineReady : 0,
      ...(!s.sample && { coverage15m: 0, detailCoverage15m: 0, samples15m: 0 }),
    };
  }
  function mark(ids, value) {
    const changed = new Set(
      f.signals.rows.filter((n) => ids.includes(n.id) && Boolean(n.reviewed) !== value).map((n) => n.id),
    );
    const reports = [f.investigate, f.investigateLong, ...Object.values(f.reviewEvidence)];
    for (const rows of [f.signals.rows, s.signals, ...reports.map((r) => r.signals)]) {
      for (const note of rows) if (changed.has(note.id)) note.reviewed = +value;
    }
    s.new = f.signals.rows.filter((n) => !n.reviewed).length;
    s.triage = triage({}, 5);
    return { updated: changed.size };
  }
  function handle(m) {
    switch (m.action) {
      case 'pause':
      case 'resume':
        s.live = m.action === 'resume';
        s.triage = triage({}, 5);
        return s;
      case 'clear':
        if (qa.failClear) throw Error('History is busy. Try again.');
        for (const name of ['connections', 'processes', 'totals', 'signals'])
          f[name] = { ...f[name], rows: [], total: 0 };
        s.sample = null;
        s.live = false;
        return Object.assign(s, {
          apps: [],
          new: 0,
          series: [],
          signals: [],
          triage: triage({}, 5),
          preferences: { pins: [], saved: [] },
        });
      case 'liveGraph':
        return { epoch: s.epoch, points: [] };
      case 'snapshot':
        s.span = m.span;
        s.series = !s.sample ? [] : m.span > 300 ? f.snapshotLong.series : shortSeries;
        return s;
      case 'history': {
        const rows = f[m.view].rows.filter((row) => matches(row, m));
        return { rows: rows.slice(m.offset, m.offset + 150), total: rows.length, offset: m.offset, span: m.span };
      }
      case 'eventDetail':
        if (!f.cases[m.note]) throw Error('Event not found');
        return f.cases[m.note];
      case 'investigate':
        return investigate(m);
      case 'identity':
        if (m.pid !== f.identity.pid || m.started !== f.identity.started)
          throw Error('Unexpected process identity');
        return f.identity;
      case 'demoTrace':
      case 'pickTrace':
        return f.trace;
      case 'icons':
        return {};
      case 'triage':
        return triage(m);
      case 'ackGroup':
        if (
          !Array.isArray(m.ids) ||
          !m.ids.length ||
          !m.ids.every(Number.isInteger) ||
          typeof m.value !== 'boolean'
        )
          throw Error('Invalid group review request');
        return mark(m.ids, m.value);
      case 'review':
        mark([m.note], m.value);
        return true;
      case 'retention':
        s.retention = +m.seconds;
        s.alertSnapshots.seconds = s.retention;
        s.triage = triage({}, 5);
        return s;
      case 'alertSnapshots':
        if (m.clear || m.mode === 'off') s.alertSnapshots.count = 0;
        if (m.mode) s.alertSnapshots.mode = m.mode;
        s.alertSnapshots.revision++;
        return s;
      case 'preferences':
        for (const key of ['pins', 'saved']) if (key in m) s.preferences[key] = m[key];
        return s.preferences;
      case 'rules':
        if (m.reset) f.rules.rules = structuredClone(f.rules.defaults);
        else if (m.rules) Object.assign(f.rules.rules, m.rules);
        s.triage = triage({}, 5);
        return f.rules;
      case 'menuBar':
        s.menuBar = m.enabled;
        return s.menuBar;
      case 'onClose':
        s.onClose = m.mode;
        return s.onClose;
      case 'layout':
        s.layout = m.layout;
        return s.layout;
      case 'appearance':
        s.appearance = m.mode;
        return s.appearance;
      case 'copy':
      case 'saveReport':
        return true;
      default:
        throw Error('Unexpected bridge request ' + m.action);
    }
  }
  window.webkit = {
    messageHandlers: {
      bridge: {
        postMessage(message) {
          const m = structuredClone(message);
          qa.requests.push(structuredClone(m));
          let result;
          try {
            result = { id: m.id, ok: true, data: structuredClone(handle(m)) };
          } catch (e) {
            qa.errors.push(e.message);
            result = { id: m.id, ok: false, error: e.message };
          }
          qa.waiting++;
          setTimeout(() => {
            window.receive(result);
            qa.waiting--;
          }, 12);
        },
      },
    },
  };
}

(async () => {
  const browser = await chromium.launch({ headless: true, executablePath: executable() });
  try {
    const page = await browser.newPage({ viewport: { width: 1340, height: 875 } });
    const errors = [];
    page.on('pageerror', (e) => {
      console.log('ERROR', String(e));
      errors.push(String(e));
    });
    let cancel = false;
    const dialogs = [];
    page.on('dialog', (d) => {
      dialogs.push(d.message());
      return cancel ? d.dismiss() : d.accept();
    });
    page.setDefaultTimeout(5000);
    await page.route(/^https?:/, (route) => {
      errors.push('Unexpected network request');
      return route.abort();
    });
    await page.addInitScript(mockBridge, fixture);
    await page.goto(pathToFileURL(path.resolve(root, '../scope/index.html')).href);
    const shot = async (name) => {
      await page.waitForTimeout(140);
      await page.screenshot({ path: path.join(root, name + '.png') });
    };
    const button = (a, v, prefix = '') =>
      page
        .locator(
          prefix +
            '[data-act="' +
            a +
            '"]' +
            (v === undefined ? '' : '[data-val="' + encodeURIComponent(v) + '"]'),
        )
        .first();
    const click = async (a, v, prefix) => {
      await button(a, v, prefix).click();
      await page.waitForTimeout(85);
      await page.waitForFunction(() => !window.__qa.waiting);
    };
    const nav = async (key) => {
      if (['apps', 'flows', 'links'].includes(key)) {
        if (!(await page.locator('.bench').count())) await click('nav', 'overview', 'aside ');
        await click('deskTab', key);
        if (key !== 'links') await click('deskFilter');
      } else await click('nav', key, 'aside ');
    };
    const count = () => page.locator('#content tbody tr').count();
    const checkMenuFocus = async (menu) => {
      const ring = await page.locator(menu + ' button:focus-visible').evaluate((button) => {
        const style = getComputedStyle(button);
        return [style.outlineStyle, style.outlineWidth, style.outlineOffset];
      });
      assert.deepEqual(ring, ['solid', '2px', '-2px'], menu + ' needs an inset focus ring');
    };
    const status = () => page.locator('#status').innerText();
    // Deliver an in-flight snapshot just before the bridge confirms a setting.
    const pollOnClick = (a, v) =>
      button(a, v).evaluate((b) => b.addEventListener('click', () => refresh(), { once: true }));
    // A second host tick while a snapshot is pending must share the first read.
    const backgroundReads = async () => {
      const result = await page.waitForFunction(() => {
        if (reading) return false;
        const count = () => window.__qa.requests.filter((m) => m.action === 'snapshot').length;
        const before = count();
        window.__backgroundRefresh();
        window.__backgroundRefresh();
        return { reads: count() - before };
      });
      await page.waitForFunction(() => !reading);
      return (await result.jsonValue()).reads;
    };
    // A slow machine can take longer than click() waits to show the reply.
    const notice = (text) => page.locator('#toast', { hasText: text }).waitFor({ timeout: 5000 });
    const last = (a) =>
      page.evaluate((action) => window.__qa.requests.filter((m) => m.action === action).at(-1), a);
    const csv = async (expected, field) => {
      const previous = await last('saveReport');
      await click('exportPage');
      const report = await last('saveReport');
      assert(report && report.id !== previous?.id, 'Expected a new export');
      assert.equal(report.format, 'csv');
      const lines = report.text.trimEnd().split(/\r?\n/);
      assert.equal(lines.length, expected + 1, 'CSV row count');
      assert(lines[0].includes('"' + field + '"'), lines[0]);
      assert.doesNotMatch(lines[0], /"(?:id|spark)"/);
    };

    await page.waitForSelector('#chart svg');
    await shot('overview');
    // A refresh must preserve the identity behind row actions and close on Escape.
    const firstRow = page.locator('#content tbody tr').first();
    await firstRow.press('Shift+F10');
    await page.waitForSelector('#actionsMenu');
    const selectedLabel = await page.innerText('#actionsMenu .actionTitle');
    await page.evaluate(() => refresh());
    assert.equal(await page.innerText('#actionsMenu .actionTitle'), selectedLabel);
    await page.keyboard.press('ArrowDown');
    await checkMenuFocus('#actionsMenu');
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#actionsMenu').count(), 0);
    await firstRow.click({ button: 'right' });
    await page.waitForSelector('#actionsMenu');
    await page.getByRole('menuitem', { name: 'Copy app name' }).click();
    assert.equal((await last('copy')).text, selectedLabel);
    await click('peerScope', 'external');
    assert.equal(await button('peerScope', 'external').getAttribute('aria-pressed'), 'true');
    await click('peerScope', 'all');
    // The UI distinguishes unavailable measurements from known zeroes.
    assert(
      await page.evaluate(() => {
        const missing = { t: 3, down: 0, coverage: 0, detailedCoverage: 0 };
        const valid = { t: 0, down: 0, coverage: 3, detailedCoverage: 3 };
        const segments = sampleSegments([valid, missing, { ...valid, t: 6 }], 3, (p) =>
          metricAvailable(p, 'down'),
        );
        return (
          segments.length === 2 &&
          segments.every((g) => g.length === 1) &&
          isUdpBinding({ proto: 'UDP', remote: '*', peer: false, lport: 51820 }) &&
          !isUdpBinding({ proto: 'UDP', remote: '*', peer: false, lport: 0 }) &&
          !isUdpBinding({ proto: 'TCP', remote: '*', peer: false, lport: 80 })
        );
      }),
    );
    const checks = await page.evaluate((r) => {
      const results = (a) => {
        const node = document.createElement('section');
        node.innerHTML = compareBox(a);
        return [...node.querySelectorAll('.comparison b')].map((n) => n.textContent);
      };
      const gap = results({ ...r, previous: { ...r.previous, detailedCoverage: 0 } });
      const none = results({ ...r, previous: { ...r.previous, coverage: 0, detailedCoverage: 0 } });
      return [gap, none];
    }, fixture.investigate);
    assert(checks[0].slice(0, 2).every((n) => n !== '—'));
    assert(checks[0].slice(2).every((n) => n === '—'));
    assert(checks[1].every((n) => n === '—'));

    assert((await page.locator('#content svg.spark').count()) > 0);
    await click('inspect');
    assert(await page.locator('#inspector .selectedName').count());
    await click('solo');
    await page.waitForSelector('#sharedPlot svg');
    assert.equal(await page.locator('.soloName button').innerText(), fixture.snapshot.apps[0].app);
    assert.equal(await last('pause'), undefined);
    await click('solo');
    await click('expandItem');
    await shot('detail');
    await click('dtab', 'processes');
    await click('closeDrawer');
    await click('freeze');
    assert.equal(await status(), 'Frozen');
    assert.equal(await backgroundReads(), 1);
    assert.equal(await status(), 'Frozen');
    assert.match(await page.innerText('#notices'), /Monitoring continues/);
    assert.equal(await last('pause'), undefined);
    await click('freeze');
    assert.equal(await status(), 'Live');
    await click('arrange', undefined, '#tape ');
    await click('setTrack', 'cpu');
    await click('setTrack', 'peers');
    assert.equal(await page.locator('#values strong').count(), 4);
    await click('projection', 'flat');
    assert.equal((await last('layout')).layout.project, 'flat');
    await click('layoutReset');
    await page.keyboard.press('Escape');
    await page.locator('#sash').press('ArrowLeft');
    assert.equal((await last('layout')).layout.split, 35);
    await page.locator('#timeSash').press('ArrowDown');
    assert.equal((await last('layout')).layout.height, 256);
    await click('pane', 'system', '#inspector ');
    assert.equal(await page.locator('#content tr[aria-current]').count(), 0);
    await page.locator('details[data-vital=cpu] summary').click();
    assert((await page.locator('details[data-vital=cpu]').getAttribute('open')) !== null);
    await click('pane', 'selection', '#inspector ');
    assert.equal(await page.locator('#content tr.chosen[aria-current=true]').count(), 1);
    await page.locator('#chart').press('ArrowLeft');
    assert(await page.isVisible('#stamp'));
    await page.locator('#chart').press('Escape');
    await page.locator('#content tbody tr').first().press('ArrowDown');
    assert(
      await page
        .locator('#content tbody tr')
        .nth(1)
        .evaluate((n) => n.classList.contains('chosen')),
    );
    // Drag a range and verify a distinct peak drilldown centers on the busiest sample.
    const box = await page.locator('#sharedPlot').boundingBox();
    await page.mouse.move(box.x + box.width * 0.25, box.y + box.height * 0.5);
    await page.mouse.down();
    await page.mouse.move(box.x + box.width * 0.75, box.y + box.height * 0.5, { steps: 8 });
    await page.mouse.up();
    await page.waitForSelector('.comparisons');
    const range = await last('investigate');
    assert(range.end > range.start && range.end - range.start < 300);
    await nav('overview');
    await click('trackPeak', 'down');
    await page.waitForSelector('.comparisons');
    const peak = fixture.snapshot.series.reduce((a, b) => (a.down > b.down ? a : b));
    const peakRange = await last('investigate');
    assert(peakRange.start <= peak.t && peak.t <= peakRange.end && peakRange.end - peakRange.start < 300);
    await click('exPeriod', '300');
    await page.waitForSelector('.breakdown');
    assert.equal((await last('investigate')).start, fixture.investigate.start);
    await page.waitForSelector('#content #chart svg');
    await shot('explorer');
    await csv(await count(), 'kind');
    await click('extab', 'map');
    assert((await page.locator('.ribbon').count()) > 1);
    await page.locator('.ribbon').first().press('Enter');
    await page.waitForSelector('.focusTags');
    assert((await last('investigate')).remote);
    await click('exBack');
    await click('extab', 'changes');
    assert.equal(await count(), fixture.investigate.changes.length);
    await click('extab', 'newDestinations');
    assert.equal(await count(), fixture.investigate.newDestinations.length);
    await click('extab', 'apps');
    assert.equal(await count(), fixture.investigate.apps.length);
    await click('inspect');
    assert.equal((await last('investigate')).app, fixture.investigate.apps[0].app);
    await click('inspect');
    assert((await last('investigate')).remote);
    await click('exBack');
    assert(!(await last('investigate')).remote);
    await click('exBack');
    assert(!(await last('investigate')).app);
    for (const kind of ['destinations', 'processes', 'flows']) {
      await click('extab', kind);
      assert.equal(await count(), fixture.investigate[kind].length, kind);
    }
    await csv(await count(), 'remote');
    await click('extab', 'signals');
    assert.equal(await page.locator('#content .signal').count(), fixture.investigate.signals.length);
    await click('focusFilters');
    await page.fill('#field_app', 'Safari');
    await click('applyFocus');
    assert.equal((await last('investigate')).app, 'Safari');
    await click('dropFocus', 'app');
    await click('dates');
    await click('useDates');
    assert.equal((await last('investigate')).end, fixture.investigate.end);

    await nav('apps');
    await page.locator('#content th').first().press('Shift+F10');
    await page.locator('.column-menu').waitFor();
    await checkMenuFocus('.column-menu');
    const markedCells = () => page.locator('#content tr[aria-current=true] td').evaluateAll((cells) =>
      cells.filter((cell) => getComputedStyle(cell).boxShadow.includes('inset')).map((cell) => cell.cellIndex),
    );
    assert.deepEqual(await markedCells(), [0]);
    await page.keyboard.press('Space');
    assert.ok(await firstRow.locator('td').first().isHidden());
    assert.deepEqual(await markedCells(), [1]);
    await page.keyboard.press('Space');
    assert.deepEqual(await markedCells(), [0]);
    await page.keyboard.press('Escape');
    const down = page.locator('#content th[data-sort=down]');
    for (const direction of ['descending', 'ascending']) {
      await down.press('Enter');
      assert.equal(await page.locator('#content th[aria-sort]').count(), 1);
      assert.equal(await down.getAttribute('aria-sort'), direction);
      assert.equal(await down.locator('svg').count(), 1);
      const rates = await page.evaluate(() => rows.map((r) => r.item.down));
      const sign = direction === 'descending' ? -1 : 1;
      assert.deepEqual(rates, rates.slice().sort((a, b) => sign * (a - b)));
      if (direction === 'descending') {
        // Drawer sockets have their own order, independent of the app table.
        await firstRow.press('Enter');
        await page.locator('#drawer th').first().waitFor();
        assert.equal(await page.locator('#drawer th:is([data-sort],[aria-sort]), #drawer th svg').count(), 0);
        await page.keyboard.press('Escape');
      }
    }
    assert((await count()) >= 10);
    await csv(await count(), 'app');
    await click('pin', 'Music');
    assert((await last('preferences')).pins.includes('Music'));
    await click('scope', 'pins');
    assert.equal(await count(), fixture.snapshot.preferences.pins.length + 1);
    await click('pin', 'Music');
    assert.equal(await count(), fixture.snapshot.preferences.pins.length);
    await click('deskTab', 'processes');
    assert.equal(await count(), 19);
    await nav('apps');
    await page.fill('#search', 'Safari');
    assert.equal(await count(), 1);
    await page.keyboard.press('Control+k');
    await page.fill('#query', 'Safari');
    await shot('palette');
    await page.fill('#query', '401');
    assert.match(await page.innerText('#choices'), /PID 401/);
    await page.press('#query', 'Enter');
    await click('identity', 401, '#drawer ');
    await page.getByRole('button', { name: 'Copy SHA-256' }).waitFor();
    assert.equal((await last('identity')).started, fixture.identity.started);
    assert((await page.innerText('#drawer')).includes(fixture.identity.path));
    await page.getByRole('button', { name: 'Copy SHA-256' }).click();
    assert.equal((await last('copy')).text, fixture.identity.sha256);
    await shot('identity');
    await click('relative', 402, '#drawer ');
    await button('identity', 402, '#drawer ').waitFor();
    await click('backDetail');
    await button('identity', 401, '#drawer ').waitFor();
    await click('closeDrawer');

    await click('bookmarks');
    await click('openSaved', 1);
    assert.equal(await page.inputValue('#search'), 'Safari');
    assert.equal(await count(), 1);
    await nav('flows');
    await shot('flows');
    const flows = fixture.snapshot.sample.flows,
      pins = fixture.snapshot.preferences.pins;
    const filtered = flows.filter(
      (f) => pins.includes(f.app) && f.interface === 'en0' && [f.lport, f.rport].includes(443),
    );
    assert(filtered.length > 0 && filtered.length < flows.length);
    await click('moreFilters');
    await page.selectOption('[data-filter=interface]', 'en0');
    await page.fill('[data-filter=port]', '443');
    await page.check('[data-filter=pinned]');
    assert.equal(await count(), filtered.length);
    await shot('filters');
    await csv(filtered.length, 'remote');
    await click('saveView');
    await page.fill('#viewName', 'Pinned HTTPS');
    await click('commitView');
    const index = fixture.snapshot.preferences.saved.length;
    assert.equal((await last('preferences')).saved[index].label, 'Pinned HTTPS');
    await click('resetFilters');
    assert.equal(await count(), flows.length);
    await click('bookmarks');
    await click('openSaved', index);
    assert.equal(await count(), filtered.length);
    assert.equal(await page.inputValue('[data-filter=port]'), '443');
    assert(await page.isChecked('[data-filter=pinned]'));
    await click('bookmarks');
    // A live sample can arrive while the user is pressing the remove button.
    const removeView = button('removeSaved', index);
    await removeView.hover();
    await page.mouse.down();
    await page.evaluate(() => refresh());
    await page.mouse.up();
    assert.deepEqual((await last('preferences')).saved, fixture.snapshot.preferences.saved);
    await removeView.waitFor({ state: 'detached' });
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#savedList [data-act=openSaved]').count(), index);
    await click('resetFilters');
    await click('scope', 'listen');
    assert.equal(await count(), 3);
    await click('inspect');
    await click('expandItem');
    await click('appHistory', undefined, '#drawer ');
    await page.waitForSelector('#content table');
    await click('unfilter');
    await click('htype', 'processes');
    await shot('history');
    await csv(await count(), 'pid');
    await click('htype', 'totals');
    await shot('totals');
    assert((await count()) >= 10);
    await click('inspect');
    await page.waitForSelector('#content table');
    await click('unfilter');

    await nav('signals');
    const queue = fixture.triage;
    const groupButtons = '#content [data-act=reviewSelect]';
    const waitForGroups = async (n) => {
      await page.waitForFunction(
        ([selector, count]) => document.querySelectorAll(selector).length === count,
        [groupButtons, n],
      );
    };
    await waitForGroups(queue.total);
    await page.locator('#toast').waitFor({ state: 'hidden', timeout: 7500 });
    await page.waitForSelector('.cfFinding.urgent');
    await shot('review');
    await click('caseTab','nets');
    await click('caseExpand');
    await page.waitForSelector('.cfPeer');
    await shot('networks');
    await click('caseFilter','new');
    await click('caseTab','processes');
    await page.waitForSelector('.cfProc');
    await click('caseTab','brief');
    const firstGroup = queue.groups[0];
    const firstConnections = page.locator('#rvFirstItems [data-act=reviewSelect]');
    assert.equal(await firstConnections.count(), 3);
    assert(await firstConnections.first().isHidden());
    await click('reviewFirst');
    assert(await firstConnections.first().isVisible());
    await firstConnections.first().click();
    await page.waitForSelector('.cfFinding');
    assert.match(await page.innerText('#rvDetail'), /Recognize this app/);
    await click('reviewFirst');
    assert(await firstConnections.first().isHidden());
    await click('caseTab','window');
    const exact = fixture.publicEvidence[firstGroup.key];
    await page.waitForSelector('#rvEvidence .rvMetrics');
    assert.equal((await last('investigate')).app, firstGroup.app);
    assert.equal((await last('investigate')).start, exact.start);
    assert.equal((await last('investigate')).end, exact.end);
    assert.match(await page.innerText('#rvEvidence'), /socket coverage/);
    assert.equal((await last('investigate')).scope, 'Internet');
    await click('reviewScope', 'all');
    assert.equal((await last('investigate')).scope, '');
    await click('reviewScope', 'Internet');
    assert.equal((await last('investigate')).scope, 'Internet');
    const contrast = await button('ackGroup').evaluate((b) => {
      const css = getComputedStyle(b);
      return [css.color, css.backgroundColor];
    });
    assert.notEqual(...contrast);
    await click('reviewLogic');
    assert(await page.locator('#rvLogic').isVisible());
    await click('reviewLogic');
    await page.locator(groupButtons).first().press('ArrowDown');
    await page.waitForFunction(
      (name) => document.querySelector('#rvDetail h1')?.textContent === name,
      queue.groups[1].app,
    );
    assert.equal((await last('investigate')).app, queue.groups[1].app);
    await page.keyboard.press('ArrowUp');
    await click('caseTab','window');
    await page.waitForSelector('#rvEvidence .rvPeer');
    await click('reviewPeer');
    const peerQuery = await last('investigate');
    assert(peerQuery.remote);
    assert.equal(peerQuery.scope, 'Internet');
    assert.equal(peerQuery.app, firstGroup.app);
    assert.equal(peerQuery.start, exact.start);
    assert.equal(peerQuery.end, exact.end);
    await click('reviewReturn');
    await waitForGroups(queue.total);
    assert.equal(await page.innerText('#rvDetail h1'), firstGroup.app);
    await click('caseTab','window');
    await click('reviewTime');
    const timeQuery = await last('investigate');
    assert.equal(timeQuery.app, firstGroup.app);
    assert(!timeQuery.remote);
    assert.equal(timeQuery.scope, 'Internet');
    await click('reviewReturn');
    await waitForGroups(queue.total);
    await nav('overview');
    await click('reviewApp', firstGroup.app, '#content ');
    await waitForGroups(1);
    assert.equal((await last('triage')).app, firstGroup.app);
    await click('unfilter');
    await waitForGroups(queue.total);
    await page.fill('#search', 'NoResultsAnywhere');
    await page.waitForSelector('.rvEmpty');
    assert.match(await page.innerText('.rvEmpty'), /No groups match/);
    await click('reviewReset');
    await waitForGroups(queue.total);
    await click('reviewLevel', 'review');
    await waitForGroups(queue.counts.review);
    await click('ackGroup');
    await page.waitForSelector('.rvEmpty');
    await click('undoGroup');
    await waitForGroups(queue.counts.review);
    await click('reviewLevel', 'all');
    await waitForGroups(queue.total);
    for (const level of ['urgent', 'review', 'info', 'all']) {
      await click('reviewLevel', level);
      await waitForGroups(level === 'all' ? queue.total : queue.counts[level]);
      const request = await last('triage');
      assert.equal(request.level || 'all', level);
    }
    // The first synthetic group combines distinct alert types on the same app.
    const expectedIds = queue.groups[0].notes.map((n) => n.id).sort((a, b) => a - b);
    assert(expectedIds.length > 1);
    await click('reviewSelect', undefined, '#content ');
    await click('ackGroup', undefined, '#content ');
    await waitForGroups(queue.total - 1);
    const ack = await last('ackGroup');
    assert.equal(ack.value, true);
    assert.deepEqual(
      ack.ids.slice().sort((a, b) => a - b),
      expectedIds,
    );
    await click('undoGroup');
    await waitForGroups(queue.total);
    const undo = await last('ackGroup');
    assert.equal(undo.value, false);
    assert.deepEqual(
      undo.ids.slice().sort((a, b) => a - b),
      expectedIds,
    );
    await click('reviewMode', 'events');
    await page.waitForSelector('#content .signal');
    assert.equal(await page.locator('#content .signal').count(), fixture.signals.rows.length);
    await shot('alerts');
    await csv(fixture.signals.rows.length, 'title');
    await click('review');
    assert.equal((await last('review')).value, true);
    await click('notes', 'new');
    assert.equal(await page.locator('#content .signal').count(), fixture.snapshot.new - 1);
    await click('incident');
    await page.waitForSelector('#caseDetached .cfFinding');
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('dialog[open]').count(),0);
    await click('incident');
    await page.waitForSelector('#caseDetached .cfFinding');
    await click('caseTimeline');
    await page.waitForSelector('.alertContext');
    assert((await last('investigate')).app);
    await nav('links');
    await shot('links');
    const errorColumn = page.locator('#content th', { hasText: 'Errors' });
    for (const direction of ['descending', 'ascending']) {
      await errorColumn.press('Enter');
      assert.equal(await errorColumn.getAttribute('aria-sort'), direction);
      const counts = await page.locator('#content tbody tr td:last-child').allTextContents();
      assert.deepEqual(counts, direction === 'descending' ? ['101', '2', '0'] : ['0', '2', '101']);
    }
    await nav('lab');
    await click('sample');
    await page.waitForSelector('#content table');
    await shot('lab');
    assert.deepEqual(await page.evaluate(() => {
      const ping = {proto:'ICMP',local:'2001:db8::1',remote:'2001:db8::2',lport:128,rport:129};
      return [local(ping),endpoint(ping),endpoint({...ping,proto:'TCP'})];
    }), ['2001:db8::1','2001:db8::2','[2001:db8::2]:129']);
    await click('labTab', 'dns');
    assert.equal(await count(), 1);
    await csv(1, 'query');
    await click('labTab', 'http');
    assert.equal(await count(), 1);
    await click('forget');

    await nav('settings');
    await page.waitForSelector('#rules #cpu_threshold');
    await pollOnClick('appearance', 'dark');
    await click('appearance', 'dark');
    assert.equal(await page.locator('html').getAttribute('data-ink'), 'dark');
    await click('appearance', 'system');
    await shot('settings');
    const snapshotMode = () => page.locator('[data-act=snapshotMode][aria-pressed=true]').getAttribute('data-val');
    assert.equal(await snapshotMode(), 'totals');
    assert.match(await page.innerText('#snapshotCount'), /2 of 256/);
    assert.match(await page.innerText('#snapshotInfo'), /separate approval/i);
    cancel = true;
    await click('snapshotMode', 'details');
    assert.match(dialogs.at(-1), /process names.*public IP/i);
    assert.equal(await last('alertSnapshots'), undefined);
    cancel = false;
    await button('snapshotMode', 'details').press('Enter');
    await page.locator('[data-act=snapshotMode][data-val=details][aria-pressed=true]').waitFor();
    assert.equal((await last('alertSnapshots')).mode, 'details');
    assert.equal(await page.locator('[data-act=snapshotMode]:focus').getAttribute('data-val'), 'details');
    cancel = true;
    for (const mode of ['totals', 'off']) {
      await click('snapshotMode', mode);
      assert.match(dialogs.at(-1), /delete/i);
      assert.equal(await snapshotMode(), 'details');
    }
    await click('clearSnapshots');
    assert.equal((await last('alertSnapshots')).mode, 'details');
    cancel = false;
    await click('clearSnapshots');
    assert.equal((await last('alertSnapshots')).clear, true);
    assert.equal(await last('clear'), undefined);
    assert.equal(await snapshotMode(), 'details');
    assert(await button('clearSnapshots').isDisabled());
    await click('snapshotMode', 'off');
    assert.equal(await snapshotMode(), 'off');
    await click('snapshotMode', 'totals');
    assert.equal(await snapshotMode(), 'totals');
    // A mutation can commit even if its dashboard request times out.
    // The next poll must show the policy the engine actually applied.
    await page.evaluate(async () => {
      await request('alertSnapshots', { mode: 'details' });
      await refresh();
    });
    assert.equal(await snapshotMode(), 'details');
    await click('snapshotMode', 'totals');
    assert.equal(await snapshotMode(), 'totals');
    // Wait for the bridge reply and the rendered state before toggling again.
    await button('menu').click();
    await page.locator('[data-act="menu"].highlight').waitFor();
    assert.equal((await last('menuBar')).enabled, true);
    assert.equal(await backgroundReads(), 1);
    await pollOnClick('menu');
    await button('menu').click();
    await page.locator('[data-act="menu"]:not(.highlight)').waitFor();
    assert.equal((await last('menuBar')).enabled, false);
    assert.equal(await backgroundReads(), 0, 'Leave Settings idle when rates are off');
    // Nothing is chosen until the first close, when the app asks.
    assert.equal(await page.locator('[data-act="onClose"][aria-pressed="true"]').count(), 0);
    for (const mode of ['keep', 'quit']) {
      await pollOnClick('onClose', mode);
      await click('onClose', mode);
      await page.locator(`[data-act="onClose"][data-val="${mode}"][aria-pressed="true"]`).waitFor();
      assert.equal((await last('onClose')).mode, mode);
    }
    await page.fill('#cpu_threshold', '95');
    await page.uncheck('#first_enabled');
    await click('saveRules');
    const rules = (await last('rules')).rules;
    assert.equal(rules.cpu.threshold, 95);
    assert.equal(rules.first.enabled, false);
    await shot('rules');
    await click('resetRules');
    assert.equal(await page.inputValue('#cpu_threshold'), String(fixture.rules.defaults.cpu.threshold));
    assert(await page.isChecked('#first_enabled'));
    await click('retention', '3600');
    assert.match(dialogs.at(-1), /snapshots?.*flagged minute/i);
    assert.match(await page.innerText('#snapshotInfo'), /up to 1 hour/);
    await click('pause');
    assert.equal(await status(), 'Paused');
    await nav('overview');
    assert.equal(await backgroundReads(), 0, 'Leave the paused Monitor idle');
    await click('resume');
    assert.equal(await status(), 'Live');
    await page.setViewportSize({ width: 880, height: 600 });
    for (const v of ['overview', 'apps', 'flows', 'history', 'settings', 'signals', 'explore']) {
      await nav(v);
      await shot('small' + v);
      const n = await page.evaluate(() => [
        document.body.scrollWidth,
        document.getElementById('scroll').scrollWidth - document.getElementById('scroll').clientWidth,
      ]);
      assert(n[0] <= 880 && n[1] <= 1, 'layout ' + v + ' ' + n);
    }
    await nav('settings');
    await page.evaluate(() => (window.__qa.failClear = true));
    await click('clear');
    await notice('History is busy. Try again.');
    assert.equal(await page.evaluate(() => window.__qa.errors.shift()), 'History is busy. Try again.');
    await page.evaluate(() => (window.__qa.failClear = false));
    await click('clear');
    await notice('History cleared. Monitoring paused.');
    await nav('overview');
    assert.equal(await status(), 'Paused');
    assert.equal(await page.locator('#savedList [data-act=openSaved]').count(), 0);
    assert.deepEqual(await page.evaluate(() => window.__qa.errors), []);
    assert.deepEqual(errors, []);
    console.log(
      'Navigation, range analysis, identity, filters, saved views, exports, alerts, trace and collection controls passed',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
