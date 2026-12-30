'use strict';

// The table and inspector share the same selection at every width. Resizing
// must neither save a new pane preference nor obscure the time axis.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput, graphInput } = require('./dashboard-input.cjs');

function bridge({ snapshot, rules, windows }) {
  let deliver;
  window.transitions = [];
  window.recording = snapshot;
  function postMessage({ action, id, live, epoch, after }) {
    if (action === 'liveGraph') {
      window.graphReads?.push([epoch, after]);
      const reply = () => deliver({ id, ok: true, data: structuredClone(window.graph) });
      if (window.deferGraph) window.finishGraph = reply;
      else queueMicrotask(reply);
      return;
    }
    if (action === 'snapshot' && window.blockSnapshots) {
      window.finishSnapshot = () => {
        delete window.finishSnapshot;
        deliver({ id, ok: true, data: structuredClone(snapshot) });
      };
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

async function rollingWindow(page, cases) {
  for (const { expected, ...input } of cases) {
    const actual = await page.evaluate(({ series, points, span, step, keys }) => {
      const saved = S;
      try {
        S = { series, span };
        const before = JSON.stringify(series);
        const rows = graphBuckets(points, step);
        if (JSON.stringify(series) !== before) throw Error('Live merge changed the saved history');
        return rows.map((row) => keys.map((key) => row[key]));
      } finally {
        S = saved;
      }
    }, input);
    assert.deepEqual(actual, expected, `Live graph differs from history at ${input.span}s after ${input.points.length} polls`);
  }
}

async function slowHistory(page, { now, series }, polls) {
  const axis = () => page.locator('#sharedPlot svg text').last().textContent();
  const label = (seconds) => new Date((now + seconds) * 1000).toISOString().slice(11, 19);
  await page.mouse.move(1, 1);
  await page.evaluate(async ({ now, series, polls }) => {
    const saved = window.recording;
    Object.assign(saved, { series, span: 300, epoch: 0, menuBar: false });
    await refresh();
    const points = polls.map(({ point }, i) => ({ ...point, t: now + (i + 1) * 3 }));
    window.graph = { epoch: 1, points: points.slice(0, 3) };
    window.saveThrough = (count) => {
      saved.tick++;
      saved.series = series.concat(polls.slice(0, count).map(({ bucket }, i) => ({
        ...bucket, t: points[i].t, at: points[i].t,
      })));
      const { t } = points[count - 1];
      const { down, up, physicalRates } = polls[count - 1];
      Object.assign(saved.sample, { ts: t, down, up });
      saved.sample.sources.physicalRates = physicalRates;
      saved.now = t;
      return points[count - 1];
    };
    window.blockSnapshots = true;
    window.stalled = refresh();
  }, { now, series, polls });
  await page.clock.setFixedTime(new Date((now + 9) * 1000));
  await page.evaluate(() => window.__backgroundRefresh());
  assert.equal(await axis(), label(0), 'A different recording changed the graph');
  await page.evaluate(() => {
    window.graph.epoch = 0;
    return window.__backgroundRefresh();
  });
  assert.equal(await axis(), label(9), 'The graph waited for history');
  assert.equal(await page.locator('#sharedPlot svg').getAttribute('aria-label'),
    'Synchronized activity history through ' + label(9));
  assert.equal(await page.locator('#status').textContent(), 'Graph only');
  assert.equal(await page.locator('#trackLabels small').first().textContent(), 'Saved peak');
  assert.deepEqual(await page.locator('#values strong').allTextContents(), ['4.00KiB/s', '2.00KiB/s']);
  assert.deepEqual(await page.evaluate(() => [S.sample.ts, S.series]), [now, series]);
  assert.equal(await page.locator('#inspector .selectedName strong').innerText(), 'Loam Browser');
  await page.evaluate(() => studioAction('solo', 'Loam Browser'));
  assert.equal(await page.locator('#status').textContent(), 'Delayed');
  await page.evaluate(() => studioAction('solo', 'Loam Browser'));
  assert.equal(await axis(), label(9));
  await page.evaluate(async () => {
    span = 604800;
    await refresh();
    render();
  });
  assert.equal(await axis(), label(9), 'Changed bucket width before the new range arrived');
  await page.evaluate(() => { span = 300; });
  await page.locator('#chart').press('ArrowLeft');
  assert.deepEqual(await page.locator('#values strong').allTextContents(), ['—', '—'], 'Counter gap shown as traffic');
  await page.locator('#chart').press('End');
  await page.keyboard.press('Enter');
  assert.equal(await page.evaluate(() => view), 'overview', 'Opened an investigation on an unsaved point');

  // A clock correction can land between the saved and live readings.
  await page.clock.setFixedTime(new Date((now + 5) * 1000));
  await page.evaluate(() => window.__backgroundRefresh());
  assert.equal(await axis(), label(0), 'A future graph point remained after a clock change');
  await page.clock.setFixedTime(new Date((now + 9) * 1000));
  await page.evaluate(() => window.__backgroundRefresh());

  // A reply can be newer than the table and still older than the graph.
  await page.evaluate(async () => {
    window.saveThrough(1);
    window.finishSnapshot();
    await window.stalled;
  });
  assert.equal(await page.evaluate(() => S.sample.ts), now + 3);
  assert.equal(await axis(), label(9), 'Partial history rolled the graph back');
  await page.clock.setFixedTime(new Date((now + 12) * 1000));
  await page.evaluate(() => {
    window.__freeze();
    window.blockSnapshots = false;
    window.saveThrough(4);
    return refresh();
  });
  assert.equal(await axis(), label(9), 'A frozen graph moved');
  await page.evaluate(() => window.__freeze());
  assert.equal(await axis(), label(12));
  assert.equal(await page.locator('#sharedPlot svg').getAttribute('aria-label'),
    'Synchronized activity history through ' + label(12));
  assert.equal(await page.evaluate(() => S.series.at(-1).t), now + 12);
  assert.equal(await page.locator('#status').textContent(), 'Live');

  // A short history stall starts and ends within a single hidden tick.
  // No second poll is available to rescue the graph.
  await page.clock.setFixedTime(new Date((now + 15) * 1000));
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    window.blockSnapshots = true;
    window.graphReads = [];
    window.deferGraph = true;
    window.graph.points = [window.saveThrough(5)];
    window.stalled = window.__backgroundRefresh();
    window.finishGraph();
  });
  assert.equal(await axis(), label(15), 'The first hidden tick waited for history');
  assert.deepEqual(await page.locator('#values strong').allTextContents(), ['7.00KiB/s', '3.00KiB/s']);
  assert.equal(await page.evaluate(() => S.sample.ts), now + 12);
  assert.equal(await page.locator('#status').textContent(), 'Graph only');
  await page.evaluate(async () => {
    window.finishSnapshot();
    await window.stalled;
  });
  assert.equal(await axis(), label(15));
  assert.equal(await page.evaluate(() => S.sample.ts), now + 15);
  assert.equal(await page.locator('#status').textContent(), 'Live');
  assert.deepEqual(await page.evaluate(() => window.graphReads), [[0, now + 12], [0, now + 15]],
    'A late hidden tick left the next sample waiting for another timer');

  // The timer can fire just before the collector publishes a point. If a
  // second tick arrives first, resume from the last point actually drawn.
  await page.clock.setFixedTime(new Date((now + 18) * 1000));
  await page.evaluate(() => {
    window.stalled = window.__backgroundRefresh();
    window.__backgroundRefresh();
  });
  assert.deepEqual(await page.evaluate(() => window.graphReads), [[0, now + 12], [0, now + 15]]);
  await page.evaluate(() => {
    window.graph.points = [window.saveThrough(6)];
    window.deferGraph = false;
    window.finishGraph();
  });
  assert.equal(await axis(), label(18));
  assert.deepEqual(await page.evaluate(() => window.graphReads), [[0, now + 12], [0, now + 15], [0, now + 18]],
    'Overlapping ticks or an unchanged reply created extra graph requests');
  await page.evaluate(async () => {
    window.finishSnapshot();
    await window.stalled;
  });

  // The timer fires 2.3 s after collection. Even if the full snapshot wins
  // the race, the next point must render 0.7 s later without a second tick.
  await page.clock.setFixedTime(new Date((now + 21) * 1000 + 2300));
  await page.evaluate(async () => {
    window.deferGraph = true;
    window.graphReads = [];
    window.graph.points = [window.saveThrough(7)];
    const tick = window.__backgroundRefresh();
    window.finishSnapshot();
    await tick;
    window.finishGraph();
  });
  assert.equal(await axis(), label(21));
  assert.deepEqual(await page.evaluate(() => window.graphReads), [[0, now + 18], [0, now + 21]]);
  await page.clock.setFixedTime(new Date((now + 24) * 1000));
  await page.evaluate(() => {
    window.graph.points.push(window.saveThrough(8));
    window.finishGraph();
  });
  assert.equal(await axis(), label(24));
  assert.deepEqual(await page.locator('#values strong').allTextContents(), ['10.0KiB/s', '5.00KiB/s']);
  assert.equal(await page.evaluate(() => S.sample.ts), now + 21);
  assert.equal(await page.evaluate(() => window.graphReads.length), 2, 'No timer should mean no more waits');
  await page.evaluate(() => {
    window.deferGraph = false;
    window.blockSnapshots = false;
    delete document.hidden;
  });

  // Compare both labels before and after SQLite catches up, including
  // decimal boundaries, a change of unit and exact half-byte rates.
  const labels = () => page.locator('#values strong').allTextContents();
  async function inspectLast() {
    await page.locator('#chart').press('End');
    const rates = await labels();
    await page.keyboard.press('Escape');
    return rates;
  }
  for (const [count, expected, status = 'Live'] of [
    [9, ['39.0KiB/s', '14.3KiB/s']],
    [10, ['9.30KiB/s', '1.00KiB/s']],
    [11, ['2B/s', '4B/s']],
    [12, ['—', '—'], 'Partial'],
    [13, ['0B/s', '0B/s']],
  ]) {
    await page.clock.setFixedTime(new Date((now + count * 3) * 1000));
    await page.evaluate(async (n) => {
      window.graph.points = [window.saveThrough(n)];
      window.blockSnapshots = true;
      window.stalled = refresh();
      await refreshGraph();
    }, count);
    assert.equal(await axis(), label(count * 3));
    assert.equal(await page.locator('#status').textContent(), 'Graph only');
    const live = await labels();
    const livePoint = await inspectLast();
    await page.evaluate(async () => {
      window.blockSnapshots = false;
      window.finishSnapshot();
      await window.stalled;
    });
    assert.equal(await page.locator('#status').textContent(), status);
    assert.equal(await page.evaluate(() => S.sample.ts), now + count * 3);
    const saved = await labels();
    assert.deepEqual(saved, expected);
    assert.deepEqual(live, saved, 'Saving the same reading changed the displayed rates');
    assert.deepEqual(livePoint, live, 'Inspecting the live reading changed its rates');
    assert.deepEqual(await inspectLast(), saved, 'Inspecting the saved reading changed its rates');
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
  const initial = snapshot;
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
  const { cases, polls } = graphInput();
  await rollingWindow(page, cases);
  await slowHistory(page, initial, polls);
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
    if (action === 'clear') return [S.sample === null, S.apps.length, S.signals.length, S.series.length, !!window.finishSnapshot];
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
    console.log('Narrow Monitor layout, keyboard, live graph and recording controls passed on both bridges.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
