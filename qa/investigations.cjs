'use strict';

// Replay real engine reports through both desktop message envelopes. No live
// database, browser profile, networking or wall-clock polling is involved.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ f, windows }) {
  const { source, spikes } = f.traffic;
  const group = f.triage.groups[0];
  const invalid = [];
  let deliver;
  window.test = { invalid, hold: false, stale: false, reads: 0, tick: null };
  // Exercise untrusted process labels without turning them into markup.
  if (windows) {
    const note = group.notes.find((note) => note.kind === 'burst');
    const owner = f.cases[note.id].processes[0];
    owner.name += ' <x-qa>';
    owner.lifetime = '134413853410012345';
    const transfer = f.cases[note.id].transfer;
    transfer.owner.senders[0].lifetime = owner.lifetime;
    transfer.owner.senders[0].parent = 'Recorded <x-qa>';
    transfer.service.operator = 'Network <x-qa>';
  }
  function postMessage(m) {
    if (m.action === 'siteTrafficTick') {
      window.test.tick = m.id;
      return;
    }
    let data;
    switch (m.action) {
      case 'snapshot':
        data = f.snapshot;
        break;
      case 'icons':
        data = {};
        break;
      case 'identity':
        window.test.identity = m;
        data = { signature: 'valid', path: 'Rook Sync' };
        break;
      case 'siteTraffic':
        window.test.reads++;
        if (m.group === source.group && m.browser === source.browser && m.span === source.span) data = source;
        break;
      case 'spikeDetail':
        if (m.revision === source.revision) data = spikes[m.t];
        if (data && window.test.stale) {
          data = { ...data, revision: 'superseded' };
          window.test.stale = false;
        }
        break;
      case 'triage':
        data = f.triage;
        break;
      case 'investigate':
        if (m.app === group.app) data = (m.scope ? f.publicEvidence : f.reviewEvidence)[group.key];
        break;
      case 'eventDetail': {
        data = [f.cases[m.note], f.traffic.alert].find(
          (item) => item?.note.id === m.note && item.note.app === m.app && item.note.t === m.time,
        );
        break;
      }
    }
    if (!data) {
      invalid.push(m);
      throw Error('Unexpected bridge request ' + m.action);
    }
    const reply = () => deliver({ id: m.id, ok: true, data: structuredClone(data) });
    if (m.action === 'identity' && window.test.holdIdentity) {
      window.test.resolveIdentity = reply;
    } else if (m.action === 'spikeDetail' && window.test.hold) {
      window.test.hold = false;
      window.test.release = reply;
    } else queueMicrotask(reply);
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

async function exercise(browser, f, windows) {
  const page = await browser.newPage({
    viewport: windows ? { width: 880, height: 620 } : { width: 1340, height: 860 },
    colorScheme: windows ? 'dark' : 'light',
    timezoneId: 'UTC',
    offline: true,
    serviceWorkers: 'block',
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text());
  });
  page.on('request', (r) => errors.push(r.url()));
  if (!process.env.CI) page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date(f.snapshot.now * 1000));
  await page.evaluate(bridge, { f, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();
  assert.equal(await page.evaluate(() => windowsHost), windows);
  const click = (selector) => page.locator(selector).click();
  const dialog = page.locator('#ivDialog');
  const proof = page.locator('#ivEvidence');
  const highlighted = proof.locator('tr[aria-current="true"]');
  const finding = (section) =>
    page
      .locator('#ivFindings [data-iv-section="' + section + '"]')
      .first()
      .click();
  const fits = async () => {
    const overflow = await page
      .locator('#ivDialog, #ivFindings, #ivEvidence')
      .evaluateAll((nodes) =>
        nodes
          .filter(
            (n) =>
              n.scrollWidth > n.clientWidth + 1 ||
              (n.id !== 'ivFindings' && n.scrollHeight > n.clientHeight + 1),
          )
          .map((n) => n.id),
      );
    assert.deepEqual(overflow, []);
    assert.doesNotMatch(await dialog.innerText(), /undefined|NaN|Infinity|Dropbox|[0-9a-f]{24}/);
  };

  await click('#siteTraffic');
  await click('#stPeak');
  const graph = page.locator('#stGraph');
  const t = await graph.getAttribute('data-time');
  const peak = f.traffic.spikes[t];
  assert.equal(peak.measured.tabs.length, 2);
  assert.equal(peak.comparison.peaks.length, 9);
  await click('#sgInvestigate');
  await proof.waitFor();
  // One panel at a time. This one takes the place of the panel that opened it and leads back.
  assert.equal(await page.locator('#transportDialog').isVisible(), false);
  assert.match(await page.locator('#ivClose').innerText(), /Back/);
  const frame = await dialog.boundingBox();
  assert.equal(await dialog.locator('button').first().getAttribute('id'), 'ivClose');
  const tick = await page.evaluate(() => window.test.tick);
  assert.ok(tick);
  await page.evaluate((ticket) => window.__siteTrafficTick(ticket), tick);
  assert.equal(await page.evaluate(() => window.test.reads), 1, 'live updates must wait for the dialog');
  for (const peer of peak.point.peers) assert.ok((await proof.innerText()).includes(peer.name));
  assert.ok((await highlighted.innerText()).includes(peak.comparison.downloadLeader));
  await page.locator('#ivFindings [data-iv-section="peers"]').nth(1).click();
  assert.ok((await highlighted.innerText()).includes(peak.comparison.uploadLeader));
  await fits();
  await finding('measured');
  await click('[data-iv-tab="1"]');
  const tab = peak.measured.tabs[1];
  for (const host of tab.hosts) assert.ok((await proof.innerText()).includes(host.name));
  assert.match(await highlighted.innerText(), /1\.64\s*MiB/);
  await fits();

  // Open a comparison from before Precision began. The earlier interval
  // must not inherit measured responses from the peak or change the pin.
  await finding('comparison');
  await fits();
  const earlier = Math.min(...peak.comparison.peaks.map((p) => p.t));
  assert.equal(await proof.locator('[data-iv-time]').count(), peak.comparison.peaks.length);
  await click('[data-iv-time="' + earlier + '"]');
  await page.locator('#ivBack').waitFor();
  const time = new Date(earlier * 1000).toISOString().slice(11, 19);
  assert.ok((await dialog.innerText()).includes(time));
  assert.ok((await page.locator('#ivHeading:focus').getAttribute('aria-label')).includes(time));
  await finding('measured');
  assert.equal(await dialog.locator('[data-iv-tab]').count(), 0);
  assert.equal(await proof.locator('tr').count(), 0);
  assert.match(await proof.innerText(), /No completed responses/);
  await click('#ivBack');
  assert.equal(await proof.locator('[data-iv-view="comparison"]').count(), 1);
  await finding('measured');
  assert.equal(await proof.locator('[data-iv-tab]').count(), 2);
  // Retention advances even when the main workbench is frozen. The trace
  // should lose its earliest poll without moving this later selection.
  const clipped = await page.evaluate(() => {
    const trace = document.querySelector('#ivTrace');
    const before = trace.innerHTML;
    const first = ivSession.chart.timeline.points[0];
    ivValidate('snapshot', { ...S, now: first.t + 1 + S.retention });
    return before !== trace.innerHTML && ivDialog.open;
  });
  assert.equal(clipped, true);
  await click('#ivClose');
  await dialog.waitFor({ state: 'hidden' });
  assert.notEqual(await page.evaluate(() => window.test.tick), tick, 'live updates must resume');
  assert.equal(await graph.getAttribute('data-time'), t);
  assert.equal(await graph.getAttribute('data-pinned'), 'true');
  assert.equal(await page.locator('#transportDialog').isVisible(), true);
  assert.equal(await page.evaluate(() => document.activeElement.id), 'sgInvestigate');

  // The timestamp still matches, but the report belongs to another graph.
  await page.evaluate(() => (window.test.stale = true));
  await click('#sgInvestigate');
  await dialog.getByRole('alert').waitFor();
  assert.equal(await proof.count(), 0);
  assert.equal((await dialog.boundingBox()).height, frame.height, 'the panel keeps its size');
  await click('#ivClose');

  // With no pin, freeze the latest poll. Deliver that reply late after the
  // user has left Site traffic and opened an unrelated alert.
  await click('#stLatest');
  await page.evaluate(() => (window.test.hold = true));
  await click('#sgInvestigate');
  await page.waitForFunction(() => !!window.test.release);
  assert.equal(await graph.getAttribute('data-time'), String(f.traffic.source.end));
  assert.equal(await graph.getAttribute('data-pinned'), 'true');
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  await click('[data-act="transportClose"]');
  await click('#pages [data-val="signals"]');
  const explain = '#caseInline [data-act="caseExplain"]';
  const burst = f.triage.groups[0].notes.find((note) => note.kind === 'burst');
  const detail = f.cases[burst.id];
  await click('#caseInline [data-act="caseVerify"]');
  await page.locator('#caseInline .cfIdentity').getByText('Signature · valid').waitFor();
  const identity = await page.evaluate(() => window.test.identity);
  assert.equal(identity.pid, detail.processes[0].pid);
  assert.equal(identity.started, detail.processes[0].started);
  assert.equal(identity.lifetime, windows ? '134413853410012345' : undefined);
  await click(explain);
  await proof.waitFor();
  const before = await dialog.innerText();
  assert.ok(before.includes(burst.app));
  assert.ok(before.includes(burst.title));
  assert.notEqual(await dialog.getAttribute('aria-busy'), 'true');
  await page.evaluate(() => window.test.release());
  assert.equal(await dialog.innerText(), before);
  await finding('peers');
  assert.ok((await highlighted.innerText()).includes(detail.peers[0].remote));
  assert.equal(await proof.locator('tbody tr').count(), detail.peers.length);
  await fits();
  const trace = dialog.locator('[data-iv-section="transfer"]');
  await trace.focus();
  await page.keyboard.press('Enter');
  assert.equal(await trace.getAttribute('aria-pressed'), 'true');
  assert.match(await proof.innerText(), /113 MiB/);
  assert.match(await proof.innerText(), /Service unconfirmed/);
  assert.match(await proof.innerText(), /Too few/);
  assert.ok((await proof.innerText()).includes(detail.peers[detail.transfer.peer].remote));
  await fits();
  await click('[data-iv-owners="pid"]');
  if (windows) {
    assert.match(await proof.innerText(), /Recorded <x-qa>/);
    assert.match(await proof.innerText(), /Network <x-qa>/);
    assert.equal(await dialog.locator('x-qa').count(), 0);
  }
  await page.evaluate(() => {
    window.test.identity = null;
    window.test.holdIdentity = true;
  });
  const verify = proof.getByRole('button', { name: /Verify/ }).first();
  await verify.focus();
  await page.keyboard.press('Enter');
  // AI can cover the evidence pane while the OS checks the signature.
  await page.evaluate(() => {
    el('ivEvidence').hidden = true;
    window.test.resolveIdentity();
  });
  await page.evaluate(() => (el('ivEvidence').hidden = false));
  await proof.getByText(/Signature · valid/).waitFor();
  const verified = await page.evaluate(() => window.test.identity);
  assert.equal(verified.pid, identity.pid);
  assert.equal(verified.started, identity.started);
  assert.equal(verified.lifetime, identity.lifetime);
  await fits();
  const viewport = page.viewportSize();
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 390, height: 844 });
  await fits();
  assert.ok(
    await proof
      .locator('#ivScroll')
      .evaluate((n) => n.clientHeight > 175 && n.scrollWidth <= n.clientWidth + 1),
  );
  await page.setViewportSize(viewport);
  await finding('processes');
  assert.ok((await highlighted.innerText()).includes(String(detail.processes[0].pid)));
  if (windows) {
    assert.match(await highlighted.innerText(), /<x-qa>/);
    assert.equal(await dialog.locator('x-qa').count(), 0);
  }
  await finding('related');
  assert.ok((await highlighted.innerText()).includes(detail.related[0].title));
  await fits();
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'hidden' });
  assert.equal(await page.locator(explain + ':focus').count(), 1);

  await click(explain);
  await finding('transfer');
  await page.evaluate(() => {
    const oldest = ivSession.data.transfer.baseline.oldest;
    if (oldest >= ivSession.data.before.start) throw Error('The comparison must predate the minute');
    ivValidate('snapshot', { ...S, now: oldest + S.retention + 1 });
  });
  assert.equal(await dialog.isVisible(), false);

  // A native menu command can switch workspaces even with a modal open.
  await click(explain);
  await proof.waitFor();
  await page.evaluate(() => window.__go(1));
  await page.locator('#sharedPlot svg').waitFor();
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await proof.count(), 0);

  // Open individual alerts from outside Review. Choose the exact browser
  // observation even with successful sockets and adjacent failures nearby.
  const detached = '#caseDetached [data-act="caseExplain"]';
  const openAlert = async (d) => {
    await page.evaluate((note) => detachedCase(note), d.note);
    await click(detached);
    await proof.waitFor();
    await fits();
  };
  const closeAlert = async () => {
    await click('#ivClose');
    assert.equal(await page.locator(detached + ':focus').count(), 1);
    await click('[data-act="caseClose"]');
  };
  const alert = f.traffic.alert;
  await openAlert(alert);
  const rows = alert.transport.rows;
  const trigger = rows.find((r) => r.note === alert.note.id && r.noteTime === alert.note.t);
  assert.ok(trigger.t < alert.note.t && rows.length === 3 && alert.peers.length > 0);
  assert.equal(await proof.locator('tbody tr').count(), rows.length);
  const original = await highlighted.innerText();
  for (const value of [trigger.host, trigger.source, trigger.signal]) assert.ok(original.includes(value));
  assert.equal(await dialog.locator('[data-iv-section="requests"], [data-iv-section="peers"]').count(), 0);
  await closeAlert();

  const report = (kind) => Object.values(f.cases).find((d) => d.note.kind === kind);
  for (const kind of ['cpu', 'ram']) {
    const d = report(kind);
    await openAlert(d);
    const metric = kind === 'cpu' ? 'cpu' : 'rss';
    const owner = d.processes.reduce((a, b) => (a[metric] > b[metric] ? a : b));
    const current = await highlighted.innerText();
    assert.ok(current.includes(owner.name) && current.includes(String(owner.pid)));
    await closeAlert();
  }
  const listen = report('listen');
  await openAlert(listen);
  assert.equal(listen.listeners[0].confirmed, false);
  assert.ok((await proof.innerText()).includes(String(listen.listeners[0].lport)));
  assert.equal(await highlighted.count(), 0, 'An unconfirmed listener cannot identify a trigger');
  await closeAlert();
  assert.deepEqual(await page.evaluate(() => window.test.invalid), []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const f = dashboardInput();
  const evidence = JSON.stringify([f.cases, f.traffic.spikes, f.traffic.alert]);
  assert.doesNotMatch(evidence, /Dropbox|\/Users\/|\/home\/|file:\/\//);
  for (const row of f.traffic.measured.details) {
    for (const id of [row.profile, row.tab]) assert.ok(!evidence.includes(id));
  }
  f.snapshot.brave = f.traffic.source.link;
  const exe = path.join(
    os.homedir(),
    'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
  );
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(exe) ? exe : chromium.executablePath()),
  });
  try {
    for (const windows of [false, true]) await exercise(browser, f, windows);
    console.log('Investigations passed on both bridges with synthetic site and alert evidence.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
