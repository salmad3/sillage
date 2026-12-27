'use strict';

// Exercise both native message envelopes with synthetic casefiles. The
// dashboard must never contact the model directly or pass case contents.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ snapshot, cases, windows }) {
  let deliver;
  const calls = [];
  window.qaAI = { calls, snapshot, cases };
  function postMessage(m) {
    const reply = (data) =>
      queueMicrotask(() => deliver({ id: m.id, ok: true, data: structuredClone(data) }));
    if (m.action === 'snapshot') return reply(snapshot);
    if (m.action === 'liveGraph') return reply({ epoch: snapshot.epoch, points: [] });
    if (m.action === 'icons') return reply({});
    if (m.action === 'eventDetail') return reply(cases[m.note]);
    if (m.action !== 'investigator') throw Error('Unexpected request ' + m.action);
    calls.push(m);
    if (m.op === 'cancel') return reply({ ...m, status: 'cancelled' });
    window.qaAI.answer = (data) => {
      window.qaAI.answer = null;
      reply({
        revision: m.revision,
        job: m.job || 'run-' + m.id,
        model: 'qwen3:8b-q4_K_M',
        steps: [],
        ...data,
      });
    };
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

async function exercise(browser, { snapshot, cases }, windows) {
  const page = await browser.newPage({
    viewport: windows ? { width: 880, height: 620 } : { width: 1340, height: 860 },
    colorScheme: windows ? 'dark' : 'light',
    timezoneId: 'UTC',
    offline: true,
    serviceWorkers: 'block',
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('request', (r) => errors.push(r.url()));
  if (!process.env.CI) page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date(snapshot.now * 1000));
  await page.evaluate(bridge, { snapshot, cases, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();
  const open = async (kind) => {
    const { note } = Object.values(cases).find((r) => r.note.kind === kind);
    await page.evaluate((n) => detachedCase(n), note);
    await page.locator('#caseDetached [data-act=caseExplain]').click();
    await page.locator('#ivDialog').waitFor();
  };
  const answer = async (data) => {
    await page.waitForFunction(() => typeof window.qaAI.answer === 'function');
    await page.evaluate((data) => window.qaAI.answer(data), data);
  };
  const panel = page.locator('#aiPanel');
  const evidence = page.locator('#ivEvidence');
  const toggle = page.locator('#aiOpen');
  const control = page.locator('#aiAction');
  const auto = page.locator('#aiAuto');
  const calls = () => page.evaluate(() => window.qaAI.calls);
  const steps = [
    { label: 'Compare minutes', finding: 0, text: 'The upload grew over the preceding minute.' },
    { label: 'Check recipients', finding: 1, text: 'A single recipient led the transfers. <x-check>' },
  ];
  const result = {
    summary: 'Outbound traffic increased sharply in the flagged minute. <x-model>',
    concern: 'Changed priority',
    uncertainty: 'The counters cannot tell us which file moved.',
    next: 'Changed recommendation',
    citations: [1],
  };
  const done = { status: 'complete', result, steps };
  await open('burst');
  assert.equal(await auto.isChecked(), false);
  assert.equal(await evidence.isVisible(), true);
  assert.deepEqual(await calls(), []);
  await toggle.click();
  await answer({ status: 'running', steps: steps.slice(0, 1) });
  await panel.getByText('Compare minutes').waitFor();
  // Browsing evidence while the job finishes must keep that pane in front.
  await panel.locator('li button').click();
  assert.equal(await evidence.locator('[data-iv-view=windows]').count(), 1);
  await answer(done);
  assert.equal(await evidence.isVisible(), true);
  await toggle.click();
  for (const field of ['summary', 'uncertainty'])
    assert.ok((await panel.innerText()).includes(result[field]));
  assert.equal(await panel.locator('x-check, x-model').count(), 0);
  assert.doesNotMatch(await panel.innerText(), /Changed priority|Changed recommendation/);
  assert.match(await panel.innerText(), /Check now/);
  await panel.getByText('2 evidence checks').click();
  assert.equal(await panel.locator('li button:visible').count(), 2);
  await panel.getByText('2 evidence checks').click();
  const overflow = await page
    .locator('#ivDialog, #aiPanel, #ivFindings, #aiReadout')
    .evaluateAll((nodes) =>
      nodes
        .filter(
          (n) =>
            n.scrollWidth > n.clientWidth + 1 ||
            (!['aiReadout', 'ivFindings'].includes(n.id) && n.scrollHeight > n.clientHeight + 1),
        )
        .map((n) => n.id),
    );
  assert.deepEqual(overflow, []);
  await panel.getByRole('group', { name: 'Cited evidence' }).getByRole('button').click();
  assert.equal(await evidence.locator('[data-iv-view=peers]').count(), 1);
  assert.equal(await evidence.locator('tr[aria-current=true]').count(), 1);
  assert.equal(await page.locator('[data-iv-section=peers]:focus').count(), 1);
  await toggle.click();

  await control.click();
  const trace = Object.values(cases).find((r) => r.note.kind === 'burst');
  const finding = trace.findings.findIndex((f) => f.kind === 'transfer');
  await answer({
    ...done,
    steps: [...steps, { key: 'transfer', label: 'Compare uploads', finding, text: 'Service unconfirmed.' }],
  });
  await panel.locator('.aiSources').getByRole('button', { name: 'Upload trace' }).click();
  assert.equal(await evidence.locator('[data-iv-view=transfer]').count(), 1);
  assert.match(await evidence.innerText(), /Service unconfirmed/);
  await toggle.click();

  await control.click();
  const joint = 'The socket counters confirm the overlap. <x-link>';
  await answer({
    ...done,
    steps: [...steps, { key: 'socket_link', label: 'Match sender to recipient', finding: 2, text: joint }],
  });
  await panel.getByText('Socket check', { exact: true }).waitFor();
  assert.ok((await panel.innerText()).includes(joint));
  assert.equal(await panel.locator('x-link').count(), 0);
  await panel.getByText('3 evidence checks').click();
  await panel.locator('li button').last().click();
  assert.equal(await evidence.locator('[data-iv-view=processes]').count(), 1);
  assert.ok((await evidence.innerText()).includes(joint));
  await toggle.click();

  // Only the explicit watch confirmation polls. Paused time is skipped
  // without extending the deadline or requesting another model run.
  const watch = page.locator('#aiWatch');
  const act = (v) => watch.locator('[data-watch="' + v + '"]').click();
  const tick = (seconds) =>
    page.evaluate((delta) => {
      window.qaAI.snapshot.now += delta;
      S.now = window.qaAI.snapshot.now;
      ivValidate('snapshot', S);
      return S.now;
    }, seconds);
  const startCount = (await calls()).length;
  await act('preview');
  assert.match(await watch.innerText(), /this app and rule.*30 minutes/);
  assert.equal((await calls()).length, startCount);
  await act('start');
  const start = (await calls()).at(-1);
  assert.equal(start.op, 'watch');
  assert.equal(start.since, snapshot.now);
  await answer({ now: snapshot.now, match: null });
  await tick(3);
  assert.equal((await calls()).length, startCount + 1);
  await tick(3);
  await act('pause');
  await answer({ now: snapshot.now + 6, match: { t: snapshot.now + 3, kind: 'burst' } });
  assert.match(await watch.innerText(), /Paused.*Coverage gap/);
  const resumed = await tick(10);
  assert.equal((await calls()).length, startCount + 2);
  await act('resume');
  assert.equal((await calls()).at(-1).since, resumed);
  await answer({ now: resumed, match: null });
  const found = await tick(6);
  await answer({ now: found, match: { t: found, kind: 'burst' } });
  assert.match(await watch.innerText(), /Another alert.*Coverage gap/);
  await tick(6);
  assert.equal((await calls()).length, startCount + 4);
  await act('stop');
  await act('preview');
  await act('start');
  await answer({ now: found + 6, match: null });
  await tick(1801);
  assert.match(await watch.innerText(), /Watch ended.*Coverage gap/);
  assert.ok((await calls()).slice(startCount).every((m) => m.op === 'watch'));

  // A refresh cannot switch anchors, reuse old findings or invoke AI.
  const refresh = page.locator('#aiRefresh');
  await page.evaluate(() => {
    const d = window.qaAI.cases[ivSession.data.note.id];
    d.revision = 'a'.repeat(32);
    d.anchor.note += 1;
  });
  await refresh.click();
  assert.match(await page.locator('#ivNote').innerText(), /did not match/);
  assert.ok((await panel.innerText()).includes(joint));
  await page.evaluate(() => {
    const d = window.qaAI.cases[ivSession.data.note.id];
    d.anchor.note = d.note.id;
    d.after.coverage = 30;
    d.findings.reverse();
  });
  const priorReads = (await calls()).length;
  await refresh.click();
  assert.match(await page.locator('#ivNote').innerText(), /Following minute detail/);
  assert.equal((await calls()).length, priorReads);
  assert.equal(await evidence.locator('[data-iv-view=processes]').count(), 1);
  assert.ok(!(await evidence.innerText()).includes(joint));
  assert.equal(await watch.isVisible(), false);
  await toggle.click();
  assert.equal((await calls()).at(-1).revision, 'a'.repeat(32));
  await answer(done);
  await panel.locator('.aiSummary').waitFor();

  // Failed runs, stale revisions and invented citations cannot replace the
  // original priority or present an unsupported explanation.
  for (const bad of [
    { status: 'failed', error: 'Start Ollama on this computer, then retry.' },
    { ...done, revision: 'another-revision' },
    { ...done, result: { ...result, citations: [2] } },
    { ...done, steps: [{ ...steps[0], finding: -1 }] },
  ]) {
    await control.click();
    await answer(bad);
    await panel.getByRole('alert').waitFor();
    assert.ok(!(await panel.innerText()).includes(result.summary));
    assert.equal(await control.innerText(), 'Retry');
  }
  await control.click();
  await answer({ status: 'running' });
  await page.waitForFunction(() => !!window.qaAI.answer);
  const poll = (await calls()).at(-1);
  assert.equal(poll.op, 'poll');
  await control.click();
  const cancel = (await calls()).at(-1);
  assert.equal(cancel.op, 'cancel');
  assert.equal(cancel.job, poll.job);
  await answer(done);
  assert.equal(await panel.getAttribute('data-status'), 'cancelled');

  // Start only on explicit investigation, even with the session option on.
  await auto.check();
  await page.keyboard.press('Escape');
  const prior = (await calls()).length;
  await open('cpu');
  assert.equal((await calls()).length, prior + 1);
  assert.equal(await auto.isChecked(), true);
  assert.equal(await panel.isVisible(), true);
  // A clear can precede the initial reply containing the job identifier.
  await page.evaluate(() => ivValidate('clear', S));
  await answer({ status: 'running', job: 'late-start' });
  const last = (await calls()).at(-1);
  assert.equal(last.op, 'cancel');
  assert.equal(last.job, 'late-start');
  assert.equal(await panel.count(), 0);
  await open('listen');
  assert.equal(await auto.isChecked(), false);
  assert.equal((await calls()).length, prior + 2);

  // Never carry automatic consent into saved evidence or transfer citations
  // between an alert and its snapshot. Even retry requires a fresh decision.
  const saved = page.locator('[data-iv-section=saved]');
  const once = page.locator('#aiSaved');
  const asks = [];
  let accept = false;
  page.on('dialog', (d) => {
    asks.push(d.message());
    return accept ? d.accept() : d.dismiss();
  });
  await auto.check();
  await saved.press('Enter');
  assert.equal(asks.length, 0);
  assert.equal(await auto.isVisible(), false);
  await once.press('Enter');
  assert.match(asks[0], /once.*saved snapshot/i);
  assert.match(asks[0], /Ollama/);
  assert.match(asks[0], /New listening port/);
  assert.equal((await calls()).length, prior + 2);
  accept = true;
  await once.click();
  const approved = (await calls()).at(-1);
  assert.equal(approved.op, 'startSnapshot');
  assert.equal(approved.approved, true);
  assert.equal(approved.revision, await page.evaluate(() => ivSession.data.revision));
  const analysis = {
    status: 'complete',
    steps: [{ key: 'saved_minute', finding: -1, label: 'Saved minute', text: 'Only partial coverage.' }],
    result: { ...result, citations: [-1] },
  };
  await answer(analysis);
  assert.ok((await panel.innerText()).includes(analysis.steps[0].text));
  assert.equal(await panel.locator('.aiRule').count(), 0);
  assert.equal(await refresh.isVisible(), false);
  assert.equal(await watch.isVisible(), false);
  await panel.locator('.aiSources').getByRole('button', { name: 'Saved snapshot' }).click();
  assert.equal(await saved.getAttribute('aria-pressed'), 'true');
  await once.click();
  assert.equal(asks.length, 2);
  accept = false;
  await control.click();
  assert.equal(asks.length, 3);
  assert.equal((await calls()).length, prior + 3);
  accept = true;
  await control.click();
  await answer(done);
  await panel.getByRole('alert').waitFor();
  await control.click();
  await page.locator('[data-iv-section=windows]').click();
  await answer({ status: 'running', job: 'late-snapshot' });
  const late = (await calls()).at(-1);
  assert.equal(late.op, 'cancel');
  assert.equal(late.job, 'late-snapshot');
  assert.equal(await panel.isVisible(), false);
  assert.equal(await toggle.innerText(), 'Run local AI');
  await saved.click();
  await once.click();
  await answer({ status: 'running', job: 'erased-snapshot' });
  await page.evaluate(() => ivValidate('snapshot', {
    ...S, alertSnapshots: { ...S.alertSnapshots, revision: S.alertSnapshots.revision + 1 },
  }));
  assert.equal(await panel.count(), 0);
  assert.equal((await calls()).at(-1).job, 'erased-snapshot');
  assert.equal((await calls()).at(-1).op, 'cancel');
  for (const m of await calls()) {
    const expected = ['action', 'id', 'op', 'revision'];
    if (m.op === 'watch') expected.push('since');
    else if (m.op === 'startSnapshot') expected.push('approved');
    else if (m.op !== 'start') expected.push('job');
    assert.deepEqual(Object.keys(m).sort(), expected.sort());
  }
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const fixture = dashboardInput();
  const exe = path.join(
    os.homedir(),
    'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
  );
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(exe) ? exe : chromium.executablePath()),
  });
  try {
    for (const windows of [false, true]) await exercise(browser, fixture, windows);
    console.log('Local AI controls, linked evidence and cancellation passed on both bridges.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
