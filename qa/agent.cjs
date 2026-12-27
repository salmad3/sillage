'use strict';

// Exercise approval and revocation from the packed page without opening a
// listener, connecting a client or touching a user's network history.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ f, windows }) {
  const state = { enabled: false, live: true, pending: [], grants: [], log: [] };
  const qa = (window.qaAccess = { calls: [], state, snapshot: f.snapshot });
  let deliver;
  function postMessage(m) {
    const reply = (data) => {
      const packet = { id: m.id, ok: true, data: structuredClone(data) };
      queueMicrotask(() => deliver(packet));
    };
    switch (m.action) {
      case 'snapshot':
        return reply({ ...f.snapshot, agentAccess: {
          enabled: state.enabled, grants: state.grants.length, pending: state.pending.length,
        } });
      case 'icons': return reply({});
      case 'rules': return reply(f.rules);
      case 'siteTraffic': return reply(f.traffic.source);
      case 'siteTrafficTick': return;
      case 'spikeDetail': return reply({ ...f.traffic.spikes[m.t], shareId: 'spike-case' });
      case 'eventDetail': return reply({ ...f.cases[m.note], shareId: 'alert-case' });
      case 'agentAccess': break;
      default: throw Error('Unexpected request ' + m.action);
    }
    const { action, id, ...fields } = m;
    qa.calls.push(fields);
    const pending = state.pending.find((r) => r.id === m.accessId);
    switch (m.op) {
      case 'status':
        if (qa.hold) {
          qa.hold = false;
          const data = structuredClone(state);
          qa.release = () => reply(data);
          return;
        }
        break;
      case 'enable': state.enabled = true; break;
      case 'disable': Object.assign(state, { enabled: false, pending: [], grants: [] }); break;
      case 'approve':
        state.grants.push({
          ...pending, names: m.names, scopes: m.scopes, minutes: m.minutes,
          expiresIn: m.duration * 60, remaining: 60,
        });
        state.pending = state.pending.filter((r) => r !== pending);
        state.log.unshift({ client: pending.client, code: pending.code, event: 'Approved <x-qa>', age: 0 });
        break;
      case 'deny': state.pending = state.pending.filter((r) => r !== pending); break;
      case 'revoke': state.grants = state.grants.filter((r) => r.id !== m.accessId); break;
      case 'closeCase':
        state.grants = state.grants.filter((r) => !r.scopes.includes('case') && !r.scopes.includes('snapshot'));
        return reply({ ...state, replacement: 'new-handle' });
      default: throw Error('Unexpected access operation');
    }
    reply(state);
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
    reducedMotion: 'reduce',
    timezoneId: 'UTC',
    offline: true,
    serviceWorkers: 'block',
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('request', (r) => errors.push(r.url()));
  if (!process.env.CI) page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date(f.snapshot.now * 1000));
  await page.evaluate(bridge, { f, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();
  const dialog = page.locator('#agentDialog');
  const click = (selector) => page.locator(selector).click();
  const action = (op) => dialog.locator('[data-ag="' + op + '"]');
  const calls = () => page.evaluate(() => window.qaAccess.calls.filter((r) => r.op !== 'status'));
  const pending = (id, code, client = 'Codex') => ({ id, code, client, expiresIn: 120 });
  const update = (entries) => page.evaluate((entries) => {
    window.qaAccess.state.pending = entries;
    return agentRead(agentSession);
  }, entries);
  const fits = async () => {
    const panels = '.topnav, #pages, .utilities, #agentDialog, #agBody, #ivDialog[open] .ivHead';
    assert.deepEqual(await page.locator(panels).evaluateAll(
      (nodes) => nodes.filter((n) => n.scrollWidth > n.clientWidth + 1).map((n) => n.id || n.className),
    ), [], 'Horizontal overflow at ' + page.viewportSize().width + 'px');
  };
  const allow = action('approve');
  const match = dialog.locator('#agMatch');
  const reason = dialog.locator('#agReason');
  const needsMatch = async () => {
    assert.equal(await allow.getAttribute('aria-describedby'), 'agReason');
    assert.match(await reason.innerText(), /confirm.*code/i);
    assert.equal(await allow.isDisabled(), true);
  };
  const names = dialog.locator('#agNames');
  await click('#preferences button');
  await click('#content [data-act=agentManage]');
  assert.deepEqual(await calls(), []);
  await page.keyboard.press('Tab');
  assert.ok(await action('close').evaluate((n) => n.matches(':focus-visible')));
  await page.keyboard.press('Tab');
  assert.ok(await action('enable').evaluate((n) => n.matches(':focus-visible')));
  await page.keyboard.press('Enter');
  assert.equal(await page.locator('#agentStatus').isVisible(), true);
  const first = pending('one', '009108');
  const second = pending('two', '672321');
  await update([first, second]);
  await action('review').first().click();
  assert.equal(await dialog.locator('.agPair code').textContent(), first.code);
  assert.equal(await names.isChecked(), false);
  assert.equal(await dialog.locator('#agMinutes').isDisabled(), true);
  await match.check();
  assert.equal(await allow.isDisabled(), true);
  assert.match(await reason.innerText(), /select.*source/i);
  await dialog.locator('[name=scope][value=live]').check();
  assert.equal(await reason.textContent(), '');
  await names.check();
  await update([second]);
  assert.equal(await allow.count(), 0);
  assert.match(await dialog.innerText(), /no longer available/);
  await action('review').click();
  assert.equal(await match.isChecked(), false);
  assert.equal(await names.isChecked(), false);
  assert.equal(await dialog.locator('[name=scope]:checked').count(), 0);
  await action('deny').click();
  assert.deepEqual(await calls(), [{ op: 'enable' }, { op: 'deny', accessId: second.id }]);

  // Ordinary status polls preserve choices. A late status reply cannot
  // resurrect a pending request after its approval.
  const third = pending('three', '892179', 'Claude Desktop');
  await update([third]);
  await action('review').click();
  const scopes = ['live', 'history', 'alerts'];
  for (const scope of scopes) await dialog.locator('[name=scope][value=' + scope + ']').check();
  await dialog.locator('#agMinutes').selectOption('60');
  await dialog.locator('#agDuration').selectOption('15');
  await update([{ ...third, expiresIn: 42 }]);
  assert.match(await dialog.locator('#agPreview').innerText(), /Past 60 min.*Names hidden/);
  assert.equal(await allow.isDisabled(), true);
  await needsMatch();
  await match.check();
  assert.equal(await reason.textContent(), '');
  await fits();
  const viewport = page.viewportSize();
  // Check both sides of the compact toolbar and reach the decision by scrolling.
  for (const [width, height] of [[390, 844], [320, 568], [951, 620], [1061, 720], [1191, 844], [1331, 844]]) {
    await page.setViewportSize({ width, height });
    await fits();
    await allow.scrollIntoViewIfNeeded();
    const rect = await allow.boundingBox();
    assert.ok(rect.y >= 0 && rect.y + rect.height <= height);
  }
  await page.setViewportSize(viewport);
  const checks = await dialog.evaluate((dialog) => {
    const luminance = (rgb) => {
      const [r, g, b] = rgb.match(/\d+/g).map((v) => Number(v) / 255)
        .map((v) => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const contrast = (selector, parent) => {
      const style = (s) => getComputedStyle(dialog.querySelector(s));
      const a = luminance(style(selector).color);
      const b = luminance(style(parent).backgroundColor);
      return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    };
    return {
      warning: contrast('.agPreview p:last-child', '.agPreview'),
      expires: contrast('#agExpires', '.agPair'),
      code: contrast('.agPair code', '.agPair'),
      approve: contrast('[data-ag=approve]', '[data-ag=approve]'),
      motion: dialog.getAnimations({ subtree: true }).length,
    };
  });
  assert.equal(checks.motion, 0);
  for (const key of ['warning', 'expires', 'code', 'approve']) assert.ok(checks[key] >= 4.5, key);
  await page.evaluate(() => {
    window.qaAccess.hold = true;
    agentRead(agentSession);
  });
  await allow.click();
  await page.evaluate(() => window.qaAccess.release());
  assert.deepEqual((await calls()).at(-1), {
    op: 'approve', accessId: third.id, duration: 15, minutes: 60, names: false, scopes,
  });
  assert.match(await dialog.innerText(), /60 reads left/);
  await click('#agHistory summary');
  assert.match(await dialog.innerText(), /Approved <x-qa>/);
  assert.equal(await page.locator('x-qa').count(), 0);
  await fits();
  await page.keyboard.press('Escape');
  assert.ok(await page.locator('#content [data-act=agentManage]').evaluate((n) => n === document.activeElement));
  await click('#agentStatus');
  await action('revoke').click();
  assert.deepEqual((await calls()).at(-1), { op: 'revoke', accessId: third.id });
  await action('close').click();
  await page.evaluate(() => window.__go(1));

  const alert = Object.values(f.cases).find((r) => r.note.kind === 'burst');
  await page.evaluate((n) => detachedCase(n), alert.note);
  await click('#caseDetached [data-act=caseExplain]');
  await click('#ivShare');
  await update([pending('four', '552390', 'Claude Code')]);
  await action('review').click();
  assert.equal(await dialog.locator('[name=scope], #agMinutes').count(), 0);
  assert.equal(await names.isChecked(), false);
  await names.check();
  await match.check();
  await fits();
  await allow.click();
  assert.deepEqual((await calls()).at(-1), {
    op: 'approve', accessId: 'four', duration: 5, minutes: 5, names: true,
    scopes: ['case'], revision: 'alert-case',
  });
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#ivDialog').isVisible(), true);
  await click('#ivClose');
  assert.deepEqual((await calls()).at(-1), { op: 'closeCase', revision: 'alert-case' });
  await click('#caseDetached [data-act=caseExplain]');
  await page.waitForFunction(() => ivSession.data.shareId === 'new-handle');
  // A snapshot is a separate, narrower choice. An active or pending case
  // approval cannot share a snapshot, even for the same investigation.
  await click('[data-iv-section=saved]');
  const shareSaved = page.locator('#ivShareSaved');
  await shareSaved.press('Enter');
  assert.equal(await page.locator('#ivDialog').evaluate((d) => d.open && getComputedStyle(d).visibility === 'hidden'), true);
  await update([pending('saved', '425376')]);
  await action('review').click();
  assert.equal(await match.isChecked(), false);
  assert.equal(await allow.isDisabled(), true);
  assert.equal(await dialog.locator('#agNames, [name=scope], #agMinutes').count(), 0);
  assert.match(await dialog.locator('#agPreview').innerText(), /Saved snapshot.*Names hidden/);
  await needsMatch();
  const prompt = await dialog.innerText();
  assert.ok(prompt.includes(alert.note.title) && prompt.includes(alert.note.app));
  assert.match(prompt, /provider/);
  assert.match(prompt, /ports/);
  await match.check();
  assert.equal(await reason.textContent(), '');
  await match.uncheck();
  await needsMatch();
  await match.check();
  await fits();
  await page.setViewportSize({ width: 390, height: 844 });
  await fits();
  await allow.press('Enter');
  assert.deepEqual((await calls()).at(-1), {
    op: 'approve', accessId: 'saved', duration: 5, minutes: 5, names: false,
    scopes: ['snapshot'], revision: 'new-handle',
  });
  assert.match(await dialog.innerText(), /Saved snapshot/);
  await page.keyboard.press('Escape');
  assert.ok(await shareSaved.evaluate((n) => n === document.activeElement));
  assert.equal(await shareSaved.isVisible(), true);
  await page.setViewportSize(viewport);
  await click('[data-iv-section=windows]');
  assert.deepEqual((await calls()).at(-1), { op: 'closeCase', revision: 'new-handle' });
  assert.equal(await page.evaluate(() => window.qaAccess.state.grants.length), 0);
  await click('#ivClose');
  await page.keyboard.press('Escape');

  await click('#siteTraffic');
  await click('#stPeak');
  await click('#sgInvestigate');
  await click('#ivShare');
  await update([pending('five', '668230')]);
  await action('review').click();
  assert.equal(await dialog.locator('#agNames, [name=scope], #agMinutes').count(), 0);
  await match.check();
  await fits();
  await allow.click();
  assert.deepEqual((await calls()).at(-1), {
    op: 'approve', accessId: 'five', duration: 5, minutes: 5, names: false,
    scopes: ['case'], revision: 'spike-case',
  });
  await page.evaluate(() => window.__go(1));
  assert.equal(await dialog.isVisible(), false);
  assert.deepEqual((await calls()).at(-1), { op: 'closeCase', revision: 'spike-case' });
  await click('#agentStatus');
  await action('disable').click();
  assert.equal(await page.locator('#agentStatus').isVisible(), false);
  await action('close').click();
  await page.evaluate(() => (window.qaAccess.state.live = false));
  await click('#preferences button');
  await click('#content [data-act=agentManage]');
  assert.equal(await action('enable').count(), 0);
  assert.match(await dialog.innerText(), /Monitoring paused/);
  await action('close').click();
  await page.evaluate(async (n) => {
    window.qaAccess.snapshot.live = false;
    await refresh();
    detachedCase(n);
  }, alert.note);
  await click('#caseDetached [data-act=caseSaved]');
  assert.equal(await shareSaved.isDisabled(), true);
  assert.equal(await page.locator('#aiSaved').isDisabled(), true);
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
    console.log('Agent access controls passed on both desktop bridges with synthetic evidence.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
