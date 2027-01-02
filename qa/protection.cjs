'use strict';

// The native chooser owns the filename. Neither host should ever receive a
// path, scan options, or a request to share the result from this page.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const { dashboardInput } = require('./dashboard-input.cjs');

function bridge({ snapshot, windows }) {
  const qa = (window.qaScan = { calls: [], invalid: [], status: { state: 'unavailable', reason: 'missing' } });
  const schedule = window.setTimeout;
  window.setTimeout = (fn, delay, ...args) =>
    schedule(fn, qa.drop && [18000, 900000].includes(delay) ? 10 : delay, ...args);
  let deliver;
  function postMessage(m) {
    const reply = (data, ok = true) => queueMicrotask(() =>
      deliver({ id: m.id, ok, data: structuredClone(data), error: ok ? '' : 'Cannot open private-path' }));
    if (m.action === 'snapshot') return reply({ ...snapshot, appearance: 'system' });
    if (m.action === 'icons') return reply({});
    if (!['scanStatus', 'pickScan', 'cancelScan'].includes(m.action) || Object.keys(m).length !== 2)
      qa.invalid.push(m);
    qa.calls.push(m.action);
    if (qa.drop === m.action) return;
    if (qa.fail === m.action) return reply(null, false);
    if (m.action === 'pickScan') {
      if (!qa.choice) return reply(null);
      qa.status = qa.choice;
    }
    if (m.action === 'cancelScan') {
      if (qa.status.reason === 'cleanup') return reply(qa.status);
      const running = qa.status.state === 'running';
      if (running && qa.delayStop) return reply(qa.status = { state: 'stopping' });
      qa.status = { state: 'idle' };
      return reply(running ? { state: 'cancelled' } : qa.status);
    }
    if (m.action === 'scanStatus' && qa.hold) {
      qa.hold = false;
      qa.release = () => reply({ state: 'match', signature: 'Late answer' });
      return;
    }
    reply(qa.status);
  }
  if (windows) {
    window.chrome ||= {};
    window.chrome.webview = { postMessage, addEventListener: (_, fn) => (deliver = (packet) => fn({ data: { packet } })) };
  } else {
    window.webkit = { messageHandlers: { bridge: { postMessage } } };
    deliver = (packet) => window.receive(packet);
  }
}

async function exercise(browser, snapshot, { width, height, colorScheme, windows }) {
  const page = await browser.newPage({
    viewport: { width, height }, colorScheme, reducedMotion: 'reduce', offline: true, serviceWorkers: 'block', timezoneId: 'UTC',
  });
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
  page.on('request', (r) => errors.push(r.url()));
  if (!process.env.CI) page.setDefaultTimeout(5000);
  await page.clock.setFixedTime(new Date(snapshot.now * 1000));
  await page.evaluate(bridge, { snapshot, windows });
  await page.setContent(fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8'));
  await page.locator('#sharedPlot svg').waitFor();

  const body = page.locator('#content');
  const button = (name) => page.getByRole('button', { name, exact: true });
  const title = (name) => body.getByRole('heading', { name, exact: true }).waitFor();
  const calls = () => page.evaluate(() => qaScan.calls);
  const check = async (state) => {
    if (process.env.SILLAGE_SHOTS) await page.screenshot({
      path: path.join(process.env.SILLAGE_SHOTS, `protection-${state}-${width}-${colorScheme}.png`),
    });
    assert.doesNotMatch(await body.innerHTML(), /private-path|undefined|Infinity|NaN|Late answer|\[object/);
    assert.deepEqual(await page.locator('html, .topnav, .utilities, #pages, #scroll, #content, #content *')
      .evaluateAll((nodes) => nodes.filter((n) => n.clientWidth && n.scrollWidth > n.clientWidth + 1)
        .map((n) => n.id || n.className || n.tagName)), [], state + ' at ' + width);
  };
  const choose = async (result) => {
    await page.evaluate((choice) => (qaScan.choice = choice), result);
    await body.getByRole('button', { name: /Choose/ }).click();
  };
  const running = { state: 'running' };
  const measured = { bytes: 4096, engine: '1.5.5', elapsed: 3.62, definitions: 1798761600 };

  assert.deepEqual(await calls(), []);
  await button('File check').press('Enter');
  await title('Set up ClamAV');
  assert.equal(await button('File check').getAttribute('aria-current'), 'page');
  assert.match(await body.innerText(), /FreshClam/);
  assert.match(await body.innerText(), windows ? /Windows ZIP/ : /macOS installer/);
  if (windows) assert.match(await body.innerText(), /1\.4\.7 for x64 or 1\.5\.5 for ARM64/);
  assert.deepEqual(await calls(), ['scanStatus']);
  await check('setup');
  await page.evaluate(() => (qaScan.status = { state: 'idle' }));
  await button('Check again').press('Enter');
  await title('Check a file for malware');
  assert.match(await body.innerText(), /64 MiB/);
  assert.match(await body.innerText(), /on this device/);
  assert.match(await body.innerText(), /automatically/);
  assert.ok(await button('Choose file…').evaluate((b) => b.matches(':focus-visible')));
  await check('ready');
  await page.keyboard.press('Enter'); // Dismiss the native picker.
  await page.waitForFunction(() => qaScan.calls.includes('pickScan'));
  await title('Check a file for malware');
  assert.deepEqual(await calls(), ['scanStatus', 'scanStatus', 'pickScan']);

  await choose(running);
  await title('Checking the file…');
  await check('active');
  await page.evaluate(() => ((qaScan.hold = true), (qaScan.delayStop = true)));
  await page.waitForFunction(() => qaScan.release);
  await button('Cancel check').press('Enter');
  await title('Stopping the check…');
  await page.evaluate(() => qaScan.release());
  await title('Stopping the check…');
  assert.equal(await body.getByRole('button', { name: /Choose/ }).count(), 0);
  await page.evaluate(() => ((qaScan.delayStop = false), (qaScan.status = { state: 'cancelled' })));
  await title('Check cancelled');
  await check('cancelled');

  await choose(running);
  await page.evaluate((details) => (qaScan.status = {
    state: 'match', signature: 'Example.Pattern-012', path: 'private-path', ...details,
  }), measured);
  await title('ClamAV found a match');
  assert.match(await body.innerText(), /Keep the file closed/);
  assert.match(await body.innerText(), /Example\.Pattern-012/);
  assert.match(await body.innerText(), /Jan 1, 2027/);
  assert.match(await body.innerText(), /false alarm/);
  assert.equal(await body.locator('[data-act=exportPage]').count(), 0);
  await check('match');
  await button('Clear result').click();
  await title('Check a file for malware');
  assert.doesNotMatch(await body.innerText(), /Example\.Pattern-012/);
  await choose({ state: 'match', signature: 'Long'.repeat(32), ...measured });
  await title('ClamAV found a match');
  assert.equal(await body.locator('img').count(), 0);
  await check('long');
  await choose({ state: 'match', signature: '<img src=private-path>', ...measured });
  await title('File check incomplete');
  assert.equal(await body.locator('img').count(), 0);
  await check('untrusted');
  await choose({ state: 'no_match', engine: '/private-path' });
  await title('File check incomplete');
  await check('partial');
  await choose({ state: 'no_match', ...measured });
  await title('ClamAV reported no match');
  assert.match(await body.innerText(), /still be harmful/);
  assert.doesNotMatch(await body.innerText(), /safe to open|clean file/i);
  await check('no-match');

  // If a new chooser fails, a cached answer from the first file cannot
  // stand in for the second. A status refresh may only report readiness.
  await page.evaluate(() => (qaScan.fail = 'pickScan'));
  await choose(running);
  await title('Scanner unavailable');
  await check('error');
  await page.evaluate(() => (qaScan.fail = null));
  await button('Check again').click();
  await title('Check a file for malware');
  assert.doesNotMatch(await body.innerText(), /ClamAV reported no match/);
  await choose({ state: 'no_match', ...measured });
  await title('ClamAV reported no match');
  await choose(null);
  await title('Check a file for malware');

  // If the picker or a status reply times out, try to stop the job.
  // Leave a retry button when the host cannot confirm the stop.
  await page.evaluate(() => ((qaScan.drop = 'pickScan'), (qaScan.fail = 'cancelScan')));
  await choose(running);
  await title('Stop unconfirmed');
  assert.deepEqual((await calls()).slice(-2), ['pickScan', 'cancelScan']);
  await page.evaluate(() => ((qaScan.drop = null), (qaScan.fail = null)));
  await button('Try stopping again').click();
  await title('Check a file for malware');
  await page.evaluate(() => (qaScan.drop = 'scanStatus'));
  await choose(running);
  await title('Check cancelled');
  assert.deepEqual((await calls()).slice(-2), ['scanStatus', 'cancelScan']);
  await page.evaluate(() => (qaScan.drop = null));

  for (const [reason, expected] of Object.entries({
    stale: /FreshClam/, encrypted: /encrypted/, limit: /limit/, changed: /changed/,
    too_large: /64 MiB/, empty: /empty/, unreadable: /read/, invalid_file: /local file/,
    timeout: /two minutes/, failed: /finish/, busy: /another check/i, cleanup: /temporary copy/, unknown: /finish/,
  })) {
    await choose({ state: 'incomplete', reason });
    await title('File check incomplete');
    assert.match(await body.innerText(), expected, reason);
    assert.doesNotMatch(await body.innerText(), /ClamAV reported no match/);
    if (reason === 'stale') await check('stale');
    if (reason === 'cleanup') assert.equal(await button('Clear result').count(), 0);
  }

  await choose(running);
  await title('Checking the file…');
  await page.locator('#pages [data-val=overview]').click();
  await page.locator('#sharedPlot svg').waitFor();
  assert.equal((await calls()).at(-1), 'cancelScan');
  await button('File check').click();
  await title('Check a file for malware');
  await choose({ state: 'unavailable', reason: 'unsupported' });
  await title('ClamAV couldn’t be verified');
  await button('Check again').click();
  await title('Check a file for malware');
  await choose({ state: 'match', signature: 'Old-Result', ...measured });
  await title('ClamAV found a match');
  await page.evaluate(() => window.__protectionClosed());
  await page.locator('#sharedPlot svg').waitFor();
  await button('File check').click();
  await title('Check a file for malware');
  assert.doesNotMatch(await body.innerText(), /Old-Result/);
  await page.locator('#pages [data-val=overview]').click();
  await page.locator('#sharedPlot svg').waitFor();
  await page.evaluate((details) => (qaScan.status = { state: 'no_match', ...details }), measured);
  await button('File check').click();
  await title('Scanner unavailable');
  await button('Check again').click();
  await title('Check a file for malware');
  await page.evaluate(() => {
    agentBadge({ enabled: true, grants: 99, pending: 0 });
    document.getElementById('status').textContent = 'Unavailable';
  });
  await check('with-agents');
  assert.deepEqual(await page.evaluate(() => qaScan.invalid), []);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const { snapshot } = dashboardInput();
  const browser = await chromium.launch({ executablePath: process.env.MACSCOPE_CHROMIUM || process.env.CHROME_PATH || chromium.executablePath() });
  try {
    await Promise.all([
      { width: 1440, height: 900, colorScheme: 'light', windows: false },
      { width: 880, height: 620, colorScheme: 'dark', windows: true },
      { width: 390, height: 844, colorScheme: 'dark', windows: false },
      { width: 320, height: 680, colorScheme: 'light', windows: true },
    ].map((size) => exercise(browser, snapshot, size)));
    console.log('File check passed on both desktop bridges with synthetic results.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
