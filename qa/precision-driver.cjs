'use strict';

// Shared browser checks for the HTTP/2 and HTTP/3 loopback fixtures. Each
// platform provisions its own temporary profiles and native receiver.
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');
const origin = 'chrome-extension://mcfgfbcobllidefogjblgbkkjbemmnen/';

async function openProfile({ dir, executablePath, env, ext, server }) {
  const protocol = server.protocol;
  const ctx = await chromium.launchPersistentContext(dir, {
    executablePath,
    env,
    headless: true,
    timeout: 15000,
    ignoreDefaultArgs: ['--disable-extensions'],
    args: [
      '--disable-background-networking',
      '--disable-component-update',
      '--disable-sync',
      '--no-first-run',
      '--no-default-browser-check',
      '--use-mock-keychain',
      '--password-store=basic',
      '--no-proxy-server',
      '--host-resolver-rules=MAP meter.example 127.0.0.1, MAP * ~NOTFOUND',
      '--ignore-certificate-errors-spki-list=' + server.pin,
      ...(protocol === 'h3'
        ? ['--enable-quic', '--origin-to-force-quic-on=meter.example:' + server.port]
        : []),
      '--disable-extensions-except=' + ext,
      '--load-extension=' + ext,
    ],
  });
  try {
    const worker =
      ctx.serviceWorkers().find((w) => w.url().startsWith(origin)) ||
      (await ctx.waitForEvent('serviceworker', {
        predicate: (w) => w.url().startsWith(origin),
        timeout: 15000,
      }));
    const options = await ctx.newPage();
    await options.goto(origin + 'status.html');
    assert.equal(
      (await options.evaluate(() =>
        chrome.runtime.sendMessage({ action: 'measureStatus' }).catch(() => null),
      )) ?? null,
      null,
    );
    assert.equal(await options.locator('#showMeter').isVisible(), false);
    const tab = async () => {
      const page = await ctx.newPage();
      const response = await page.goto('https://meter.example:' + server.port + '/fixture?private=ignored', {
        timeout: 7000,
      });
      assert.equal(response.status(), 200);
      return page;
    };
    const closeAction = async () => {
      await options.evaluate(() => chrome.extension.getViews({ type: 'popup' })[0]?.close());
      await options.waitForFunction(
        async () => (await chrome.runtime.getContexts({ contextTypes: ['POPUP'] })).length === 0,
        null,
        { timeout: 3000, polling: 50 },
      );
    };
    const openAction = async (page) => {
      // Chromium may still be dismissing the previous toolbar surface after
      // its document closes. Retry only opening, never a Start or Stop click.
      for (let attempt = 0; ; attempt++) {
        await page.bringToFront();
        await page.waitForFunction(() => document.visibilityState === 'visible', null, { timeout: 3000 });
        try {
          await worker.evaluate(async () => {
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            await chrome.action.openPopup({ windowId: tab.windowId });
          });
          break;
        } catch (error) {
          if (attempt >= 3 || !/Failed to open popup/i.test(error.message)) throw error;
          await closeAction();
          await new Promise((resolve) => setTimeout(resolve, 150 * 2 ** attempt));
        }
      }
      await options.waitForFunction(
        () => {
          const win = chrome.extension.getViews({ type: 'popup' })[0];
          return win && win.document.getElementById('showLink')?.clientWidth;
        },
        null,
        { timeout: 5000, polling: 50 },
      );
    };
    const popup = async (page, start) => {
      await openAction(page);
      const click = (id) =>
        options.evaluate(
          (id) => chrome.extension.getViews({ type: 'popup' })[0].document.getElementById(id).click(),
          id,
        );
      await click('showMeter');
      const read = async (live) => {
        const result = await options.waitForFunction(
          (live) => {
            const doc = chrome.extension.getViews({ type: 'popup' })[0]?.document;
            if (!doc || doc.getElementById('meterToggle').disabled) return false;
            const error = doc.getElementById('meterError').textContent;
            if (error) return { error };
            const active = doc.getElementById('meter').hasAttribute('data-live');
            if (live !== active) return false;
            return {
              active,
              host: doc.getElementById('meterSite').textContent,
              ids: doc.getElementById('meterIDs').textContent,
              bytes: doc.getElementById('meterBytes').title,
              overflow: doc.body.scrollWidth > 390 || doc.body.scrollHeight > 600,
            };
          },
          live,
          { timeout: 7000 },
        );
        const r = await result.jsonValue();
        assert.ok(!r.error, r.error);
        assert.equal(r.host, 'meter.example');
        assert.equal(r.overflow, false);
        return r;
      };
      let view = await read(!start);
      if (start) {
        await click('meterToggle');
        view = await read(true);
      } else {
        await click('meterToggle');
        await read(false);
      }
      await closeAction();
      return view;
    };
    const simulatePublicPeer = async () => {
      // Only this disposable service worker's address classifier maps our
      // exact loopback peer to a public fixture. No packaged code is changed.
      await worker.evaluate(() => {
        const real = publicAddress;
        publicAddress = (value) => (value === '127.0.0.1' ? '8.8.8.8' : real(value));
      });
    };
    return {
      ctx,
      tab,
      popup,
      openAction,
      closeAction,
      worker,
      options,
      simulatePublicPeer,
      protocol,
      sizes: server.sizes,
    };
  } catch (error) {
    await ctx.close();
    throw error;
  }
}

async function transfer(profile, page, route) {
  // Use an independent protocol observer to compare exact encoded lengths.
  const observer = await profile.ctx.newCDPSession(page);
  let timer;
  try {
    await observer.send('Network.enable');
    let id, response;
    observer.on('Network.responseReceived', (e) => {
      if (new URL(e.response.url).pathname === route) {
        response = e.response;
        id = e.requestId;
      }
    });
    const bytes = new Promise((resolve) =>
      observer.on('Network.loadingFinished', (e) => {
        if (e.requestId === id) resolve(e.encodedDataLength);
      }),
    );
    const size = await page.evaluate(
      async (route) =>
        (await (await fetch(route, { signal: AbortSignal.timeout(6000) })).arrayBuffer()).byteLength,
      route,
    );
    const rx = await Promise.race([
      bytes,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error('No completion')), 2000);
      }),
    ]);
    assert.equal(response.protocol, profile.protocol);
    assert.equal(response.status, 200);
    assert.equal(response.remoteIPAddress, '127.0.0.1');
    assert.equal(size, profile.sizes[route]);
    assert.ok(rx >= size);
    return rx;
  } finally {
    clearTimeout(timer);
    await observer.detach();
  }
}

function checkMeasured(report, popups, lengths, profiles, product) {
  const { measured, drilldowns, estimated } = report;
  const rx = lengths.reduce((sum, n) => sum + n, 0);
  const tabs = lengths.length;
  assert.equal(estimated, 0);
  assert.equal(measured.group, 'measured');
  assert.deepEqual(measured.summary, { rx, requests: tabs, sites: 1, destinations: 1, tabs, profiles });
  assert.deepEqual(measured.rows, [measured.selected]);
  assert.equal(measured.selected.key, 'site:meter.example');
  assert.equal(measured.selected.rx, rx);
  assert.equal(measured.selected.tabs, tabs);
  const host = (rx, matches) => ({
    name: 'meter.example',
    rx,
    matches,
    h3Rx: report.protocol === 'h3' ? rx : 0,
    h3Requests: report.protocol === 'h3' ? matches : 0,
  });
  assert.deepEqual(measured.hosts, [host(rx, tabs)]);
  assert.equal(measured.details.length, tabs);
  for (const [i, popup] of popups.entries()) {
    const row = report.rows.find((r) => popup.ids.endsWith(r.tab.slice(0, 8).toUpperCase()));
    assert.equal(row.rx, lengths[i]);
    assert.ok(popup.ids.includes(row.profile.slice(0, 8).toUpperCase()));
    const key = [product, row.profile, row.tab].join(':');
    const tab = measured.details.find((r) => r.key === key);
    assert.equal(tab.rx, lengths[i]);
    const detail = drilldowns.find((d) => d.tab.key === key);
    assert.deepEqual(detail.tab, tab);
    assert.deepEqual(detail.hosts, [host(lengths[i], 1)]);
  }
}

async function exercise({ open, pause, listener, server, product }) {
  let first, second;
  try {
    first = await open('one');
    const a = await first.tab(),
      b = await first.tab();
    const left = await first.popup(a, true),
      right = await first.popup(b, true);
    assert.notEqual(left.ids, right.ids);
    assert.equal(left.ids.slice(0, 16), right.ids.slice(0, 16));
    await transfer(first, a, '/single');
    assert.equal(
      await first.worker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: 'https://meter.example/*' });
        const results = await Promise.all(
          tabs.map((t) => tabMeter.status({ id: t.id, windowId: t.windowId, host: 'meter.example' })),
        );
        return results.filter((r) => r.active && r.rx === 0).length;
      }),
      2,
      'Unmodified build must exclude loopback',
    );
    await first.simulatePublicPeer();
    const both = await Promise.all([transfer(first, a, '/small'), transfer(first, b, '/large')]);
    assert.ok(await server.shared(), 'The two streams must share one ' + server.protocol + ' connection');
    const report = await listener.report(2);
    assert.equal(report.summary.profiles, 1);
    assert.equal(report.summary.tabs, 2);
    assert.deepEqual(
      report.rows.map((r) => r.rx),
      [both[1], both[0]],
    );
    assert.equal(report.summary.rx, both[0] + both[1]);
    checkMeasured(report, [left, right], both, 1, product);
    const stopped = await first.popup(a, false);
    assert.equal(Number(stopped.bytes.replace(/\D/g, '')), both[0]);
    console.log('Verified a shared ' + server.protocol + ' connection. Independent protocol bytes', both);
    second = await open('two');
    const c = await second.tab(),
      next = await second.popup(c, true);
    assert.notEqual(next.ids.slice(0, 16), left.ids.slice(0, 16));
    await second.simulatePublicPeer();
    const third = await transfer(second, c, '/single');
    const combined = await listener.report(3);
    assert.equal(combined.summary.tabs, 3);
    assert.equal(combined.summary.profiles, 2);
    assert.equal(combined.summary.rx, third + report.summary.rx);
    checkMeasured(combined, [left, right, next], [...both, third], 2, product);
    console.log('Verified measured site, tab and destination totals.');
    await pause();
    await Promise.all(
      [first, second].map(async ({ worker }) => {
        const deadline = Date.now() + 6000;
        while (Date.now() < deadline) {
          if (!(await worker.evaluate(() => tabMeter.busy()))) return;
          await new Promise((resolve) => setTimeout(resolve, 150));
        }
        throw Error('Monitor pause did not end measurements');
      }),
    );
    console.log(
      'Verified separate profile IDs, exact native totals, popup stop and automatic stop on receiver loss.',
    );
  } finally {
    await first?.ctx.close();
    await second?.ctx.close();
  }
}

module.exports = { origin, openProfile, exercise };
