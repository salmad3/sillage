'use strict';

// Disposable macOS integration test. Two real tabs multiplex distinct responses
// on a single HTTP/2 connection. Only the loopback fixture is reachable.
const assert = require('node:assert/strict');
const { execFileSync, spawn } = require('node:child_process');
const { once } = require('node:events');
const { createHash, X509Certificate } = require('node:crypto');
const http2 = require('node:http2');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright-core');
const root = path.resolve(__dirname, '..');
const product = 'Google Chrome for Testing';
const bundle = product + '.app';
const cache = path.join(os.homedir(), 'Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64', bundle);
const origin = 'chrome-extension://mcfgfbcobllidefogjblgbkkjbemmnen/';
const python = '/usr/bin/python3';

async function fixture(home) {
  const key = path.join(home, 'private.key'),
    cert = path.join(home, 'local.pem');
  execFileSync(
    '/usr/bin/openssl',
    [
      'req',
      '-new',
      '-x509',
      '-nodes',
      '-newkey',
      'rsa:2048',
      '-subj',
      '/CN=meter.example',
      '-days',
      '1',
      '-keyout',
      key,
      '-out',
      cert,
    ],
    { stdio: 'ignore' },
  );
  const pem = fs.readFileSync(cert);
  const spki = new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' });
  const pin = createHash('sha256').update(spki).digest('base64');
  const server = http2.createSecureServer({ key: fs.readFileSync(key), cert: pem });
  const streams = [];
  let shared = false;
  const sessions = new Set();
  server.on('session', (s) => {
    sessions.add(s);
    s.on('close', () => sessions.delete(s));
  });
  server.on('stream', (stream, headers) => {
    const route = headers[':path'];
    const send = (s, bytes) => {
      s.respond({ ':status': 200, 'content-type': 'application/octet-stream', 'cache-control': 'no-store' });
      s.end(Buffer.alloc(bytes, 97));
    };
    if (route === '/small' || route === '/large') {
      streams.push([stream, route]);
      if (streams.length === 2) {
        shared = streams[0][0].session === streams[1][0].session;
        for (const [s, endpoint] of streams) send(s, endpoint === '/small' ? 12345 : 73456);
      }
    } else if (route === '/single') send(stream, 4096);
    else {
      stream.respond({ ':status': 200, 'content-type': 'text/html', 'cache-control': 'no-store' });
      stream.end('<title>Fixture</title><link rel="icon" href="data:,">Synthetic page');
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    pin,
    port: server.address().port,
    shared: () => shared,
    close() {
      for (const s of sessions) s.destroy();
      server.close();
    },
  };
}

async function receiver(app, env) {
  // Run the real decoder, request store and dashboard query on an isolated DB.
  // No Mac collection or browsing data is involved.
  const script = `
import json, os, socket, sys, time
sys.path.insert(0, sys.argv[1])
import browserlink, engine, tabtraffic
os.umask(0o077)
e = engine.Engine(os.getcwd())
e.browser.enabled = True
with e.db:
    e.db.execute("INSERT INTO prefs VALUES('brave',1)")
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
    sock.bind('brave.sock')
    sock.settimeout(60)
    print('ready', flush=True)
    while True:
        packet = sock.recv(2049)
        rows = []
        t = int(time.time())
        browserlink.decode_packet(packet, t, 0, rows)
        if not rows: continue
        with e.db:
            tabtraffic.observe(e, t, rows)
        r = e.handle(dict(action="tabTraffic", span=300))
        query = dict(action="siteTraffic", group="measured", span=300)
        measured = e.handle(query)
        drilldowns = []
        for tab in measured['details']:
            detail = e.handle(dict(query, select='site:meter.example', tabKey=tab['key']))
            drilldowns.append(dict(tab=detail['selectedTab'], hosts=detail['hosts']))
        # The fixture never samples sockets. Request bytes must still be
        # visible in Measured, and must not inflate the socket estimates.
        sockets = e.handle(dict(action="siteTraffic", span=300))
        print(json.dumps(dict(summary=r['summary'], rows=r['rows'], protocol=rows[0]['protocol'],
                              measured=measured, drilldowns=drilldowns,
                              estimated=sockets['summary']['public']['traffic'])), flush=True)
`;
  const p = spawn(python, ['-IBS', '-c', script, path.join(root, 'scope')], {
    cwd: app,
    env,
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const ready = await Promise.race([
    once(p.stdout, 'data'),
    once(p, 'exit').then(() => {
      throw Error('No test receiver');
    }),
  ]);
  assert.equal(ready[0].toString().trim(), 'ready');
  let data = '';
  p.stdout.on('data', (bytes) => {
    data += bytes;
  });
  return {
    p,
    async report(n) {
      const until = Date.now() + 6000;
      while (Date.now() < until) {
        const lines = data.trim().split('\n');
        if (data.endsWith('\n') && JSON.parse(lines.at(-1)).summary.requests >= n) {
          assert.ok(lines.every((line) => JSON.parse(line).protocol === 'h2'));
          return JSON.parse(lines.at(-1));
        }
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
      throw Error('No matching native summary for ' + n + ' responses');
    },
  };
}

async function openProfile(home, env, ext, name, server) {
  const dir = path.join(home, name);
  const registry = path.join(dir, 'NativeMessagingHosts');
  fs.mkdirSync(registry, { recursive: true });
  fs.writeFileSync(
    path.join(registry, 'local.macscope.brave.json'),
    JSON.stringify({
      name: 'local.macscope.brave',
      description: 'Isolated Precision test',
      type: 'stdio',
      path: path.join(home, 'Library/Application Support/MacScope/brave_host'),
      allowed_origins: [origin],
    }),
  );
  const ctx = await chromium.launchPersistentContext(dir, {
    executablePath: path.join(home, 'run'),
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
      '--disable-extensions-except=' + ext,
      '--load-extension=' + ext,
    ],
  });
  try {
    const worker =
      ctx.serviceWorkers().find((w) => w.url().startsWith(origin)) ||
      (await ctx.waitForEvent('serviceworker', {
        predicate: (w) => w.url().startsWith(origin),
        timeout: 5000,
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
      await page.goto('https://meter.example:' + server.port + '/fixture?private=ignored', { timeout: 7000 });
      return page;
    };
    const popup = async (page, start) => {
      await page.bringToFront();
      await worker.evaluate(() => chrome.action.openPopup());
      await options.waitForFunction(
        () => {
          const win = chrome.extension.getViews({ type: 'popup' })[0];
          return win && win.document.getElementById('showLink')?.clientWidth;
        },
        null,
        { timeout: 5000 },
      );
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
      await options.evaluate(() => chrome.extension.getViews({ type: 'popup' })[0]?.close());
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
    return { ctx, tab, popup, worker, simulatePublicPeer };
  } catch (error) {
    await ctx.close();
    throw error;
  }
}

async function transfer(profile, page, route) {
  // Use an independent protocol observer to compare exact encoded lengths.
  const observer = await profile.ctx.newCDPSession(page);
  await observer.send('Network.enable');
  let id;
  observer.on('Network.responseReceived', (e) => {
    if (new URL(e.response.url).pathname === route) {
      assert.equal(e.response.protocol, 'h2');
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
    new Promise((_, reject) => setTimeout(() => reject(Error('No completion')), 2000)),
  ]);
  await observer.detach();
  assert.ok(rx >= size);
  return rx;
}

function checkMeasured(report, popups, lengths, profiles) {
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
  assert.deepEqual(measured.hosts, [{ name: 'meter.example', rx, matches: tabs }]);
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
    assert.deepEqual(detail.hosts, [{ name: 'meter.example', rx: lengths[i], matches: 1 }]);
  }
}

async function main() {
  assert.equal(process.platform, 'darwin');
  const home = fs.realpathSync(fs.mkdtempSync('/tmp/sg-prec-'));
  const app = path.join(home, 'Library/Application Support/MacScope');
  const env = {
    HOME: home,
    CFFIXED_USER_HOME: home,
    TMPDIR: home + '/',
    LANG: 'en_US.UTF-8',
    PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
    MACSCOPE_CFT: path.join(home, bundle, 'Contents/MacOS', product),
  };
  let server, listener, first, second;
  try {
    server = await fixture(home);
    execFileSync('/bin/cp', ['-cR', cache, path.join(home, bundle)]);
    fs.mkdirSync(app, { mode: 0o700, recursive: true });
    const ext = execFileSync(python, ['-IB', path.join(root, 'scripts/precision.py'), home], {
      encoding: 'utf8',
    }).trim();
    for (const file of ['brave_host', 'browsers.py', 'popup_site.py'])
      fs.copyFileSync(path.join(root, 'scope', file), path.join(app, file));
    fs.writeFileSync(
      path.join(home, 'policy'),
      [
        '(version 1)',
        '(allow default)',
        '(deny network*)',
        '(allow network* (local unix-socket) (remote unix-socket))',
        '(allow network-outbound (remote ip "localhost:' + server.port + '"))',
        '(deny file-read-data file-write* (subpath "/Users"))',
      ].join('\n'),
    );
    fs.writeFileSync(
      path.join(home, 'run'),
      '#!/bin/sh\ncd "$HOME" || exit 1\nexec /usr/bin/sandbox-exec -f policy "$MACSCOPE_CFT" "$@"\n',
      { mode: 0o700 },
    );
    listener = await receiver(app, env);
    first = await openProfile(home, env, ext, 'one', server);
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
    assert.ok(server.shared(), 'The two streams must share one HTTP/2 session');
    const report = await listener.report(2);
    assert.equal(report.summary.profiles, 1);
    assert.equal(report.summary.tabs, 2);
    assert.deepEqual(
      report.rows.map((r) => r.rx),
      [both[1], both[0]],
    );
    assert.equal(report.summary.rx, both[0] + both[1]);
    checkMeasured(report, [left, right], both, 1);
    const stopped = await first.popup(a, false);
    assert.equal(Number(stopped.bytes.replace(/\D/g, '')), both[0]);
    console.log('Shared HTTP/2 connection verified. Independent protocol bytes:', both);
    second = await openProfile(home, env, ext, 'two', server);
    const c = await second.tab(),
      next = await second.popup(c, true);
    assert.notEqual(next.ids.slice(0, 16), left.ids.slice(0, 16));
    await second.simulatePublicPeer();
    const third = await transfer(second, c, '/single');
    const combined = await listener.report(3);
    assert.equal(combined.summary.tabs, 3);
    assert.equal(combined.summary.profiles, 2);
    assert.equal(combined.summary.rx, third + report.summary.rx);
    checkMeasured(combined, [left, right, next], [...both, third], 2);
    console.log('Measured site, tab and destination totals verified without socket samples.');
    fs.unlinkSync(path.join(app, 'brave.sock'));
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
    if (listener?.p.exitCode === null) listener.p.kill();
    server?.close();
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 3 });
  }
}

main().catch((error) => {
  console.error(error.stack?.slice(0, 1600));
  process.exitCode = 1;
});
