'use strict';

// Optional macOS smoke test. Only this specific cached Chrome for Testing build
// can be launched. No real browser profile or external network is used.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const { chromium } = require('playwright-core');
const cache = path.join(os.homedir(), 'Library/Caches/ms-playwright/chromium-1243');
const chrome = path.join(
  cache,
  'chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing',
);
const id = 'mcfgfbcobllidefogjblgbkkjbemmnen';
const origin = 'chrome-extension://' + id + '/';
const scope = path.resolve(__dirname, '../scope');
const browser = 'Google Chrome for Testing';

async function smoke() {
  assert.equal(process.platform, 'darwin');
  fs.accessSync(chrome, fs.constants.X_OK);
  const home = fs.realpathSync(fs.mkdtempSync('/tmp/macscope-cft-'));
  let context, receiver;
  try {
    // Clone the cache into our disposable sandbox so Chrome never needs to
    // read or write the user's home directory, even to load its own libraries.
    const clone = path.join(home, 'Google Chrome for Testing.app');
    execFileSync('/bin/cp', ['-cR', path.resolve(path.dirname(chrome), '../..'), clone]);
    const app = path.join(home, 'Library/Application Support/MacScope');
    const ext = path.join(app, 'BraveSource');
    const profile = path.join(home, 'isolated-profile');
    const host = path.join(app, 'brave_host');
    const wrapper = path.join(home, 'run-chrome');
    const policy = path.join(home, 'offline.sb');
    fs.mkdirSync(app, { mode: 0o700, recursive: true });
    fs.cpSync(path.join(scope, 'BraveSource'), ext, { recursive: true });
    fs.copyFileSync(path.join(scope, 'brave_host'), host);
    fs.chmodSync(host, 0o700);
    for (const name of ['popup_site.py', 'browsers.py']) {
      fs.copyFileSync(path.join(scope, name), path.join(app, name));
      fs.chmodSync(path.join(app, name), 0o600);
    }
    fs.writeFileSync(
      policy,
      [
        '(version 1)',
        '(allow default)',
        '(deny network*)',
        '(allow network* (local unix-socket) (remote unix-socket))',
        '(deny file-read-data file-write* (subpath "/Users"))',
      ].join('\n'),
    );
    fs.writeFileSync(
      wrapper,
      '#!/bin/sh\ncd "$HOME" || exit 1\nexec /usr/bin/sandbox-exec -f "$MACSCOPE_POLICY" "$MACSCOPE_CFT" "$@"\n',
      { mode: 0o700 },
    );
    const env = {
      HOME: home,
      CFFIXED_USER_HOME: home,
      TMPDIR: home + '/',
      PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
      LANG: 'en_US.UTF-8',
      MACSCOPE_CFT: path.join(clone, 'Contents/MacOS/Google Chrome for Testing'),
      MACSCOPE_POLICY: policy,
    };
    const registry = path.join(profile, 'NativeMessagingHosts');
    fs.mkdirSync(registry, { recursive: true });
    fs.writeFileSync(
      path.join(registry, 'local.macscope.brave.json'),
      JSON.stringify({
        name: 'local.macscope.brave',
        description: 'Isolated Sillage companion test',
        path: host,
        type: 'stdio',
        allowed_origins: [origin],
      }),
    );
    const listen = `
import os, socket, sqlite3, sys, time
os.umask(0o077)
now = int(time.time())
db = sqlite3.connect("history.sqlite")
db.executescript("""
CREATE TABLE prefs(key,val);
INSERT INTO prefs VALUES('brave',1);
CREATE TABLE settings(key,value);
CREATE TABLE readings(t);
CREATE TABLE browser_events(tick,t,ip,port,host,kind,source,app);
CREATE TABLE detail_ticks(t);
CREATE TABLE connections(id,app,scope,remote,rport);
CREATE TABLE socket_delta(t,session,rx,tx);
CREATE TABLE transport_events(t,tick,host,port,kind,source,signal,pattern,app);
""")
db.execute("INSERT INTO readings VALUES(?)", (now,))
db.execute("INSERT INTO detail_ticks VALUES(?)", (now,))
# Both browsers have the same active site, poll, public IP and port.
# Brave must neither add bytes and warnings nor make Chrome's socket ambiguous.
for sid, app, rx, tx, host, blocked, signal, pattern in (
    ('chrome', ${JSON.stringify(browser)}, 125, 20,
     'assets.example', 'blocked.example', 'ERR_CERT_AUTHORITY_INVALID', 'repeat'),
    ('brave', 'Brave Browser', 75000, 5000,
     'brave-only.example', 'revoked.example', 'ERR_CERT_REVOKED', 'revoked'),
):
    db.execute("INSERT INTO connections VALUES(?,?,'Internet','8.8.8.8',443)", (sid,app))
    db.execute("INSERT INTO socket_delta VALUES(?,?,?,?)", (now,sid,rx,tx))
    db.execute("""INSERT INTO browser_events
        VALUES(?,?,'8.8.8.8',443,?,'site','store.example',?)""", (now,now,host,app))
    db.execute("""INSERT INTO transport_events
        VALUES(?,?,?,443,'site','store.example',?,?,?)""", (now,now,blocked,signal,pattern,app))
db.commit()
db.close()
os.chmod('history.sqlite', 0o600)
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
    sock.bind("brave.sock")
    sock.settimeout(40)
    print("ready", flush=True)
    try:
        for _ in range(2):
            print(sock.recv(2048).decode("ascii"), flush=True)
    except socket.timeout:
        sys.exit(2)
`;
    receiver = spawn('/usr/bin/python3', ['-IBS', '-c', listen], { cwd: app, env });
    const [signal] = await Promise.race([
      once(receiver.stdout, 'data'),
      once(receiver, 'exit').then(() => {
        throw new Error('Temporary receiver exited before startup');
      }),
    ]);
    assert.equal(signal.toString().trim(), 'ready');
    let wire = '';
    receiver.stdout.on('data', (bytes) => {
      wire += bytes.toString();
    });
    context = await chromium.launchPersistentContext(profile, {
      executablePath: wrapper,
      env,
      headless: true,
      offline: true,
      timeout: 12000,
      ignoreDefaultArgs: ['--disable-extensions'],
      args: [
        '--disable-background-networking',
        '--disable-component-update',
        '--disable-sync',
        '--no-first-run',
        '--no-default-browser-check',
        '--use-mock-keychain',
        '--password-store=basic',
        '--host-resolver-rules=MAP * ~NOTFOUND',
        '--disable-extensions-except=' + ext,
        '--load-extension=' + ext,
      ],
    });
    const worker =
      context.serviceWorkers().find((w) => w.url().startsWith(origin)) ||
      (await context.waitForEvent('serviceworker', {
        predicate: (w) => w.url().startsWith(origin),
        timeout: 5000,
      }));
    const actual = await worker.evaluate(() => ({
      id: chrome.runtime.id,
      mv: chrome.runtime.getManifest().manifest_version,
      private: chrome.runtime.getManifest().incognito,
      registered: chrome.webRequest.onResponseStarted.hasListeners(),
      redirects: chrome.webRequest.onBeforeRedirect.hasListeners(),
      errors: chrome.webRequest.onErrorOccurred.hasListeners(),
      version: chrome.runtime.getManifest().version,
      permissions: chrome.runtime.getManifest().permissions.slice().sort(),
      hosts: chrome.runtime.getManifest().host_permissions.slice().sort(),
      native: typeof chrome.runtime.connectNative === 'function',
    }));
    assert.deepEqual(actual, {
      id,
      mv: 3,
      private: 'not_allowed',
      registered: true,
      redirects: true,
      errors: true,
      version: require('../scope/BraveSource/manifest.json').version,
      permissions: ['nativeMessaging', 'webRequest'],
      hosts: ['http://*/*', 'https://*/*'],
      native: true,
    });
    console.log('Verified MV3 worker, expected ID, three passive listeners and native messaging API.');
    // The status page challenges the real native helper and receives a fresh
    // handshake without posting a datagram.
    const page = await context.newPage();
    await page.goto(origin + 'status.html');
    const request = (action) => page.evaluate((action) => chrome.runtime.sendMessage({ action }), action);
    const initial = await request('health');
    assert.equal(initial.code, 'waiting');
    const denied = await request('site').catch(() => undefined);
    assert.equal(denied, undefined, 'Options pages must have no access to site queries');
    await page.locator('#test').click({ timeout: 4000 });
    await page.waitForFunction(() => document.body.dataset.tone === 'good', null, { timeout: 6000 });
    const tested = await request('health');
    assert.equal(tested.code, 'ready');
    assert.ok(tested.checkedAt > 0);
    assert.equal(tested.acks, 0);
    assert.equal(tested.sent, 0);
    assert.equal(tested.delivered, 0);
    assert.equal(wire, '');
    // The browser remains offline and OS network access is denied. Serve a
    // single, synthetic tab entirely from memory to exercise the real action
    // popup, host permission and message sender in Chrome for Testing.
    const fixture = await context.newPage();
    const url = 'https://store.example/synthetic?private=ignored';
    await fixture.route(url, (route) =>
      route.fulfill({
        status: 200,
        contentType: 'text/html',
        body: '<!doctype html><title>Private fixture</title>',
      }),
    );
    await fixture.goto(url, { timeout: 5000 });
    await fixture.bringToFront();
    // The popup is an extension view, separate from the ordinary Playwright
    // tabs. Read its rendered output via the companion's own options page.
    await worker.evaluate(() => chrome.action.openPopup());
    const view = await page.waitForFunction(
      () => {
        const [popup] = chrome.extension.getViews({ type: 'popup' });
        if (!popup) return false;
        const doc = popup.document;
        const read = (id) => doc.getElementById(id)?.textContent.trim();
        if (!doc.getElementById('siteState')?.hidden || !read('siteHost')) return false;
        return {
          host: read('siteHost'),
          total: read('amount').replace(/\s/g, ''),
          rx: read('siteRx'),
          tx: read('siteTx'),
          flags: read('riskCount'),
          rows: [...doc.querySelectorAll('#siteRows .ledger')].map((el) => el.dataset.host).sort(),
          linkVisible: !!doc.getElementById('showLink')?.clientWidth,
          leaked: /synthetic|private=|ignored|Private fixture/.test(doc.body.innerText),
        };
      },
      null,
      { timeout: 9000, polling: 100 },
    );
    assert.deepEqual(await view.jsonValue(), {
      host: 'store.example',
      total: '145B',
      rx: '125 B',
      tx: '20 B',
      flags: '1',
      rows: ['assets.example', 'blocked.example'],
      linkVisible: true,
      leaked: false,
    });
    assert.equal(wire, '');
    assert.equal((await request('health')).delivered, 0);
    console.log('Verified the real Chrome popup excludes Brave traffic and flags on the same endpoint.');
    // A short-lived request can finish between socket polls. Deliver one
    // such event for the active tab. The receiver only prints the datagram,
    // leaving the fixture DB unchanged so no native match is possible.
    const at = await worker.evaluate(async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (new URL(tab.url).hostname !== 'store.example') throw new Error('Fixture tab is not active');
      const timeStamp = Date.now();
      responseStarted({
        tabId: tab.id,
        timeStamp,
        incognito: false,
        fromCache: false,
        type: 'image',
        ip: '9.9.9.9',
        statusCode: 200,
        url: 'https://transient.example/pixel?private=ignored',
        initiator: 'https://store.example',
      });
      return Math.floor(timeStamp / 1000);
    });
    for (let i = 0; i < 50 && (!wire.endsWith('\n') || (await request('health')).pending); i++)
      await new Promise((r) => setTimeout(r, 100));
    assert.deepEqual(JSON.parse(wire), {
      app: browser,
      rows: [
        { t: at, ip: '9.9.9.9', port: 443, host: 'transient.example', kind: 'site', source: 'store.example' },
      ],
    });
    wire = '';
    assert.equal((await request('health')).delivered, 1);
    const transient = await page.evaluate(async () => {
      const [popup] = chrome.extension.getViews({ type: 'popup' });
      const { code, site } = await popup.chrome.runtime.sendMessage({ action: 'site' });
      const row = site?.rows.find((r) => r.host === 'transient.example');
      popup.document.getElementById('updateSite').click();
      return {
        code,
        host: site?.host,
        total: site?.total,
        bytes: site?.rx + site?.tx,
        siteConnections: site?.connections,
        sharedConnections: site?.sharedConnections,
        signals: site?.rows.flatMap((r) => r.events.map((e) => e.signal)),
        browserOnly: row?.browserOnly,
        observations: row?.observations,
        matches: row?.matches,
        connections: row?.connections,
        rx: row?.rx,
        tx: row?.tx,
        ips: row?.ips,
        leaked: /9\.9\.9\.9|tabId|synthetic|private=|ignored|pixel/.test(JSON.stringify(site)),
      };
    });
    assert.deepEqual(transient, {
      code: 'ready',
      host: 'store.example',
      total: 3,
      bytes: 145,
      siteConnections: 1,
      sharedConnections: 0,
      signals: ['ERR_CERT_AUTHORITY_INVALID'],
      browserOnly: true,
      observations: 1,
      matches: 0,
      connections: 0,
      rx: 0,
      tx: 0,
      ips: [],
      leaked: false,
    });
    await page.waitForFunction(
      () => {
        const [popup] = chrome.extension.getViews({ type: 'popup' });
        const doc = popup?.document;
        const row = doc?.querySelector('#siteRows .ledger[data-host="transient.example"]');
        return (
          !!row?.clientWidth &&
          row.textContent.includes('transient.example') &&
          doc.getElementById('destCount').textContent === '3' &&
          doc.getElementById('amount').textContent.replace(/\s/g, '') === '145B' &&
          !/9\.9\.9\.9|private=|ignored|pixel/.test(doc.body.innerText)
        );
      },
      null,
      { timeout: 9000, polling: 100 },
    );
    const detail = await page.evaluate(() => {
      const [popup] = chrome.extension.getViews({ type: 'popup' });
      const doc = popup.document;
      const row = doc.querySelector('#siteRows .ledger[data-host="transient.example"]');
      row.click();
      const body = doc.getElementById('detailBody');
      return {
        label: row.querySelector('.hits').textContent,
        estimate: row.querySelector('.weight').textContent,
        visible: !!body.clientWidth && body.innerText.includes('Seen in this tab'),
        assigned: [...body.querySelectorAll('.pair b')].map((b) => b.textContent),
        leaked: /9\.9\.9\.9|Public address|private=|ignored|pixel/.test(body.innerText),
      };
    });
    assert.deepEqual(detail, {
      label: 'Seen',
      estimate: '—',
      visible: true,
      assigned: ['—', '—'],
      leaked: false,
    });
    console.log('Verified a browser-only destination without a socket match, address or attributed bytes.');
    await page.bringToFront();
    await fixture.close();
    // This invokes the real worker's encoder and relay with an in-memory event.
    // It deliberately makes no navigation or request.
    const when = await worker.evaluate(() => {
      const timeStamp = Date.now();
      const event = {
        timeStamp,
        fromCache: false,
        type: 'image',
        ip: '1.1.1.1',
        url: 'https://cdn.example/image?private=ignored',
        initiator: 'https://page.example',
      };
      responseStarted(event);
      responseStarted({ ...event, url: 'http://content.example:8080/path', statusCode: 200 });
      beforeRedirect({ ...event, statusCode: 302, redirectUrl: 'http://hidden.example/path?private' });
      errorOccurred({ ...event, ip: undefined, error: 'net::ERR_CERT_DATE_INVALID' });
      errorOccurred({ ...event, ip: '10.0.0.1', error: 'net::ERR_CERT_INVALID' });
      errorOccurred({ ...event, ip: undefined, error: 'net::ERR_CERT_DATE_INVALID secrets' });
      return Math.floor(timeStamp / 1000);
    });
    for (let i = 0; i < 50 && !wire.endsWith('\n'); i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(wire, 'No local datagram received');
    const base = { t: when, port: 443, host: 'cdn.example', source: 'page.example', kind: 'site' };
    const clear = { ...base, host: 'content.example', port: 8080 };
    assert.deepEqual(JSON.parse(wire), {
      app: browser,
      rows: [
        { ...base, ip: '1.1.1.1' },
        { ...clear, ip: '1.1.1.1' },
        { ...clear, signal: 'HTTP_RESPONSE' },
        { ...base, signal: 'HTTP_REDIRECT' },
        { ...base, signal: 'ERR_CERT_DATE_INVALID' },
      ],
    });
    for (let i = 0; i < 20 && (await request('health')).pending; i++)
      await new Promise((r) => setTimeout(r, 50));
    const observed = await request('health');
    assert.equal(observed.sent, 6);
    assert.equal(observed.delivered, 6);
    assert.equal(observed.acks, 2);
    assert.equal(observed.checks, 3);
    assert.equal(
      observed.series.reduce((a, b) => a + b),
      6,
    );
    assert.equal(observed.pending, 0);
    assert.equal(observed.dropped, 0);
    assert.ok(!JSON.stringify(observed).includes('example'));
    await page.waitForFunction(() => document.getElementById('delivered').textContent === '6', null, {
      timeout: 5000,
    });
    assert.equal(await page.locator('#series rect').count(), 30);
    const preview = JSON.parse(await page.locator('#json').textContent());
    assert.equal(preview.counters.delivered, 6);
    assert.equal(preview.counters.acks, 2);
    assert.equal(preview.series, undefined);
    assert.ok(!/example|1\.1\.1\.1|9\.9\.9\.9|tabId|secret|\/private\//.test(JSON.stringify(preview)));
    // The temporary listener exited after receiving both datagrams. A fresh
    // manual probe must report that loss, even with an idle old channel.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    const missing = await request('checkLink');
    assert.equal(missing.code, 'unavailable');
    assert.equal(missing.sent, observed.sent);
    assert.equal(missing.acks, observed.acks);
    assert.equal(missing.dropped, 0);
    console.log(
      'Verified status page, passive relay, private socket, acknowledgement and stale socket detection.',
    );
  } finally {
    try {
      await context?.close();
    } finally {
      if (receiver && receiver.exitCode === null) receiver.kill();
      fs.rmSync(home, { recursive: true, force: true, maxRetries: 3 });
    }
  }
}

smoke().catch((error) => {
  console.error(
    String(error.message)
      .split('\n')
      .filter((s) => s.length < 1000)
      .join('\n')
      .slice(0, 2800),
  );
  process.exitCode = 1;
});
