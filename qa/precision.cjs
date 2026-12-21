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
const { origin, openProfile, exercise } = require('./precision-driver.cjs');
const root = path.resolve(__dirname, '..');
const product = 'Google Chrome for Testing';
const bundle = product + '.app';
const cache = path.join(os.homedir(), 'Library/Caches/ms-playwright/chromium-1243/chrome-mac-arm64', bundle);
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
    protocol: 'h2',
    sizes: { '/small': 12345, '/large': 73456, '/single': 4096 },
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

async function openMacProfile(home, env, ext, name, server) {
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
  return openProfile({ dir, executablePath: path.join(home, 'run'), env, ext, server });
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
  let server, listener;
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
    await exercise({
      server,
      listener,
      product,
      open: (name) => openMacProfile(home, env, ext, name, server),
      pause: () => fs.unlinkSync(path.join(app, 'brave.sock')),
    });
  } finally {
    if (listener?.p.exitCode === null) listener.p.kill();
    server?.close();
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 3 });
  }
}

main().catch((error) => {
  console.error(error.stack?.slice(0, 1600));
  process.exitCode = 1;
});
