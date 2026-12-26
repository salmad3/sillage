'use strict';

// Disposable Windows runner only. Exercise the staged extensions and packaged
// receiver against one loopback HTTP/3 endpoint with a per-run certificate pin.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createInterface } = require('node:readline');
const { openProfile, exercise } = require('./precision-driver.cjs');

async function deadline(task, timeout, message) {
  let timer;
  try {
    return await Promise.race([
      task,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error(message)), timeout);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

function fixture(program, args) {
  const proc = spawn(program, args, { windowsHide: true, stdio: ['pipe', 'pipe', 'inherit'] });
  const lines = createInterface({ input: proc.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  const closed = new Promise((resolve) => proc.on('close', resolve));
  let failure;
  proc.on('error', (error) => {
    failure = error;
  });
  proc.stdin.on('error', (error) => {
    failure = error;
  });
  return {
    send: (command) => proc.stdin.write(command + '\n'),
    async next(predicate = () => true) {
      const until = Date.now() + 30000;
      for (;;) {
        const line = await deadline(lines.next(), until - Date.now(), 'Timed out waiting for ' + program);
        if (line.done) throw failure || Error(program + ' stopped before reporting a result');
        const value = JSON.parse(line.value);
        if (predicate(value)) return value;
      }
    },
    async close() {
      proc.stdin.end();
      try {
        const code = await deadline(closed, 15000, 'Timed out stopping ' + program);
        assert.equal(code, 0, program + ' failed');
      } finally {
        if (proc.exitCode === null) proc.kill();
      }
    },
  };
}

async function checkInspector(profile, receiver) {
  const { options, worker } = profile;
  try {
    const permissions = await worker.evaluate(() => chrome.runtime.getManifest().permissions.slice().sort());
    assert.deepEqual(permissions, ['nativeMessaging', 'webRequest']);
    const status = await options.evaluate(() => chrome.runtime.sendMessage({ action: 'checkLink' }));
    assert.equal(status.code, 'ready');
    assert.ok(status.checkedAt > 0);
    assert.equal(status.delivered, 0);
    const page = await profile.tab();
    await profile.openAction(page);
    const view = await options.waitForFunction(
      () => {
        const doc = chrome.extension.getViews({ type: 'popup' })[0]?.document;
        if (!doc?.getElementById('siteState')?.hidden) return false;
        return {
          host: doc.getElementById('siteHost').textContent,
          count: doc.getElementById('destCount').textContent,
          leaked: /private=|ignored/.test(doc.body.textContent),
        };
      },
      null,
      { timeout: 10000 },
    );
    assert.deepEqual(await view.jsonValue(), { host: 'meter.example', count: '0', leaked: false });
    console.log('Verified Site Inspector native handshake, active site and loopback exclusion.');
    await profile.closeAction();
    await profile.simulatePublicPeer();
    // Span several polls so that ETW and the browser see the same busy peer
    // even if the first datagrams miss the end of a sampling interval.
    await page.evaluate(async () => {
      for (let i = 0; i < 16; i++) {
        const size = (await (await fetch('/single', { signal: AbortSignal.timeout(6000) })).arrayBuffer()).byteLength;
        if (size !== 8192) throw Error('Unexpected loopback response');
        await new Promise((resolve) => setTimeout(resolve, 400));
      }
    });
    // A poll can split a response. Wait for one site snapshot to cover the
    // full payload. The 60-second totals overlap, so never add them together.
    await receiver.next((r) => r.matched && r.rx >= 8192 && r.tx > 0);
    await profile.openAction(page);
    await options.waitForFunction(
      () => {
        const doc = chrome.extension.getViews({ type: 'popup' })[0]?.document;
        return doc?.getElementById('destCount')?.textContent === '1' &&
          /[1-9]/.test(doc.getElementById('siteRx').textContent) &&
          /[1-9]/.test(doc.getElementById('siteTx').textContent);
      }, null, { timeout: 10000 },
    );
    console.log('Verified UDP estimates for the selected host in Site traffic and the popup.');
  } finally {
    await profile.ctx.close();
  }
}

async function main() {
  assert.equal(process.platform, 'win32');
  const root = path.resolve(process.argv[2]);
  const dll = path.resolve(process.argv[3]);
  const exe = path.join(process.env.LOCALAPPDATA, 'Chromium', 'Application', 'chrome.exe');
  const precision = path.join(root, 'Sillage Precision');
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sillage-qa-'));
  let h3, receiver;
  try {
    h3 = fixture('dotnet', [dll]);
    const { port, pin } = await h3.next();
    assert.ok(Number.isInteger(port) && port > 0 && port < 65536);
    assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);
    const server = {
      port,
      pin,
      protocol: 'h3',
      sizes: { '/small': 4096, '/large': 32768, '/single': 8192 },
      shared: async () => (await h3.next()).shared,
    };
    const startReceiver = (mode) => fixture(process.env.PYTHON || 'python', [
      '-X',
      'utf8',
      '-IB',
      path.join(__dirname, 'windows_receiver.py'),
      root,
      home,
      String(port),
      mode,
    ]);
    receiver = startReceiver('standard');
    const initial = await receiver.next();
    assert.equal(initial.ready, true);
    const open = (name, ext = precision) =>
      openProfile({ dir: path.join(home, name), ext, server, executablePath: exe });
    await checkInspector(await open('standard', initial.extension), receiver);
    await receiver.close();
    receiver = startReceiver('precision');
    assert.equal((await receiver.next()).ready, true);
    await exercise({
      open,
      server,
      product: 'Chromium',
      listener: {
        async report(n) {
          const row = await receiver.next((r) => r.summary.requests >= n);
          assert.equal(row.protocol, 'h3');
          return row;
        },
      },
      async pause() {
        // ETW can deliver the final datagrams one sampling interval later.
        // Verify real process traffic independently of measured tab totals.
        const row = await receiver.next((r) => r.udpRx >= 4096 + 32768 + 8192 && r.udpTx > 0);
        console.log('Verified Chromium UDP bytes in both directions', row.udpRx, row.udpTx);
        receiver.send('pause');
        await receiver.next((r) => r.paused);
      },
    });
  } finally {
    const results = await Promise.allSettled([receiver?.close(), h3?.close()]);
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 5 });
    for (const result of results) if (result.status === 'rejected') throw result.reason;
  }
}

main().catch((error) => {
  console.error(error.stack?.slice(0, 1600));
  process.exitCode = 1;
});
