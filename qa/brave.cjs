'use strict';

// Synthetic WebRequest harness. No profile, browser, or network access.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const src = fs.readFileSync(path.join(__dirname, '../scope/BraveSource/worker.js'), 'utf8');
const copy = (value) => JSON.parse(JSON.stringify(value));

let now = 1900000000000;
let callback, redirected, failed;
let onMessage;
const timers = new Map();
let serial = 0;
function fire(delay) {
  const next = [...timers].find(([, item]) => item.delay === delay);
  assert.ok(next, 'Expected timer ' + delay);
  timers.delete(next[0]);
  next[1].fn();
}
const ports = [];
const batches = [];
const popupContext = {
  contextId: 'one-popup',
  documentId: 'popup-doc',
  contextType: 'POPUP',
  incognito: false,
};
const publicTab = {
  active: true,
  id: 8217,
  windowId: 73,
  incognito: false,
  title: 'private',
  url: 'https://user:secret@STORE.Example.:8443/never?token=secret#hidden',
};
const tabQueries = [],
  contextQueries = [];
let lookupTabs = () => [publicTab];
let lookupContexts = () => [popupContext];

function mockPort() {
  const port = {
    onDisconnect: {
      addListener(fn) {
        port.leave = fn;
      },
    },
    onMessage: {
      addListener(fn) {
        port.ack = fn;
      },
    },
    postMessage(batch) {
      batches.push(copy(batch));
    },
    disconnect() {
      port.closed = true;
      port.leave();
    },
  };
  ports.push(port);
  return port;
}

const runtime = {
  id: 'mcfgfbcobllidefogjblgbkkjbemmnen',
  getURL(p) {
    return 'chrome-extension://' + this.id + '/' + p;
  },
  async getContexts(filter) {
    contextQueries.push(copy(filter));
    return lookupContexts();
  },
  onMessage: {
    addListener(fn) {
      onMessage = fn;
    },
  },
  connectNative(host) {
    assert.equal(host, 'local.macscope.brave');
    return mockPort();
  },
};

vm.runInNewContext(src, {
  URL,
  Date: { now: () => now },
  setTimeout(fn, delay) {
    const id = ++serial;
    timers.set(id, { fn, delay });
    return id;
  },
  clearTimeout(id) {
    timers.delete(id);
  },
  chrome: {
    runtime,
    tabs: {
      async query(filter) {
        tabQueries.push(copy(filter));
        return lookupTabs();
      },
    },
    webRequest: {
      onBeforeRedirect: {
        addListener(fn, filter, ...options) {
          redirected = fn;
          assert.deepEqual(copy(filter.urls), ['https://*/*']);
          assert.equal(options.length, 0);
        },
      },
      onErrorOccurred: {
        addListener(fn, filter, ...options) {
          failed = fn;
          assert.deepEqual(copy(filter.urls), ['https://*/*']);
          assert.equal(options.length, 0);
        },
      },
      onResponseStarted: {
        addListener(fn, filter, ...options) {
          callback = fn;
          assert.deepEqual(copy(filter.urls), ['http://*/*', 'https://*/*']);
          assert.equal(options.length, 0);
        },
      },
    },
  },
});

function emit(changes = {}, dispatch = callback) {
  dispatch({
    url: 'https://user:secret@MEDIA.Example:8443/watch?private=yes#id',
    initiator: 'https://article.example/secret',
    type: 'media',
    ip: '1.1.1.1',
    fromCache: false,
    timeStamp: now + 199,
    tabId: 108,
    requestId: 'nope',
    statusCode: 200,
    responseHeaders: [{ name: 'X-App', value: 'private' }],
    ...changes,
  });
}

const sender = { id: runtime.id, url: runtime.getURL('status.html') + '?popup#health' };
function ask(action = 'health', from = sender) {
  const result = {};
  result.async = onMessage({ action }, from, (data) => {
    result.value = copy(data);
  });
  return result;
}
function info() {
  return ask().value;
}
assert.equal(info().code, 'waiting');
assert.equal(info().responses, 0);
assert.deepEqual(info().series, Array(30).fill(0));
for (const invalid of [
  {},
  { ...sender, id: 'other' },
  { ...sender, url: 'https://public.example/status.html' },
  { ...sender, url: runtime.getURL('status.html.evil') },
  { ...sender, tab: { incognito: true } },
]) {
  assert.equal(ask('checkLink', invalid).async, undefined);
  assert.equal(ask('health', invalid).value, undefined);
}
assert.equal(ask('unknown').value, undefined);
emit({ incognito: true });
assert.equal(info().responses, 0);

// Fail closed before opening a native connection.
for (const ip of [
  undefined,
  null,
  '',
  'bogus',
  '10.1.2.3',
  '127.0.0.1',
  '169.254.1.2',
  '::1',
  '172.31.255.255',
  '192.168.0.1',
  '100.64.0.1',
  '224.0.0.5',
  '198.18.0.1',
  '192.0.2.10',
  'ff01::1',
  'fc00::1',
  'fe80::5',
  '::ffff:192.168.0.2',
  '2001:db8::1',
  '1.1.1.1/path',
])
  emit({ ip });
for (const url of [
  'file:///tmp/file',
  'data:text/html,nope',
  'wss://stream.example',
  'https://dev.local',
  'http://[::1]/',
  'http://localhost',
  'http://0x7f000001/path',
  'https://192.168.0.1/',
  'http://localhost:8000',
  'http://example.org:0',
])
  emit({ url });
for (const value of [
  { incognito: true },
  { fromCache: true },
  { fromCache: undefined },
  { timeStamp: NaN },
  { timeStamp: undefined },
])
  emit(value);
const downgrade = {
  statusCode: 302,
  statusLine: 'HTTP/1.1 302 Found',
  redirectUrl: 'http://person:secret@redacted.example:999/path?private=yes',
};
const badTLS = { error: 'net::ERR_CERT_DATE_INVALID' };
for (const invalid of [
  { incognito: true },
  { fromCache: true },
  { fromCache: undefined },
  { timeStamp: NaN },
  { ip: '10.0.0.1' },
  { ip: 'fe80::1' },
  { ip: 'garbage' },
  { ip: '' },
  { url: 'https://localhost' },
  { url: 'https://host.local' },
  { url: 'https://10.0.0.1' },
  { url: 'https://8.8.8.8/' },
  { url: 'https://[2606:4700:4700::1111]' },
  { url: 'http://clear.example' },
  { url: 'ftp://server.example' },
]) {
  emit({ ...downgrade, ...invalid }, redirected);
  emit({ ...badTLS, ...invalid }, failed);
}
for (const error of [
  'net::ERR_CERT_NOT_REAL',
  'NET::ERR_CERT_INVALID',
  'net::ERR_CERT_DATE_INVALID secret',
  'net::ERR_SSL_PROTOCOL_ERROR\n',
  'net::ERR_CONNECTION_FAILED',
  'net::ERR_ABORTED',
  'net::net::ERR_CERT_INVALID',
  'HTTP_REDIRECT',
  'ERR_CERT_SELF_SIGNED_LOCAL_NETWORK',
  'ERR_CERT_END',
  {},
  null,
])
  emit({ error }, failed);
for (const invalid of [
  { statusCode: 200 },
  { statusCode: 304 },
  { statusCode: 399 },
  { statusCode: '302' },
  { statusCode: 307, statusLine: 'HTTP/1.1 307 Internal Redirect' },
  { redirectUrl: 'https://secure.example' },
  { redirectUrl: 'http://127.0.0.1/' },
  { redirectUrl: 'http://printer.local/' },
  { redirectUrl: 'file:///secret' },
  { redirectUrl: 'bad' },
  { redirectUrl: undefined },
])
  emit({ ...downgrade, ...invalid }, redirected);
assert.equal(ports.length, 0);

// Branches depend on browser-reported initiator only. No path, query, fragment,
// title, credential, header, tab ID or request ID is present in any message.
const ext = 'abcdefghijklmnopabcdefghijklmnop';
emit();
emit({ url: 'http://test.example/', initiator: 'chrome-extension://' + ext });
emit({
  url: 'https://[2606:4700:4700:0::1111]/',
  ip: '[2606:4700:4700:0::1111]',
  initiator: undefined,
  type: 'main_frame',
});
for (const initiator of [
  'null',
  '',
  'chrome-extension://invalid',
  'http://intranet',
  'http://10.0.0.1',
  'http://[fd00::10]',
  'http://dev.lan',
  'file:///tmp/file',
])
  emit({ initiator });
assert.equal(ports.length, 1);
assert.equal(batches.length, 0);
assert.equal(info().code, 'connecting');
assert.equal(info().eligible, 11);
assert.equal(info().pending, 12);
ports[0].ack(false);
assert.equal(batches.length, 0);
ports[0].ack(true);
assert.equal(info().acks, 0);
assert.equal(info().delivered, 0);
assert.equal(info().sent, 12);
assert.equal(info().pending, 12);
assert.equal(info().checks, 1);
const sample = { t: 1900000000, ip: '1.1.1.1', host: 'media.example', port: 8443 };
assert.deepEqual(batches[0][0], { ...sample, source: 'article.example', kind: 'site' });
assert.deepEqual(batches[0][1], {
  ...sample,
  host: 'test.example',
  port: 80,
  source: ext,
  kind: 'extension',
});
assert.deepEqual(batches[0][2], {
  t: sample.t,
  port: 80,
  host: 'test.example',
  source: ext,
  kind: 'extension',
  signal: 'HTTP_RESPONSE',
});
assert.deepEqual(batches[0][3], {
  ...sample,
  ip: '2606:4700:4700::1111',
  host: '2606:4700:4700::1111',
  port: 443,
  source: '',
  kind: 'navigation',
});
assert.equal(batches[0].length, 12);
for (const item of batches[0].slice(4)) assert.deepEqual(item, { ...sample, source: '', kind: 'unknown' });

// A competing initiator can arrive late in a page burst. Keep it even if
// the previous batch is still awaiting acknowledgement.
const burstHosts = Array.from({ length: 100 }, (_, i) => 'resource' + i + '.example');
for (const host of burstHosts)
  emit({
    url: 'https://' + host,
    initiator: host === burstHosts.at(-1) ? 'https://other.example' : 'https://article.example',
  });
assert.equal(batches.length, 1);
ports[0].ack(true);
assert.equal(batches[1].length, 64);
assert.equal(info().dropped, 0);
assert.equal(info().acks, 1);
assert.equal(info().delivered, 12);
assert.equal(info().lastAck, now);
assert.equal(info().series.at(-1), 12);
assert.equal(info().pending, 100);
now += 2000;
ports[0].ack(true);
assert.equal(batches[2].length, 36);
assert.deepEqual(
  batches
    .slice(1)
    .flat()
    .map((r) => r.host),
  burstHosts,
);
assert.equal(batches[2].at(-1).source, 'other.example');
assert.equal(info().pending, 36);
ports[0].ack(true);
assert.equal(info().pending, 0);
assert.equal(info().dropped, 0);
assert.equal(info().delivered, 112);

// A closed host cannot trigger a retry storm or replay.
emit();
fire(60);
assert.equal(batches[3].length, 1);
emit();
ports[0].disconnect();
assert.equal(info().dropped, 2);
assert.equal(info().pending, 0);
assert.equal(info().delivered, 112);
assert.equal(info().sent, 113);
assert.equal(info().code, 'unavailable');
assert.equal(info().retryAfter, now + 30000);
assert.deepEqual(info().series.slice(-2), [12, 100]);
emit();
assert.equal(ports.length, 1);
now += 31000;
emit({ url: 'https://next.example/' });
assert.equal(ports.length, 2);
ports[0].ack(true);
assert.equal(batches.length, 4);
ports[1].ack(true);
assert.equal(batches[4].length, 1);
assert.equal(batches[4][0].host, 'next.example');
ports[1].ack(true);
ports[1].ack(true); // duplicate ready with no outstanding batch
assert.equal(info().acks, 4);
ports[1].disconnect();
assert.equal(info().code, 'idle');
emit();
assert.equal(ports.length, 3);
ports[2].disconnect();
for (let i = 0; i < 100; i++) emit();
assert.equal(ports.length, 3);
now += 31000;
const errors = [
  'ERR_CERT_COMMON_NAME_INVALID',
  'ERR_CERT_DATE_INVALID',
  'ERR_CERT_AUTHORITY_INVALID',
  'ERR_CERT_CONTAINS_ERRORS',
  'ERR_CERT_NO_REVOCATION_MECHANISM',
  'ERR_CERT_UNABLE_TO_CHECK_REVOCATION',
  'ERR_CERT_REVOKED',
  'ERR_CERT_INVALID',
  'ERR_CERT_WEAK_SIGNATURE_ALGORITHM',
  'ERR_CERT_WEAK_KEY',
  'ERR_CERT_NAME_CONSTRAINT_VIOLATION',
  'ERR_CERT_VALIDITY_TOO_LONG',
  'ERR_CERT_KNOWN_INTERCEPTION_BLOCKED',
  'ERR_SSL_PROTOCOL_ERROR',
  'ERR_SSL_VERSION_OR_CIPHER_MISMATCH',
  'ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN',
];
for (const [i, error] of errors.entries())
  emit({ error: (i % 2 ? 'net::' : '') + error, ip: undefined }, failed);
const statuses = [301, 302, 303, 307, 308];
for (const statusCode of statuses) emit({ ...downgrade, statusCode }, redirected);
emit({ ...badTLS, ip: undefined, initiator: 'https://1.1.1.1/' }, failed);
emit({ ...downgrade, ip: undefined, initiator: undefined, type: 'main_frame' }, redirected);
emit({ url: 'http://server.example:7999/sensitive?never', statusCode: 404 });
emit({ url: 'http://server.example/', statusCode: 0 });
emit({ url: 'http://1.1.1.1/', statusCode: 200 });
ports[3].ack(true);
const signalBatch = batches.at(-1);
const template = {
  t: Math.floor(now / 1000),
  host: 'media.example',
  port: 8443,
  source: 'article.example',
  kind: 'site',
};
assert.deepEqual(
  signalBatch.filter((row) => row.signal),
  [
    ...errors.map((signal) => ({ ...template, signal })),
    ...statuses.map(() => ({ ...template, signal: 'HTTP_REDIRECT' })),
    { ...template, source: '', kind: 'unknown', signal: 'ERR_CERT_DATE_INVALID' },
    { ...template, source: '', kind: 'navigation', signal: 'HTTP_REDIRECT' },
    { ...template, host: 'server.example', port: 7999, signal: 'HTTP_RESPONSE' },
  ],
);
assert.equal(signalBatch.filter((row) => row.ip).length, 3);
// The manual probe must validate the actual socket without disturbing a batch.
const before = info();
const active = ports[3];
assert.equal(before.pending, signalBatch.length);
const check = ask('checkLink');
assert.equal(check.async, true);
assert.equal(info().code, 'connecting');
assert.equal(ask('checkLink').value.code, 'connecting');
assert.equal(ports.length, 5);
ports[4].ack(true);
assert.equal(check.value.code, 'ready');
assert.equal(check.value.checkedAt, now);
assert.equal(check.value.acks, before.acks);
assert.equal(check.value.sent, before.sent);
assert.equal(check.value.pending, before.pending);
assert.ok(ports[4].closed);
assert.ok(!active.closed);
active.ack(true);
assert.equal(info().delivered, before.delivered + signalBatch.length);
assert.equal(info().pending, 0);
assert.equal(info().series.length, 30);
assert.equal(info().series.at(-1), signalBatch.length);
now += 62000;
assert.deepEqual(info().series, Array(30).fill(0));
const noHelper = ask('checkLink');
runtime.lastError = { message: 'Native messaging host not found at /private/hidden.example' };
ports[5].disconnect();
delete runtime.lastError;
assert.equal(noHelper.value.code, 'missing');
assert.equal(noHelper.value.retryAfter, now + 30000);
assert.ok(active.closed);
assert.ok(!JSON.stringify(info()).includes('example'));
ports[5].ack(true);
assert.equal(info().code, 'missing');
now += 2000;
const test = ask('checkLink');
fire(4000);
assert.equal(test.value.code, 'timeout');
assert.ok(ports[6].closed);
now += 2000;
const recovery = ask('checkLink');
ports[7].ack(true);
assert.equal(recovery.value.code, 'ready');
assert.equal(info().retryAfter, 0);
const loss = info().dropped;
emit();
const waiting = ports[8];
fire(4000);
assert.equal(info().code, 'timeout');
assert.equal(info().dropped, loss + 1);
waiting.ack(true);
assert.equal(info().pending, 0);
now += 31000;
emit();
const stuck = ports[9];
stuck.ack(true);
assert.equal(info().pending, 1);
fire(4000);
assert.equal(info().dropped, loss + 2);
assert.equal(info().pending, 0);
assert.equal(info().code, 'timeout');
now += 31000;
emit();
runtime.lastError = { message: 'Access denied secret' };
ports[10].disconnect();
delete runtime.lastError;
assert.equal(info().code, 'denied');
assert.ok(!JSON.stringify(info()).includes('secret'));
assert.equal(timers.size, 0);

// Whole stale batches ahead of fresh rows must not stall the relay until
// another response arrives. Expiry applies at send time and under pressure.
now += 31000;
const staleStart = info();
for (let i = 0; i < 128; i++) emit({ timeStamp: now - 8000 });
emit({ url: 'https://fresh.example' });
emit({ timeStamp: now - 8000 });
const delayed = ports.at(-1);
now += 1000;
delayed.ack(true);
assert.deepEqual(
  batches.at(-1).map((row) => row.host),
  ['fresh.example'],
);
assert.equal(info().dropped, staleStart.dropped + 129);
assert.equal(info().pending, 1);
delayed.ack(true);
for (let i = 0; i < 512; i++) emit({ timeStamp: now - 8000 });
now += 1000;
emit({ url: 'https://after-sleep.example' });
assert.equal(info().pending, 1);
fire(60);
assert.equal(batches.at(-1)[0].host, 'after-sleep.example');
delayed.ack(true);
assert.equal(info().dropped, staleStart.dropped + 129 + 512);
assert.equal(info().delivered, staleStart.delivered + 2);
delayed.disconnect();

// Include in-flight records in the limit. A failed follow-up send must
// clear the backlog and ignore further acknowledgements from the old port.
const fullStart = info();
for (let i = 0; i < 513; i++) emit();
assert.equal(info().pending, 512);
assert.equal(info().dropped, fullStart.dropped + 1);
const full = ports.at(-1);
full.ack(true);
assert.equal(batches.at(-1).length, 64);
emit();
assert.equal(info().pending, 512);
assert.equal(info().dropped, fullStart.dropped + 2);
full.postMessage = () => {
  throw Error('Host closed');
};
full.ack(true);
full.ack(true);
assert.ok(full.closed);
assert.equal(info().pending, 0);
assert.equal(info().sent, fullStart.sent + 64);
assert.equal(info().delivered, fullStart.delivered + 64);
assert.equal(info().dropped, fullStart.dropped + 2 + 448);
assert.equal(info().retryAfter, now + 30000);
assert.equal(timers.size, 0);
console.log('Brave worker · filtering, batching, error states, health checks, counts and recovery passed');

// An explicit lookup is allowed only from our own visible popup. Access to
// diagnostics does not imply that an options tab can request a site report.
const popup = { ...sender, documentId: popupContext.documentId };
const site = (() => {
  const end = Math.floor(now / 1000);
  const common = {
    first: end - 10,
    last: end - 2,
    rx: 125,
    tx: 20,
    connections: 1,
    sharedConnections: 0,
    matches: 1,
    navigations: 0,
    flags: 0,
    signals: 1,
    truncated: false,
  };
  return {
    ...common,
    enabled: true,
    host: 'store.example',
    start: end - 299,
    end,
    checks: true,
    limitedChecks: false,
    sampled: end,
    total: 1,
    series: [...Array(29).fill(0), 145],
    rows: [
      {
        ...common,
        host: 'assets.example',
        ips: ['8.8.8.8'],
        ports: [443],
        events: [{ t: end - 2, signal: 'ERR_CERT_DATE_INVALID', pattern: '', port: 443 }],
      },
    ],
  };
})();
const turn = () => new Promise((resolve) => setImmediate(resolve));
const emptySite = (code) => ({ code, host: '', site: null });
async function beginLookup() {
  const opened = ports.length,
    posted = batches.length;
  const q = ask('site', popup);
  assert.equal(q.async, true);
  await turn();
  assert.equal(ports.length, opened + 1);
  assert.equal(batches.length, posted);
  return { q, port: ports.at(-1) };
}
async function withReply(payload, interrupted = () => {}) {
  const { q, port } = await beginLookup();
  port.ack(true);
  await turn();
  assert.deepEqual(batches.at(-1), { action: 'site', host: 'store.example' });
  interrupted();
  port.ack(payload);
  await turn();
  assert.ok(port.closed);
  assert.equal(timers.size, 0);
  return q.value;
}

async function testSiteLookup() {
  assert.deepEqual([tabQueries.length, contextQueries.length], [0, 0]);
  const diagnostic = { ...popup, tab: { id: 71, incognito: false } };
  assert.deepEqual(ask('health', diagnostic).value, info());
  const prior = info(),
    count = ports.length;
  for (const invalid of [
    diagnostic,
    { ...popup, id: 'other' },
    { ...popup, url: runtime.getURL('other.html') },
    { ...popup, tab: { incognito: true } },
    { ...popup, frameId: 5 },
  ])
    assert.equal(ask('site', invalid).async, undefined);
  for (const extra of [{ host: 'secret.example' }, { url: publicTab.url }, { tabId: publicTab.id }]) {
    assert.equal(
      onMessage({ action: 'site', ...extra }, popup, () => assert.fail()),
      undefined,
    );
  }
  assert.equal(contextQueries.length, 0);
  const restricted = [
    [],
    [{ ...popupContext, contextType: 'TAB' }],
    [{ ...popupContext, documentId: 'another' }],
    [{ ...popupContext, incognito: true }],
  ];
  for (const result of restricted) {
    lookupContexts = () => result;
    const q = ask('site', popup);
    await turn();
    assert.deepEqual(q.value, emptySite('restricted'));
  }
  assert.equal(tabQueries.length, 0);
  lookupContexts = () => [popupContext];
  for (const result of [
    [],
    [publicTab, publicTab],
    [{ ...publicTab, active: false }],
    [{ ...publicTab, id: -1 }],
    [{ ...publicTab, incognito: true }],
    [{ ...publicTab, pendingUrl: 'https://private.example' }],
    ...[
      undefined,
      'bad',
      'http://host.local/',
      'https://intranet/',
      'https://dev.internal',
      'chrome://settings',
      'brave://extensions',
      'chrome-extension://secret/page.html',
      'file:///private',
      'http://localhost/',
      'http://127.1/',
      'http://[::1]/',
      'https://1.1.1.1',
      'https://[2606:4700:4700::1111]',
      'http://store.example:0/',
    ].map((url) => [{ ...publicTab, url }]),
  ]) {
    lookupTabs = () => result;
    const q = ask('site', popup);
    await turn();
    assert.deepEqual(q.value, emptySite('restricted'));
  }
  assert.equal(ports.length, count);
  lookupTabs = () => [publicTab];
  assert.deepEqual(await withReply({ site }), { code: 'ready', host: 'store.example', site });
  for (const patch of [
    { id: 46 },
    { windowId: 7 },
    { incognito: true },
    { url: 'https://other.example' },
    { url: 'brave://settings' },
    { url: undefined },
  ]) {
    const reply = await withReply({ site }, () => {
      lookupTabs = () => [{ ...publicTab, ...patch }];
    });
    assert.deepEqual(reply, emptySite('changed'));
    lookupTabs = () => [publicTab];
  }
  assert.deepEqual(
    await withReply({ site }, () => {
      lookupContexts = () => [];
    }),
    emptySite('changed'),
  );
  lookupContexts = () => [popupContext];
  for (const bad of [
    true,
    null,
    { site: null },
    { site, extra: true },
    { site: { ...site, enabled: false } },
    { site: { ...site, host: 'wrong.example' } },
    { site: { ...site, path: '/secret' } },
    { site: { ...site, series: Array(30).fill(-1) } },
    { site: { ...site, rows: Array(65).fill(site.rows[0]) } },
    ...[
      { host: 'private.example/path' },
      { ips: ['127.0.0.1'] },
      { ports: [0] },
      { title: 'secret' },
      { events: [{ ...site.rows[0].events[0], signal: 'unexpected' }] },
    ].map((patch) => ({ site: { ...site, rows: [{ ...site.rows[0], ...patch }] } })),
  ])
    assert.deepEqual(await withReply(bad), emptySite('unavailable'));
  const slow = await beginLookup();
  fire(5000);
  assert.equal(slow.port.closed, true);
  slow.port.ack(true);
  slow.port.ack({ site });
  await turn();
  assert.deepEqual(slow.q.value, emptySite('unavailable'));
  const disconnect = await beginLookup();
  disconnect.port.ack(true);
  disconnect.port.disconnect();
  assert.deepEqual(disconnect.q.value, emptySite('unavailable'));
  // A slow native handshake must not transmit a site after the tab changes.
  const changedBeforeHandshake = await beginLookup();
  const posted = batches.length;
  lookupTabs = () => [{ ...publicTab, id: 45 }];
  changedBeforeHandshake.port.ack(true);
  await turn();
  assert.equal(batches.length, posted);
  assert.deepEqual(changedBeforeHandshake.q.value, emptySite('changed'));
  lookupTabs = () => [publicTab];

  // The original deadline also bounds a stalled recheck after the handshake.
  const changedAfterTimeout = await beginLookup();
  let checked;
  lookupTabs = () =>
    new Promise((resolve) => {
      checked = resolve;
    });
  changedAfterTimeout.port.ack(true);
  await turn();
  fire(5000);
  checked([publicTab]);
  await turn();
  assert.equal(batches.length, posted);
  assert.deepEqual(changedAfterTimeout.q.value, emptySite('unavailable'));
  lookupTabs = () => [publicTab];

  const badHandshake = await beginLookup();
  badHandshake.port.ack({ site });
  assert.deepEqual(badHandshake.q.value, emptySite('unavailable'));
  let delayed;
  lookupTabs = () =>
    new Promise((resolve) => {
      delayed = resolve;
    });
  const blocked = ask('site', popup);
  await turn();
  const n = ports.length;
  fire(5000);
  delayed([publicTab]);
  await turn();
  assert.deepEqual(blocked.value, emptySite('unavailable'));
  assert.equal(ports.length, n);
  lookupTabs = () => {
    throw Error('secret');
  };
  const error = ask('site', popup);
  await turn();
  assert.deepEqual(error.value, emptySite('unavailable'));
  assert.equal(timers.size, 0);
  assert.deepEqual(info(), prior);
  for (const query of tabQueries) assert.deepEqual(query, { active: true, currentWindow: true });
  for (const query of contextQueries)
    assert.deepEqual(query, {
      contextTypes: ['POPUP'],
      documentIds: [popup.documentId],
      incognito: false,
    });

  // Chrome for Testing omits documentId on the actual popup message. Verify
  // the URL-based fallback still requires exactly one active popup and the
  // identical context on the second read.
  const statusURL = runtime.getURL('status.html');
  const fallback = { ...popupContext, documentUrl: statusURL };
  lookupTabs = () => [publicTab];
  for (const contexts of [
    [fallback, fallback],
    [{ ...fallback, documentUrl: runtime.getURL('other.html') }],
    [{ ...fallback, contextId: '' }],
  ]) {
    lookupContexts = () => contexts;
    const request = ask('site', sender);
    await turn();
    assert.deepEqual(request.value, emptySite('restricted'));
  }
  lookupContexts = () => [fallback];
  const validFallback = ask('site', sender);
  await turn();
  assert.deepEqual(contextQueries.at(-1), {
    contextTypes: ['POPUP'],
    documentUrls: [statusURL],
    incognito: false,
  });
  const single = ports.at(-1);
  single.ack(true);
  await turn();
  lookupContexts = () => [{ ...fallback, contextId: 'replacement' }];
  single.ack({ site });
  await turn();
  assert.deepEqual(validFallback.value, emptySite('changed'));
  lookupContexts = () => [popupContext];

  // Lookup and normal relay use independent ports. Only a real batch
  // acknowledgement changes delivery counters.
  lookupTabs = () => [{ ...publicTab, url: 'http://store.example/home' }];
  now += 31000;
  emit();
  const relay = ports.at(-1);
  relay.ack(true);
  assert.equal(info().pending, 1);
  const inflight = info();
  assert.deepEqual(await withConcurrentLookup(), { code: 'ready', host: 'store.example', site });
  assert.deepEqual(info(), inflight);
  assert.ok(!relay.closed);
  relay.ack(true);
  assert.equal(info().pending, 0);
  assert.equal(info().delivered, inflight.delivered + 1);
  relay.disconnect();
  assert.equal(timers.size, 0);
  console.log(
    'Sillage popup · sender, active-site privacy, stale selection, schema, timeouts and concurrent delivery passed',
  );
}
async function withConcurrentLookup(report = site) {
  const { port, q } = await beginLookup();
  port.ack(true);
  await turn();
  assert.deepEqual(batches.at(-1), { action: 'site', host: 'store.example' });
  port.ack({ site: report });
  await turn();
  assert.ok(port.closed);
  return q.value;
}
async function testObservations() {
  lookupTabs = () => [publicTab];
  const end = Math.floor(now / 1000);
  const fresh = { ...site, end, start: end - 299 };
  const empty = {
    ...fresh,
    first: 0,
    last: 0,
    rx: 0,
    tx: 0,
    matches: 0,
    connections: 0,
    signals: 0,
    rows: [],
    total: 0,
    series: Array(30).fill(0),
  };
  const read = async (report = fresh) => {
    const result = await withConcurrentLookup(report);
    assert.equal(result.code, 'ready');
    assert.equal(result.host, 'store.example');
    return result.site;
  };
  const response = (patch = {}) =>
    emit({ tabId: publicTab.id, incognito: false, initiator: publicTab.url, ...patch });
  response();
  const relay = ports.at(-1);
  response({ timeStamp: now - 3000, url: 'https://media.example/second?never', incognito: undefined });
  response({ url: 'https://assets.example' }); // Already in the native results.
  response({ url: publicTab.url, initiator: undefined, type: 'main_frame' });
  response({ url: 'https://unrelated.example', initiator: undefined, type: 'main_frame' });
  for (const invalid of [
    { tabId: -1 },
    { tabId: 2147483648 },
    { tabId: null },
    { tabId: '8217' },
    { tabId: 8217.5 },
    { tabId: 91 },
    { incognito: true },
    { fromCache: true },
    { ip: '10.0.0.1' },
    { statusCode: 404 },
    { statusCode: 500 },
    { statusCode: '200' },
    { url: 'https://8.8.8.8' },
    { url: 'https://[2606:4700:4700::1111]' },
    { initiator: 'https://sub.store.example' },
    { initiator: 'https://site.example' },
    { initiator: 'chrome-extension://' + ext },
    { initiator: undefined },
    { initiator: 'null' },
    { timeStamp: now - 9000 },
  ])
    response({ url: 'https://excluded.example', ...invalid });
  assert.deepEqual(await read(), fresh); // Handshake alone does not acknowledge a batch.
  relay.ack(true);
  const sent = batches.at(-1);
  assert.deepEqual(sent[0], { ...sample, t: end, source: 'store.example', kind: 'site' });
  for (const row of sent)
    assert.deepEqual(Object.keys(row).sort(), ['host', 'ip', 'kind', 'port', 'source', 't']);
  assert.deepEqual(await read(), fresh);
  relay.ack(false);
  assert.deepEqual(await read(), fresh);
  relay.ack(true);
  const report = await read();
  const observed = {
    host: 'media.example',
    first: end - 3,
    last: end,
    browserOnly: true,
    observations: 2,
    rx: 0,
    tx: 0,
    connections: 0,
    sharedConnections: 0,
    matches: 0,
    navigations: 0,
    flags: 0,
    signals: 0,
    ips: [],
    ports: [8443, 443],
    events: [],
    truncated: false,
  };
  const navigation = {
    ...observed,
    host: 'store.example',
    first: end,
    observations: 1,
    navigations: 1,
    ports: [8443],
  };
  assert.deepEqual(report, { ...fresh, total: 3, rows: [...fresh.rows, observed, navigation] });
  assert.deepEqual(await read(), report); // Repeated reads never double-count.
  assert.ok(!JSON.stringify(info()).includes('example'));
  assert.deepEqual(await withConcurrentLookup(null), emptySite('unavailable'));
  const truncated = { ...fresh, total: 65, truncated: true };
  assert.deepEqual(await read(truncated), truncated);
  const earlier = { ...empty, start: end - 304, end: end - 5 };
  assert.deepEqual(await read(earlier), earlier);
  lookupTabs = () => [{ ...publicTab, id: 33 }];
  assert.deepEqual(await read(), fresh);
  lookupTabs = () => [publicTab];

  // An idle exit may preserve unsent native messages, never tab observations.
  response({ url: 'https://queued.example' });
  const waiting = await beginLookup();
  waiting.port.ack(true);
  await turn();
  relay.disconnect();
  const replacement = ports.at(-1);
  assert.notEqual(replacement, waiting.port);
  replacement.ack(true);
  replacement.ack(true);
  waiting.port.ack({ site: fresh });
  await turn();
  assert.deepEqual(waiting.q.value.site, fresh);
  assert.deepEqual(await read(), fresh);
  assert.equal(timers.size, 0);

  // A burst is bounded by 2,048 acknowledged observations and 64 displayed hosts.
  for (let i = 0; i < 64; i++) response({ url: 'https://short' + i + '.example' });
  fire(60);
  replacement.ack(true);
  const capped = await read();
  assert.equal(capped.total, 65);
  assert.equal(capped.rows.length, 64);
  assert.equal(capped.truncated, true);
  assert.deepEqual(capped.rows[0], fresh.rows[0]);
  for (let i = 0; i < 32; i++) {
    for (let j = 0; j < 64; j++) response({ url: 'https://burst.example:' + (8000 + j) });
    fire(60);
    replacement.ack(true);
  }
  const burst = await read(empty);
  assert.equal(burst.total, 1);
  assert.deepEqual(burst.rows, [
    {
      ...observed,
      host: 'burst.example',
      first: end,
      observations: 2048,
      ports: [8000, 8001, 8002, 8003, 8004],
      truncated: true,
    },
  ]);
  assert.equal(timers.size, 1);
  now += 300000;
  fire(300000);
  assert.equal(timers.size, 0);
  assert.deepEqual(await read(empty), empty);
  response();
  fire(60);
  replacement.ack(true);
  const current = { ...empty, start: end + 1, end: end + 300 };
  assert.equal((await read(current)).total, 1);
  now += 300000; // Sleeping worker, timer not yet delivered.
  assert.deepEqual(await read(current), current);
  assert.equal(timers.size, 0);
  response();
  fire(60);
  replacement.ack(true);
  replacement.disconnect();
  assert.equal(timers.size, 0);
  const final = { ...empty, start: end + 301, end: end + 600 };
  assert.deepEqual(await read(final), final);
  console.log(
    'Sillage popup · tab isolation, acknowledgements, native totals, bounded observations and expiry passed',
  );
}
testSiteLookup()
  .then(testObservations)
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
