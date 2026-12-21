'use strict';

// Deterministic, local debugger event streams. The harness has no access to a
// real browser, socket, profile or debugger. Exercise the production URL filters.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const worker = fs.readFileSync(path.join(__dirname, '../scope/BraveSource/worker.js'), 'utf8');
const meter = fs.readFileSync(path.join(__dirname, '../scope/Precision/meter.js'), 'utf8');
const copy = (value) => JSON.parse(JSON.stringify(value));
const settle = () => new Promise((resolve) => setImmediate(resolve));
const selection = (id = 7) => ({ id, windowId: 4, host: 'store.example', contextId: 'popup' });
const target = 'https://static.example/hidden/file?password=secret';
const response = { status: 200, url: target, remoteIPAddress: '8.8.8.8', protocol: 'h2', connectionId: 2 };

function fixture(storage = {}) {
  let now = 1900000000000;
  let sequence = 0;
  const controls = { granted: true };
  const sent = [],
    commands = [],
    attached = [],
    detached = [],
    badges = [];
  const timers = new Map();
  const event = () => ({
    addListener(fn, filter, ...extra) {
      assert.equal(extra.length, 0);
      this.emit = fn;
      this.filter = filter;
    },
  });
  const chrome = {
    runtime: { onMessage: event() },
    storage: {
      local: {
        async get(key) {
          assert.equal(key, 'meterProfile');
          return { ...storage };
        },
        async set(value) {
          if (controls.noStorage) throw Error('private file');
          Object.assign(storage, copy(value));
        },
      },
    },
    debugger: {
      onEvent: event(),
      onDetach: event(),
      async attach({ tabId }, version) {
        attached.push(tabId);
        assert.equal(version, '1.3');
        if (controls.busy) throw Error('debugger conflict');
        if (controls.wait) await controls.wait;
      },
      async detach({ tabId }) {
        detached.push(tabId);
      },
      async sendCommand({ tabId }, method, options) {
        commands.push({ tabId, method, options: copy(options) });
        if (controls.blocked) throw Error('sensitive browser error');
      },
    },
    webRequest: {
      onBeforeRequest: event(),
      onResponseStarted: event(),
      onBeforeRedirect: event(),
      onErrorOccurred: event(),
    },
    tabs: {
      onRemoved: event(),
      onDetached: event(),
      onReplaced: event(),
      onUpdated: event(),
      async get(id) {
        return {
          id,
          windowId: 4,
          active: true,
          incognito: false,
          url: 'https://store.example/account?name=secret',
          title: 'private title',
          ...controls.tab,
        };
      },
    },
    action: {
      async setBadgeText(details) {
        if (details.text === 'REC' && controls.badgeWait) await controls.badgeWait;
        badges.push(copy(details));
      },
    },
    permissions: {
      async contains({ origins }) {
        assert.match(origins[0], /^https?:\/\/[a-z0-9.-]+\/\*$/);
        return controls.granted && origins[0] !== 'https://denied.example/*';
      },
      onRemoved: event(),
    },
  };
  const context = vm.createContext({
    chrome,
    URL,
    Date: { now: () => now },
    crypto: {
      getRandomValues(a) {
        a.fill(0);
        new DataView(a.buffer).setUint32(0, ++sequence);
        return a;
      },
    },
    setTimeout(fn, delay) {
      timers.set(fn, delay);
      return fn;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    sendMeasurement(data) {
      sent.push(copy(data));
      return true;
    },
  });
  vm.runInContext(worker + '\n' + meter, context);
  const api = vm.runInContext('tabMeter', context);
  const emit = (tabId, requestId, name, data = {}, extra = {}) =>
    chrome.debugger.onEvent.emit({ tabId, ...extra }, 'Network.' + name, { requestId, ...data });
  function request(tab, id, changes = {}, source = {}) {
    const r = { ...response, ...changes };
    emit(
      tab,
      id,
      'requestWillBeSent',
      {
        request: { url: r.url, headers: { Cookie: 'secret' }, postData: 'private upload' },
      },
      source,
    );
    emit(tab, id, 'responseReceived', { response: r }, source);
  }
  const finish = (tab, id, rx, source = {}) => emit(tab, id, 'loadingFinished', { encodedDataLength: rx }, source);
  return {
    api,
    chrome,
    sent,
    commands,
    attached,
    detached,
    badges,
    timers,
    storage,
    controls,
    emit,
    request,
    finish,
    advance: (ms) => {
      now += ms;
    },
  };
}

async function isolation() {
  const f = fixture();
  const first = selection(),
    second = selection(8);
  assert.equal(f.api.busy(), false);
  assert.equal((await f.api.status(first)).active, false);
  assert.deepEqual(f.storage, {});
  assert.deepEqual(f.attached, []);
  const [a, b] = await Promise.all([f.api.start(first), f.api.start(second)]);
  assert.equal(a.active && b.active, true);
  assert.match(a.profile, /^[0-9a-f]{24}$/);
  assert.equal(a.profile, b.profile);
  assert.notEqual(a.tab, b.tab);
  assert.deepEqual(f.storage, { meterProfile: a.profile });
  assert.equal((await f.api.start(first)).tab, a.tab);
  assert.deepEqual(f.attached, [7, 8]);
  assert.deepEqual(
    f.commands,
    [7, 8].map((tabId) => ({
      tabId,
      method: 'Network.enable',
      options: { maxTotalBufferSize: 0, maxResourceBufferSize: 0, maxPostDataSize: 0 },
    })),
  );
  assert.deepEqual(copy(f.chrome.webRequest.onBeforeRequest.filter.types), ['main_frame']);

  // Same connection, host and request ID across two distinct tab targets.
  f.request(7, '11.2');
  f.request(8, '11.2');
  f.request(9, '11.2');
  f.emit(7, '11.2', 'dataReceived', { encodedDataLength: 4080 });
  f.finish(7, '11.2', 1024, { sessionId: 'different frame' });
  f.finish(9, '11.2', 4096);
  f.finish(8, '11.2', 530);
  f.finish(7, '11.2', 4082);
  f.finish(7, '11.2', 4082);
  // Redirect bytes and interim responses never count as a second transfer.
  f.emit(7, 'redirect', 'requestWillBeSent', { request: { url: 'https://redirect.example/' } });
  f.emit(7, 'redirect', 'requestWillBeSent', { request: { url: target }, redirectResponse: { status: 302 } });
  f.emit(7, 'redirect', 'responseReceived', { response: { ...response, protocol: 'h3' } });
  f.finish(7, 'redirect', 10);
  await settle();
  assert.deepEqual(
    f.sent.map((r) => [r.tab, r.host, r.rx, r.protocol]),
    [
      [b.tab, 'static.example', 530, 'h2'],
      [a.tab, 'static.example', 4082, 'h2'],
      [a.tab, 'static.example', 10, 'h3'],
    ],
  );
  assert.equal(new Set(f.sent.map((r) => r.request)).size, 3);
  for (const row of f.sent) {
    assert.deepEqual(Object.keys(row).sort(), [
      'host',
      'profile',
      'protocol',
      'request',
      'rx',
      'site',
      't',
      'tab',
    ]);
    assert.equal(row.t, 1900000000);
    assert.equal(row.site, 'store.example');
    assert.equal(row.profile, a.profile);
    assert.match(row.request, /^[a-f0-9]{24}$/);
  }
  const detail = await f.api.status(first);
  assert.equal(detail.rx, 4092);
  assert.deepEqual(copy(detail.rows), [{ host: 'static.example', rx: 4092, requests: 2 }]);
  assert.equal((await f.api.status(second)).rx, 530);
  assert.equal((await f.api.status({ ...first, host: 'different.example' })).rx, 0);
  assert.doesNotMatch(
    JSON.stringify([f.sent, detail, f.storage]),
    /private|secret|password|hidden|8\.8\.8\.8|11\.2/,
  );
  await f.api.stop(first);
  assert.equal((await f.api.status(first)).requests, 0);
  assert.equal((await f.api.status(second)).active, true);
  assert.notEqual((await f.api.start(first)).tab, a.tab);
  f.api.stopAll();
  assert.equal(f.api.busy(), false);
  assert.equal(f.timers.size, 0);
  const restarted = fixture(f.storage);
  assert.equal((await restarted.api.start(first)).profile, a.profile);
  const independent = fixture({ meterProfile: '1'.repeat(24) });
  assert.notEqual((await independent.api.start(first)).profile, a.profile);
}

async function exclusions() {
  const f = fixture();
  const tab = selection();
  await f.api.start(tab);
  for (const changes of [
    { fromDiskCache: true },
    { fromServiceWorker: true },
    { fromPrefetchCache: true },
    { fromEarlyHints: true },
    { fromDiskCache: 'false' },
    { remoteIPAddress: null },
    { remoteIPAddress: '127.0.0.1' },
    { remoteIPAddress: '192.168.0.1' },
    { remoteIPAddress: '::1' },
    { url: 'file:///private' },
    { url: 'https://local.home/' },
    { url: 'http://8.8.8.8/' },
    { url: 'https://denied.example/' },
    { url: 'malformed' },
    { status: 0 },
  ]) {
    f.request(7, 'test', changes);
    f.finish(7, 'test', 12);
  }
  for (const count of [-1, 0, 1.2, '40', 2 ** 40 + 1, NaN, undefined]) {
    f.request(7, 'test');
    f.finish(7, 'test', count);
  }
  for (const event of ['requestServedFromCache', 'loadingFailed', 'responseReceived']) {
    f.request(7, 'test');
    f.emit(7, 'test', event, { response });
    f.finish(7, 'test', 50);
  }
  f.emit(7, 'cache', 'requestWillBeSent', { request: { url: target } });
  f.emit(7, 'cache', 'requestServedFromCache');
  f.emit(7, 'cache', 'responseReceived', { response });
  f.finish(7, 'cache', 3);
  f.emit(7, 'late', 'responseReceived', { response });
  f.finish(7, 'late', 34);
  f.emit(7, 'mismatch', 'requestWillBeSent', { request: { url: 'https://other.example/' } });
  f.emit(7, 'mismatch', 'responseReceived', { response });
  f.finish(7, 'mismatch', 34);
  await settle();
  assert.deepEqual(f.sent, []);
  assert.equal((await f.api.status(tab)).rx, 0);
  assert.ok((await f.api.status(tab)).skipped > 0);
  f.request(7, 'canceled');
  f.finish(7, 'canceled', 40);
  f.api.stopAll();
  await settle();
  assert.deepEqual(f.sent, []);
}

async function lifecycle() {
  const tab = selection();
  for (const change of [
    { tab: { incognito: true } },
    { tab: { active: false } },
    { tab: { pendingUrl: target } },
    { tab: { windowId: 5 } },
    { tab: { url: target } },
    { granted: false },
    { noStorage: true },
    { busy: true },
    { blocked: true },
  ]) {
    const f = fixture();
    Object.assign(f.controls, change);
    const state = await f.api.start(tab);
    assert.equal(state.active, false);
    assert.doesNotMatch(state.error, /private|sensitive/);
    assert.deepEqual(f.attached, change.busy || change.blocked ? [7] : []);
    assert.deepEqual(f.detached, change.blocked ? [7] : []);
    assert.equal(f.api.busy(), false);
  }
  for (const action of [
    (f) => f.chrome.debugger.onDetach.emit({ tabId: 7 }, 'canceled_by_user'),
    (f) => f.chrome.tabs.onRemoved.emit(7),
    (f) => f.chrome.tabs.onDetached.emit(7, { oldWindowId: 4 }),
    (f) => f.chrome.tabs.onReplaced.emit(10, 7),
    (f) => f.chrome.tabs.onUpdated.emit(7, { url: target }, { ...tab, url: target, incognito: false }),
    (f) => f.chrome.webRequest.onBeforeRequest.emit({ tabId: 7, url: target }),
    (f) => f.chrome.permissions.onRemoved.emit({ origins: ['https://*/*'] }),
    (f) => [...f.timers.keys()][0](),
    (f) => f.advance(300000),
    (f) => f.advance(-1),
  ]) {
    const f = fixture();
    await f.api.start(tab);
    assert.deepEqual([...f.timers.values()], [300000]);
    f.chrome.webRequest.onBeforeRequest.emit({ tabId: 7, url: 'https://store.example/reload' });
    assert.equal(f.api.busy(), true);
    f.request(7, 'x');
    action(f);
    f.finish(7, 'x', 45);
    assert.equal(f.api.busy(), false);
    await settle();
    assert.deepEqual(f.sent, []);
    assert.deepEqual(
      f.badges.map((b) => b.text),
      ['REC', ''],
    );
    assert.equal(f.timers.size, 0);
  }

  for (const canceled of [true, false]) {
    const f = fixture();
    let resume;
    f.controls.wait = new Promise((resolve) => {
      resume = resolve;
    });
    const started = f.api.start(tab);
    await settle();
    assert.equal(f.api.busy(), true);
    if (canceled) f.api.stopAll();
    else f.controls.tab = { url: target };
    resume();
    assert.equal((await started).active, false);
    assert.deepEqual(f.detached, [7]);
    assert.deepEqual(f.commands, []);
  }

  for (const canceled of [true, false]) {
    const f = fixture();
    let showBadge;
    f.controls.badgeWait = new Promise((resolve) => {
      showBadge = resolve;
    });
    const starting = f.api.start(tab);
    await settle();
    assert.equal(f.commands.length, 1);
    if (canceled) f.api.stopAll();
    else f.controls.tab = { active: false };
    await settle();
    assert.deepEqual(f.badges, []);
    showBadge();
    assert.equal((await starting).active, false);
    assert.deepEqual(f.detached, [7]);
    assert.deepEqual(f.badges.map((badge) => badge.text), ['REC', '']);
    assert.equal(f.api.busy(), false);
  }
}

async function limits() {
  const f = fixture();
  for (let i = 0; i < 8; i++) assert.equal((await f.api.start(selection(i))).active, true);
  assert.equal((await f.api.start(selection(8))).active, false);
  for (let i = 0; i < 1025; i++) f.request(7, String(i));
  f.finish(7, '1024', 20);
  f.finish(7, '1023', 4);
  for (let i = 0; i < 1023; i++) f.emit(7, String(i), 'loadingFailed');
  for (let i = 0; i < 270; i++) {
    f.request(7, String(i), { url: 'https://' + i + '.example/' });
    f.finish(7, String(i), i + 1);
  }
  await settle();
  const state = await f.api.status(selection());
  assert.equal(state.requests, 256);
  assert.equal(state.rows.length, 64);
  assert.equal(state.rows[0].rx, 255);
  assert.equal(f.sent.length, 256);
}

(async () => {
  await isolation();
  await exclusions();
  await lifecycle();
  await limits();
  console.log(
    'Tab meter passed target and profile isolation, redirect and cache accounting, privacy, teardown and limits.',
  );
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
