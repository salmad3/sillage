'use strict';

// Exercise the consent and delivery boundary without a browser, network or timers.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const relay = fs.readFileSync(path.join(__dirname, '../scope/Precision/relay.js'), 'utf8');
const sender = { id: 'fixture', url: 'chrome-extension://fixture/status.html', documentId: 'popup' };
const selected = { host: 'store.example', id: 7, windowId: 3, contextId: 'one' };
const status = { action: 'measureStatus' };
const start = (ticket) => ({ action: 'measureStart', ticket });
const settled = () => new Promise((resolve) => setImmediate(resolve));

function fixture() {
  let next = 0,
    now = 100000,
    current = selected,
    startWait,
    listener;
  const timers = new Map(),
    ports = [],
    measurements = new Set();
  const event = () => ({
    addListener(fn) {
      this.emit = fn;
    },
  });
  const context = vm.createContext({
    HOST: 'fixture',
    BATCH: 64,
    Date: { now: () => now },
    crypto: { randomUUID: () => String(++next) },
    setTimeout(fn, ms) {
      timers.set(++next, { fn, ms });
      return next;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    async activeSite() {
      return current;
    },
    closePort(port) {
      port.closed = true;
    },
    siteKeys: (m, keys) =>
      m && keys.length === Object.keys(m).length && keys.every((k) => Object.hasOwn(m, k)),
    tabMeter: {
      status: async (tab) => ({ site: tab.host, active: measurements.has(tab.id) }),
      start: async (tab) => {
        measurements.add(tab.id);
        const wait = startWait;
        startWait = undefined;
        if (wait) await wait;
        return { active: true };
      },
      stop: async (tab) => {
        measurements.delete(tab.id);
        return { active: false };
      },
      stopAll: () => measurements.clear(),
      busy: () => measurements.size > 0,
    },
    chrome: {
      runtime: {
        id: sender.id,
        getURL: () => sender.url,
        onMessage: {
          addListener(fn) {
            listener = fn;
          },
        },
        connectNative() {
          const port = {
            onDisconnect: event(),
            onMessage: event(),
            sent: [],
            postMessage(m) {
              this.sent.push(JSON.parse(JSON.stringify(m)));
            },
          };
          ports.push(port);
          return port;
        },
      },
    },
  });
  vm.runInContext(relay, context);
  function call(m, from = sender) {
    return new Promise((resolve) => {
      if (listener(m, from, resolve) !== true) resolve(undefined);
    });
  }
  const fire = (ms) => {
    const found = [...timers].find(([, t]) => t.ms === ms);
    assert.ok(found, 'Expected a ' + ms + 'ms timer');
    timers.delete(found[0]);
    now += ms;
    found[1].fn();
  };
  return {
    call,
    fire,
    send: context.sendMeasurement,
    ports,
    measurements,
    select: (t) => {
      current = t;
    },
    waitForStart(wait) {
      startWait = wait;
    },
  };
}

async function exercise() {
  const f = fixture();
  for (const bad of [{ tab: { id: 2 } }, { id: 'other' }, { frameId: 2 }, { url: sender.url + '?untrusted' }])
    assert.equal(await f.call(status, { ...sender, ...bad }), undefined);
  assert.equal(await f.call({ ...status, tab: 7 }), undefined);
  assert.ok((await f.call(start('made-up'))).error);
  let ticket = (await f.call(status)).ticket;
  f.fire(60000);
  assert.ok((await f.call(start(ticket))).error);
  ticket = (await f.call(status)).ticket;
  f.select({ ...selected, id: 8 });
  assert.ok((await f.call(start(ticket))).error);
  assert.equal(f.ports.length, 0);
  f.select(selected);
  ticket = (await f.call(status)).ticket;
  const starting = f.call(start(ticket));
  await settled();
  const old = f.ports[0];
  old.onMessage.emit(true);
  assert.deepEqual(old.sent, [{ action: 'measure' }]);
  assert.equal(f.measurements.size, 0);
  f.select({ ...selected, contextId: 'different' });
  old.onMessage.emit({ measured: 0 });
  assert.ok((await starting).error);
  f.fire(1800);
  assert.equal(old.closed, true);
  f.select(selected);

  const begin = async () => {
    const code = (await f.call(status)).ticket;
    const result = f.call(start(code));
    await settled();
    const link = f.ports.at(-1);
    link.onMessage.emit(true);
    link.onMessage.emit({ measured: 0 });
    assert.equal((await result).active, true);
    assert.ok((await f.call(start(code))).error);
    return link;
  };
  const link = await begin();
  old.onDisconnect.emit();
  assert.ok(f.measurements.has(7));
  for (let i = 0; i < 65; i++) assert.ok(f.send({ rx: i + 1 }));
  f.fire(40);
  assert.equal(link.sent.at(-1).length, 64);
  link.onMessage.emit({ measured: 64 });
  f.fire(0);
  assert.deepEqual(link.sent.at(-1), [{ rx: 65 }]);
  link.onMessage.emit({ measured: 1 });
  f.fire(1800);
  assert.deepEqual(link.sent.at(-1), []);
  link.onMessage.emit({ measured: 99 });
  assert.ok(link.closed);
  assert.equal(f.measurements.size, 0);
  assert.equal(f.send({ rx: 66 }), false);
  const quiet = await begin();
  f.fire(1800);
  f.fire(4000);
  assert.equal(quiet.closed, true);
  assert.equal(f.measurements.size, 0);
}
async function exerciseRaces() {
  const f = fixture();
  async function starting() {
    const { ticket } = await f.call(status);
    const result = f.call(start(ticket));
    await settled();
    const port = f.ports.at(-1);
    port.onMessage.emit(true);
    return { port, result };
  }

  // The link can fail while the browser is resolving the second selection.
  const rechecking = await starting();
  let getTab;
  f.select(
    new Promise((resolve) => {
      getTab = resolve;
    }),
  );
  rechecking.port.onMessage.emit({ measured: 0 });
  await settled();
  rechecking.port.onDisconnect.emit();
  getTab(selected);
  assert.match((await rechecking.result).error, /resume monitoring/);
  assert.equal(f.measurements.size, 0);
  f.select(selected);

  // A stale Start can return after a newer link has started the same tab.
  let finishOldStart;
  f.waitForStart(
    new Promise((resolve) => {
      finishOldStart = resolve;
    }),
  );
  const old = await starting();
  old.port.onMessage.emit({ measured: 0 });
  await settled();
  assert.equal(f.measurements.size, 1);
  old.port.onDisconnect.emit();
  assert.equal(f.measurements.size, 0);
  const next = await starting();
  assert.notEqual(next.port, old.port);
  next.port.onMessage.emit({ measured: 0 });
  assert.equal((await next.result).active, true);
  finishOldStart();
  assert.match((await old.result).error, /resume monitoring/);
  assert.ok(f.measurements.has(selected.id));
}

exercise()
  .then(exerciseRaces)
  .then(() => {
    console.log(
      'Precision consent, native-link races, ordered batches, heartbeat and fail-closed teardown passed.',
    );
  })
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
