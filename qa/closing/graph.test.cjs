'use strict';

// Drive the disposable DOM observer with independent wall and monotonic clocks.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const probe = fs.readFileSync(__dirname + '/graph.js', 'utf8');

function watch(windowsHost = false, tracks = ['down', 'up']) {
  let changed, clock = 0, tail = [], label = '96', values = [];
  const S = { live: true, menuBar: false, sample: { ts: 96 }, span: 300, epoch: 1 };
  const refresh = () => 'sent';
  const window = { __backgroundRefresh: refresh };
  vm.runInNewContext(probe, {
    window, S, windowsHost, layout: { tracks }, solo: '',
    Date: { now: () => 97000 + clock }, performance: { now: () => clock },
    document: {
      hidden: !windowsHost,
      querySelectorAll: (selector) => selector === '#values > strong' ? values : [{ textContent: label }],
    },
    MutationObserver: class {
      constructor(callback) { changed = callback; }
      observe() {}
      disconnect() { changed = null; }
    },
    el: () => ({}), ts: String, trackVal: (_, n) => String(n),
    sourceAvailable: () => true, graphTail: () => tail,
  });
  assert.equal(window.watchGraph(), true);
  assert.equal(window.watchGraph(), false);
  return {
    reset() { S.epoch++; },
    tick(ms) {
      clock = ms;
      assert.equal(window.__backgroundRefresh(), 'sent');
    },
    draw(ms, t, saved = false, up = 2) {
      clock = ms;
      label = String(Math.floor(t / 3) * 3);
      values = tracks.map(k => ({ innerHTML: k === 'down' ? '1' : String(up) }));
      tail = saved ? [] : [{ t, down: 1, up: 2 }];
      if (saved) S.sample = { ts: t, down: 1, up: 2 };
      changed();
    },
    end(ms) {
      clock = ms;
      const result = window.endGraphCheck();
      assert.equal(window.endGraphCheck, undefined);
      assert.equal(changed, null);
      assert.equal(window.__backgroundRefresh, refresh);
      return JSON.parse(JSON.stringify(result));
    },
  };
}

// Two three-second polls can land in the same axis bucket after truncation.
// A saved redraw of a live sample must not count as a third update.
const graph = watch();
graph.tick(2000);
graph.draw(2250, 99);
graph.draw(4250, 101);
graph.draw(5000, 101, true);
graph.tick(6000);
graph.draw(17500, 114, true);
const report = graph.end(18000);
assert.deepEqual(report.ages, [.25, .25, .5]);
assert.deepEqual(report.frames, [[99.25, 99, 1, 2], [101.25, 101, 1, 2], [114.5, 114, 1, 2]]);
assert.equal(report.gap, 13.25);
assert.deepEqual(report.timing, { updates: [2.25, 4.25, 17.5], refreshes: [2, 6], duration: 18 });

const windows = watch(true);
windows.draw(2500, 99, true);
assert.equal(windows.end(14000).gap, 11.5);
const mismatch = watch();
mismatch.draw(2500, 99, true, 3);
assert.equal(mismatch.end(3000), null);
const custom = watch(false, ['up', 'cpu', 'down']);
custom.draw(2500, 99);
assert.deepEqual(custom.end(3000).frames, [[99.5, 99, 1, 2]]);
const reset = watch();
reset.reset();
assert.equal(reset.end(3000), null);
