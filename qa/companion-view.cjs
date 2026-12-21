'use strict';
// Isolated status UI. Script stubs the worker, clipboard and options page.
const assert = require('node:assert/strict');
const path = require('node:path'),
  os = require('node:os'),
  fs = require('node:fs');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright-core');
const bin = path.join(
  os.homedir(),
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
const preview = process.argv.includes('--preview');

// The popup has no independent canvas outside the extension's document body.
// The options page, on the other hand, occupies a regular full browser tab.
async function checkBounds(p, mode, width) {
  const issues = await p.evaluate(
    ({ mode, width }) => {
      const failures = [];
      if (document.documentElement.scrollWidth !== width) failures.push('window overflow');
      if (mode === 'popup') {
        if (document.body.clientWidth !== width) failures.push('popup width');
        if (document.body.scrollHeight > 590) failures.push('popup height');
      }
      const visible = (selector) => [...document.querySelectorAll(selector)].filter((e) => e.clientWidth);
      for (const selector of ['header', 'section.status', '.scopeHead', '.summary', '.handoff']) {
        const [row] = visible(selector);
        if (!row) failures.push('missing ' + selector);
        else if (row.scrollWidth > row.clientWidth + 1) failures.push('overflow ' + selector);
        const boxes = visible(selector + ' > *').map((e) => e.getBoundingClientRect());
        for (const [i, box] of boxes.entries()) {
          for (const next of boxes.slice(i + 1)) {
            if (
              Math.min(box.right, next.right) - Math.max(box.left, next.left) > 1 &&
              Math.min(box.bottom, next.bottom) - Math.max(box.top, next.top) > 1
            ) {
              failures.push('overlap ' + selector);
            }
          }
        }
      }
      for (const el of visible('button, #plot, .summary span')) {
        const r = el.getBoundingClientRect();
        if (r.left < -1 || r.right > width + 1 || el.scrollWidth > el.clientWidth + 1)
          failures.push('clipped ' + (el.id || el.innerText));
        if (!el.matches('button, #plot')) continue;
        if (r.width < 24 || r.height < 24) failures.push('small target ' + el.id);
        if (r.bottom <= innerHeight || mode === 'popup') {
          const center = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
          if (!el.contains(center)) failures.push('obstructed ' + el.id);
        }
      }
      return failures;
    },
    { mode, width },
  );
  assert.deepEqual(issues, [], mode + ' ' + width + 'px ' + issues.join(', '));
}

async function exercisePlot(p) {
  const plot = p.getByRole('slider');
  const mesh = p.getByRole('button', { name: 'Surface plot' });
  const bars = p.getByRole('button', { name: 'Bar plot' });
  const series = p.locator('#series');
  const measured = p.locator('#minute');
  const message = p.locator('#noData');
  const data = await p.evaluate(() => window.fake.series);
  const update = (values) =>
    p.evaluate(async (values) => {
      window.fake.series = values;
      await refresh();
    }, values);
  const reading = async () => ({
    value: await measured.innerText(),
    caption: await p.locator('#axisCaption').innerText(),
    bin: await plot.getAttribute('aria-valuenow'),
    spoken: await plot.getAttribute('aria-valuetext'),
  });
  const checkStyle = async (asMesh) => {
    assert.equal(await mesh.getAttribute('aria-pressed'), String(asMesh));
    assert.equal(await bars.getAttribute('aria-pressed'), String(!asMesh));
    assert.equal(await series.locator('.measured').count(), Number(asMesh));
    assert.equal(await series.locator('rect').count(), 30);
    assert.doesNotMatch(await series.innerHTML(), /NaN|Infinity/);
  };
  await checkStyle(true);
  assert.equal(await measured.innerText(), String(data.reduce((n, x) => n + x, 0)));
  await bars.press('Enter');
  await checkStyle(false);
  await p.keyboard.press('Tab');
  assert(
    await plot.evaluate((el) => {
      const css = getComputedStyle(el);
      return (
        document.activeElement === el && css.outlineStyle !== 'none' && parseFloat(css.outlineWidth) >= 1
      );
    }),
    'Tab should focus the plot with a visible outline',
  );
  await p.keyboard.press('Home');
  const held = await reading();
  assert.equal(held.bin, '1');
  assert.equal(held.value, String(data[0]));
  assert.match(held.spoken, /^3 at /);
  assert.match(held.caption, /2 s$/i);
  const oldPlot = await series.innerHTML();
  // While inspecting a bin, refresh must retain the old time, count and graph.
  const changed = Array.from({ length: 30 }, (_, i) => i + 1);
  await update(changed);
  assert.deepEqual(await reading(), held);
  assert.equal(await series.innerHTML(), oldPlot);
  await p.keyboard.press('ArrowLeft');
  assert.deepEqual(await reading(), held);
  await p.keyboard.press('ArrowRight');
  assert.equal((await reading()).value, String(data[1]));
  await p.keyboard.press('End');
  assert.equal((await reading()).bin, '30');
  assert.equal((await reading()).value, String(data[29]));
  await p.keyboard.press('Escape');
  assert.equal((await reading()).value, '465');
  assert.match((await reading()).spoken, /^465 in the last minute$/);
  assert.notEqual(await series.innerHTML(), oldPlot);
  await mesh.press('Space');
  await checkStyle(true);
  await plot.press('Home');
  assert.equal((await reading()).value, '1');
  await p.keyboard.press('Shift+Tab');
  assert.equal((await reading()).value, '465', 'Leaving the plot restores the live total');
  await update(Array(30).fill(0));
  assert(await message.isVisible());
  assert.equal(await message.innerText(), 'No deliveries this minute');
  assert.equal(await measured.innerText(), '0');
  assert.equal(await series.locator('.measured').count(), 0);
  assert.equal(await series.locator('rect').count(), 30);
  // An incomplete series is unavailable. It is not evidence of zero deliveries.
  await update([1, 2]);
  assert.equal(await message.innerText(), 'No data available');
  assert.equal(await measured.innerText(), '—');
  assert.equal((await reading()).spoken, 'Unavailable');
  assert.equal(await series.locator('rect').count(), 0);
  await update(data);
  assert(await message.isHidden());
  await checkStyle(true);
}

(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(bin) ? bin : chromium.executablePath()),
  });
  try {
    for (const [mode, scheme, width, height] of [
      ['popup', 'dark', 390, 600],
      ['popup', 'light', 390, 600],
      ['page', 'light', 1050, 835],
      ['page', 'dark', 682, 750],
    ]) {
      const errs = [];
      const p = await browser.newPage({ colorScheme: scheme, viewport: { width, height } });
      if (!process.env.CI) p.setDefaultTimeout(3600);
      p.on('pageerror', (e) => errs.push(e.message));
      await p.route(/^https?:/, (route) => {
        errs.push('Unexpected external request');
        return route.abort();
      });
      await p.addInitScript(({ mode, version }) => {
        const now = Date.now();
        window.fake = {
          code: 'ready',
          state: 'private.example',
          host: 'private.example',
          ip: '203.0.113.9',
          secret: 'sensitive',
          responses: 1854,
          eligible: 1201,
          checks: 52,
          sent: 1253,
          delivered: 1253,
          acks: 677,
          dropped: 0,
          pending: 0,
          startedAt: now - 200000,
          lastAck: now - 6000,
          checkedAt: 0,
          retryAfter: 0,
          series: [3, 5, 0, 0, 2, 7, 14, 5, 8, 4, 0, 1, 0, 1, 2, 4, 6, 4, 3, 3, 9, 5, 4, 4, 7, 1, 0, 0, 0, 0],
        };
        window.copied = '';
        window.opened = 0;
        window.checked = 0;
        Object.defineProperty(navigator, 'clipboard', {
          value: {
            writeText: async (v) => {
              window.copied = v;
            },
          },
        });
        window.chrome = {
          runtime: {
            getManifest: () => ({ version }),
            openOptionsPage: async () => window.opened++,
            sendMessage: async (m) => {
              if (m.action === 'checkLink') {
                window.checked++;
                window.fake.checkedAt = Date.now();
              } else if (m.action !== 'health') throw Error();
              return JSON.parse(JSON.stringify(window.fake));
            },
          },
          tabs: { getCurrent: async () => (mode === 'page' ? { id: 12 } : undefined) },
        };
      }, { mode, version: require('../scope/BraveSource/manifest.json').version });
      await p.goto(pathToFileURL(path.resolve(__dirname, '../scope/BraveSource/status.html')).href);
      if (mode === 'popup') await p.locator('#showLink').click();
      await p.getByText('Linked to Sillage').waitFor();
      await p.evaluate(() => document.fonts.ready);
      assert.equal(await p.locator('#series rect').count(), 30);
      assert.equal(await p.locator('body.page').count(), mode === 'page' ? 1 : 0);
      await checkBounds(p, mode, width);
      if (preview) {
        const file = path.join(__dirname, 'companion-' + mode + '-' + scheme + '.png');
        if (mode === 'popup') {
          const body = p.locator('body');
          const png = await body.screenshot({ path: file });
          assert.equal(png.readUInt32BE(16), width);
          assert(Math.abs(png.readUInt32BE(20) - (await body.boundingBox()).height) <= 1);
        } else {
          await p.screenshot({ path: file, fullPage: true });
        }
      }
      await exercisePlot(p);
      await p.locator('#test').click();
      await p.getByText('Local check passed').waitFor();
      assert.equal(await p.evaluate(() => window.checked), 1);
      await p.locator('#copy').click();
      const report = await p.evaluate(() => window.copied);
      assert.doesNotMatch(report, /private|203\.0|sensitive|host|series|http/);
      assert.equal(JSON.parse(report).schema, 'macscope.companion/v1');
      assert.equal(JSON.parse(report).counters.delivered, 1253);
      if (mode === 'popup') {
        await p.locator('#expand').click();
        assert.equal(await p.evaluate(() => window.opened), 1);
      } else {
        await p.locator('#preview summary').click();
        assert.doesNotMatch(await p.locator('pre').innerText(), /private|sensitive/);
        const frozen = await p.locator('#json').textContent();
        await p.evaluate(async () => {
          window.fake.delivered += 1;
          await refresh();
        });
        await p.locator('#copy').click();
        assert.equal(await p.evaluate(() => window.copied), frozen);
        assert.equal(await p.locator('#copyLabel').innerText(), 'JSON copied');
        await p.locator('#preview summary').click();
        await p.waitForFunction(
          () => JSON.parse(document.getElementById('json').textContent).counters.delivered === 1254,
        );
        await p.locator('#preview summary').click();
        assert.notEqual(await p.locator('#json').textContent(), frozen);
      }
      await p.locator('#privacy summary').click();
      assert(await p.locator('#privacy p').first().isVisible());
      for (const code of [
        'idle',
        'connecting',
        'waiting',
        'missing',
        'denied',
        'timeout',
        'unavailable',
        'invalid',
      ]) {
        await p.evaluate(async (code) => {
          window.fake.code = code;
          window.fake.dropped = 4;
          await refresh();
        }, code);
        assert.doesNotMatch(
          await p.locator('body').innerText(),
          /private.example|sensitive|Linked to Sillage/,
        );
        assert(await p.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
      }
      assert.deepEqual(errs, []);
      await p.close();
    }
    console.log(
      'Brave popup and diagnostic page passed. Checked layout, keyboard plot inspection, live refresh, empty and unavailable series, both themes, link states, privacy and offline operation.',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
