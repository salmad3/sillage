'use strict';
// Synthetic fixture only. Use --packed to exercise the compiled page verbatim.
// Otherwise replace only cases.js inside an in-memory copy of the compiled page.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = require('../qa/node_modules/playwright-core');
const fixture = require('../qa/fixture.json');
const load = (s) => fs.readFileSync(path.join(__dirname, '..', s), 'utf8');
let html = load('scope/index.html');
const packed = process.argv.includes('--packed');
if (!packed) {
  const left = html.indexOf('// One shared investigation');
  const right = html.indexOf('// Browser activity. Only Site traffic', left);
  assert(left > 0 && right > left, 'Unable to locate the packed investigation code');
  html = html.slice(0, left) + load('web/cases.js') + '\n' + html.slice(right);
}
const detail = Object.values(fixture.cases).find((c) => c.note.kind === 'spread');
const { t, id } = detail.note;
const extension = 'abcdefghijklmnopabcdefghijklmnop';
detail.note = {
  ...detail.note,
  app: 'Microsoft Edge',
  kind: 'transport',
  title: 'Certificate errors on several hosts',
  body: 'Synthetic browser report.',
};
detail.anchor.app = detail.note.app;
detail.browser = {
  enabled: true,
  matches: [
    {
      host: 'unrelated-cdn.example',
      source: 'unrelated-shop.example',
      kind: 'site',
      first: t - 1,
      last: t - 1,
      port: 443,
      ip: '192.0.2.5',
      appeared: true,
      atEvent: true,
    },
  ],
};
const base = { port: 443, signal: 'ERR_CERT_AUTHORITY_INVALID', category: 'cert', window: 300 };
detail.transport = {
  pattern: 'cluster',
  window: 300,
  total: 3,
  truncated: false,
  rows: [
    {
      ...base,
      t: t - 1,
      host: 'assets.example',
      source: 'store.example',
      kind: 'site',
      pattern: 'cluster',
      note: id,
      noteTime: t,
    },
    { ...base, t: t - 4, host: 'navigate.example', source: '', kind: 'navigation' },
    { ...base, t: t - 7, host: 'sync.example', source: extension, kind: 'extension' },
  ],
};
const exe = path.join(
  process.env.HOME,
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(exe) ? exe : chromium.executablePath()),
  });
  try {
    const errors = [];
    const page = await browser.newPage({ viewport: { width: 880, height: 600 } });
    page.setDefaultTimeout(3500);
    page.on('pageerror', (e) => errors.push(e.message));
    await page.route(/^https?:/, (r) => {
      errors.push('External request blocked');
      return r.abort();
    });
    await page.evaluate(
      ({ f, d }) => {
        window.syntheticDetail = d;
        window.webkit = {
          messageHandlers: {
            bridge: {
              postMessage(m) {
                if (m.action === 'transportReport') window.reportBrowser = m.browser;
                const data =
                  m.action === 'eventDetail'
                    ? window.syntheticDetail
                    : m.action === 'icons'
                      ? {}
                      : m.action === 'rules'
                        ? f.rules
                        : f.snapshot;
                setTimeout(() => window.receive({ id: m.id, ok: true, data: structuredClone(data) }), 5);
              },
            },
          },
        };
      },
      { f: fixture, d: detail },
    );
    await page.setContent(html);
    await page.waitForSelector('#chart svg');
    const openSources = async () => {
      await page.evaluate(() => detachedCase(window.syntheticDetail.note));
      await page.waitForSelector('#caseDialog .cfFinding');
      await page.click('#caseDialog [data-act="caseTab"][data-val="origins"]');
    };
    await openSources();
    const items = page.locator('#caseDialog .cfOrigin');
    const panel = page.locator('#caseDetached');
    const rows = await items.allInnerTexts();
    assert.equal(rows.length, 3, JSON.stringify(rows));
    const byHost = (host) => rows.find((row) => row.includes(host)) || '';
    assert.match(byHost('assets.example'), /store\.example/);
    assert.match(byHost('navigate.example'), /navigation/i);
    assert.match(byHost('sync.example'), new RegExp(extension));
    assert.doesNotMatch(await panel.innerText(), /unrelated-|192\.0\.2\.5/);
    assert(await panel.evaluate((x) => x.scrollWidth <= x.clientWidth + 1), 'Overflow in narrow view');
    await panel.locator('[data-act="transportOpen"]').click();
    assert.equal(await page.evaluate(() => window.reportBrowser), 'Microsoft Edge');
    await page.evaluate(() => {
      closeTransport();
      closeCase();
      window.syntheticDetail.transport = { rows: [], total: 0, window: 0 };
    });
    await openSources();
    assert.equal(await items.count(), 0);
    assert.doesNotMatch(await panel.innerText(), /unrelated-|192\.0\.2\.5/);
    // A normal network event should continue using ordinary response matches.
    await page.evaluate(() => {
      closeCase();
      window.syntheticDetail.note.kind = 'spread';
    });
    await openSources();
    assert.equal(await items.count(), 1);
    assert.match(await panel.innerText(), /unrelated-shop\.example/);
    assert.deepEqual(errors, []);
    console.log(
      'Passed ' +
        (packed ? 'packed' : 'source') +
        ' transport source isolation, site, navigation, extension ID, empty evidence, regular event and layout.',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
