'use strict';
// All hosts in this fixture are illustrative. Never load a user's Brave profile.
const assert = require('node:assert/strict'),
  path = require('node:path'),
  fs = require('node:fs');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright-core');
const bin = path.join(
  process.env.HOME,
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
const snap = process.argv.includes('--preview');
const figures = process.argv.includes('--figures');
const root = path.resolve(__dirname, '..');
const { execFileSync } = require('node:child_process');
const fixture = JSON.parse(
  execFileSync(process.env.PYTHON || '/usr/bin/python3', ['-IBS', path.join(__dirname, 'site-fixture.py'), root], {
    encoding: 'utf8',
  }),
);
assert.equal(fixture.series.length, 30);
assert.equal(fixture.series.reduce((a, b) => a + b), fixture.rx + fixture.tx);
for (const row of fixture.rows) assert.match(row.host, /\.example$/);
if (figures) fs.mkdirSync(path.join(root, 'figures'), { recursive: true });

(async () => {
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.MACSCOPE_CHROMIUM || (fs.existsSync(bin) ? bin : chromium.executablePath()),
  });
  try {
    for (const colorScheme of ['light', 'dark']) {
      const p = await browser.newPage({
        colorScheme,
        viewport: { width: 390, height: 600 },
        locale: 'en-US',
        timezoneId: 'UTC',
        deviceScaleFactor: figures ? 2 : 1,
        reducedMotion: 'reduce',
        offline: true,
        serviceWorkers: 'block',
      });
      await p.clock.setFixedTime(new Date(fixture.end * 1000));
      const errs = [];
      p.on('pageerror', (e) => errs.push(e.message));
      p.setDefaultTimeout(2500);
      await p.addInitScript(({ site, version }) => {
        window.input = { site, code: 'ready', host: site.host };
        window.original = structuredClone(window.input);
        window.health = {
          code: 'ready',
          responses: 97,
          eligible: 82,
          delivered: 82,
          pending: 0,
          dropped: 0,
          acks: 17,
          checks: 2,
          sent: 82,
          startedAt: Date.now() - 85000,
          lastAck: Date.now() - 4000,
          checkedAt: 0,
          retryAfter: 0,
          series: Array(30).fill(1),
        };
        window.chrome = {
          runtime: {
            getManifest: () => ({ version }),
            sendMessage: async (m) => {
              if (Object.keys(m).length !== 1) throw Error('Unexpected disclosure');
              return structuredClone(m.action === 'site' ? window.input : window.health);
            },
          },
          tabs: { getCurrent: async () => undefined },
        };
      }, { site: fixture, version: require('../scope/BraveSource/manifest.json').version });
      await p.goto(pathToFileURL(path.resolve(__dirname, '../scope/BraveSource/status.html')).href);
      await p.locator('#siteRows .ledger').first().waitFor();
      await p.evaluate(() => document.fonts.ready);
      const get = (id) => p.locator('#' + id);
      const shot = async (name) => {
        if (figures && ['popup', 'detail', 'seen'].includes(name)) {
          const text = await p.locator('body').innerText();
          assert.doesNotMatch(text, /\/Users\/|\/home\/|@|https?:\/\//);
          assert.deepEqual(errs, []);
          await p.mouse.move(0, 0);
          // End the detail excerpt after the last complete evidence row.
          const clip = await p.locator('body').boundingBox();
          if (name === 'detail') {
            const row = await p.locator('.detailStat').filter({ hasText: 'Connection checks' }).boundingBox();
            clip.height = Math.min(clip.height, Math.ceil(row.y + row.height - clip.y + 4));
          }
          await p.screenshot({
            clip,
            path: path.join(root, 'figures', name + '-' + colorScheme + '.png'),
            animations: 'disabled',
            scale: 'device',
          });
        }
        if (snap)
          await p
            .locator('body')
            .screenshot({ path: path.join(__dirname, 'site-' + name + '-' + colorScheme + '.png') });
        assert(
          await p.evaluate(
            () => document.documentElement.scrollWidth <= 390 && document.body.scrollHeight <= 600,
          ),
        );
      };
      await shot('popup');
      assert.equal(await get('destCount').textContent(), '7');
      assert.equal(await get('riskCount').textContent(), '1');
      assert.match(await get('amount').innerText(), /11.8/);
      const tab = get('sitePlot');
      await tab.press('Home');
      assert.match(await get('amountLabel').innerText(), /10 S/i);
      await tab.press('Escape');
      assert.match(await get('amountLabel').innerText(), /5 MIN/i);
      await get('riskTab').click();
      assert.equal(await p.locator('#siteRows .ledger').count(), 1);
      await p.locator('#siteRows .ledger').first().click();
      await shot('detail');
      assert.match(await get('detailBody').innerText(), /Redirect toward HTTP/);
      await p.keyboard.press('Escape');
      assert.equal(await p.evaluate(() => document.activeElement.dataset.host), 'events.example');
      await get('destTab').click();
      await p.getByText('Matches', { exact: true }).click();
      await p.keyboard.press('/');
      await get('findField').fill('objects');
      assert.equal(await p.locator('#siteRows .ledger').count(), 1);
      await p.locator('#siteRows .ledger').click();
      assert.match(await get('detailBody').innerText(), /ambiguous/);
      await get('returnSite').click();
      await get('stopFind').click();
      await get('explainSite').click();
      assert.match(await get('detailBody').innerText(), /across tabs/);
      await get('returnSite').click();
      await p.evaluate(async () => {
        window.input.site.rows[0].host = 'x'.repeat(60) + '.example';
        window.input.host = window.input.site.host = 'a'.repeat(60) + '.example';
        await readSite();
      });
      await shot('long');
      await p.evaluate(async () => {
        window.input = { code: 'restricted', site: null, host: '' };
        await readSite();
      });
      assert.match(await get('siteState').innerText(), /No public site/);
      assert.equal(await p.locator('#siteRows .ledger').count(), 0);
      await p.evaluate(async () => {
        window.input = structuredClone(window.original);
        window.input.site.series[0]++;
        await readSite();
      });
      assert.match(await get('siteState').innerText(), /Could not read/);
      await p.evaluate(async () => {
        window.input = structuredClone(window.original);
        window.input.site.enabled = false;
        await readSite();
      });
      assert.match(await get('siteState').innerText(), /recording is off/);
      await p.evaluate(async () => {
        window.input = structuredClone(window.original);
        Object.assign(window.input.site, {
          rx: 0,
          tx: 0,
          first: 0,
          last: 0,
          navigations: 0,
          rows: [],
          matches: 0,
          connections: 0,
          sharedConnections: 0,
          signals: 0,
          flags: 0,
          total: 0,
          series: Array(30).fill(0),
        });
        await readSite();
      });
      await shot('quiet');
      assert.match(await get('siteRows').innerText(), /No observations/);
      await p.evaluate(async () => {
        const s = window.input.site;
        s.total = 1;
        s.rows = [
          {
            browserOnly: true,
            host: 'quick.example',
            first: s.end - 3,
            last: s.end - 1,
            observations: 3,
            rx: 0,
            tx: 0,
            connections: 0,
            sharedConnections: 0,
            matches: 0,
            navigations: 0,
            flags: 0,
            signals: 0,
            ips: [],
            ports: [443],
            events: [],
            truncated: false,
          },
        ];
        await readSite();
      });
      assert.equal(await p.locator('#siteRows .hits').innerText(), 'Seen');
      assert.equal(await get('amount').innerText(), '—');
      await p.locator('#siteRows .ledger').click();
      assert.match(await get('detailBody').innerText(), /Seen in this tab/);
      await shot('seen');
      await get('returnSite').click();
      await get('showLink').click();
      assert.doesNotMatch(await get('json').textContent(), /studio|example|203\.0/);
      await get('showLink').click();
      assert.deepEqual(errs, []);
      await p.close();
    }
    console.log(
      'Both site popup themes passed. Verified traffic surface, filter, sorting, flags, inspector, keyboard, clear on failure and JSON isolation.',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
