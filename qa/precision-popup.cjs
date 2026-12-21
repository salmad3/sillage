'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright-core');

async function main() {
  const root = path.resolve(__dirname, '..');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'precision-view-'));
  let browser;
  try {
    const python = process.env.PYTHON || '/usr/bin/python3';
    const ext = execFileSync(python, ['-IB', path.join(root, 'scripts/precision.py'), tmp], {
      encoding: 'utf8',
    }).trim();
    const fixture = JSON.parse(execFileSync(python, ['-IBS', path.join(__dirname, 'site-fixture.py'), root]));
    const cached = path.join(
      os.homedir(),
      'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
    );
    browser = await chromium.launch({
      headless: true,
      executablePath:
        process.env.MACSCOPE_CHROMIUM || (fs.existsSync(cached) ? cached : chromium.executablePath()),
    });
    for (const colorScheme of ['light', 'dark']) {
      const p = await browser.newPage({
        colorScheme,
        viewport: { width: 390, height: 600 },
        offline: true,
        serviceWorkers: 'block',
      });
      p.setDefaultTimeout(3600);
      const errors = [];
      p.on('pageerror', (error) => errors.push(error.message));
      await p.clock.setFixedTime(new Date(fixture.end * 1000));
      await p.addInitScript(({ site, version }) => {
        let active = false;
        const rows = [
          { host: 'media.example', rx: 725519, requests: 2 },
          { host: 'fonts.example', rx: 216385, requests: 2 },
          { host: 'preview.example', rx: 80714, requests: 2 },
          { host: 'api.example', rx: 3548, requests: 2 },
          { host: 'identity.example', rx: 1376, requests: 1 },
          { host: 'accounts.example', rx: 741, requests: 2 },
          { host: 'static.example', rx: 1, requests: 1 },
        ];
        window.chrome = {
          tabs: { getCurrent: async () => undefined },
          runtime: {
            getManifest: () => ({ version }),
            sendMessage: async (m) => {
              if (m.action === 'site') return { site, code: 'ready', host: site.host };
              if (m.action === 'health')
                return {
                  code: 'ready',
                  startedAt: Date.now() - 67000,
                  series: Array(30).fill(0),
                  lastAck: Date.now(),
                };
              if (m.action === 'measureStart') {
                if (m.ticket !== 'confirm') throw Error('Consent missing');
                active = true;
              }
              if (m.action === 'measureStop') active = false;
              if (!active) return { active, site: site.host, ticket: 'confirm' };
              return {
                active,
                site: site.host,
                tab: 'ab61278c'.repeat(3),
                profile: 'aee712ca'.repeat(3),
                start: site.end - 29,
                rx: rows.reduce((sum, row) => sum + row.rx, 0),
                requests: rows.reduce((sum, row) => sum + row.requests, 0),
                skipped: 2,
                rows,
              };
            },
          },
        };
      }, { site: fixture, version: require(path.join(ext, 'manifest.json')).version });
      await p.goto(pathToFileURL(path.join(ext, 'status.html')).href);
      const shot = async (view) => {
        const overflow = await p.evaluate(() => [document.body.scrollWidth, document.body.scrollHeight]);
        assert.ok(overflow[0] <= 390 && overflow[1] <= 600, view + ' overflow ' + overflow);
        if (process.argv.includes('--preview'))
          await p.screenshot({
            path: path.join(__dirname, 'precision-' + view + '-' + colorScheme + '.png'),
          });
      };
      await p.locator('#siteRows .ledger').first().waitFor();
      await p.evaluate(() => document.fonts.ready);
      const fifthRow = p.locator('#siteRows .ledger').nth(4);
      assert.ok(await fifthRow.evaluate((e) =>
        e.getBoundingClientRect().bottom <= e.parentElement.getBoundingClientRect().bottom + 1,
      ), 'Precision clipped the fifth destination');
      await shot('site');
      const thisTab = p.getByRole('button', { name: 'This tab', exact: true });
      const backToSite = p.getByRole('button', { name: 'Site', exact: true });
      await thisTab.click();
      await p.locator('#meterIntro').waitFor();
      await shot('start');
      await p.getByRole('button', { name: 'Start measuring' }).click();
      await p.locator('#meterBytes').waitFor();
      assert.equal(await p.locator('#meterCount').innerText(), '12');
      const destinations = p.locator('#meterList > div');
      assert.equal(await destinations.last().getAttribute('title'), 'static.example · 1 response · 1 byte');
      assert.equal(
        await destinations.nth(5).getAttribute('title'),
        'accounts.example · 2 responses · 741 bytes',
      );
      assert.match(await destinations.nth(4).getAttribute('title'), / · 1 response · .+ bytes$/);
      assert.match(await p.locator('#meterIDs').innerText(), /Profile AEE712CA\s*Tab AB61278C/);
      await shot('running');
      await backToSite.click();
      await p.locator('#siteRows .ledger').first().waitFor();
      assert.ok(await p.locator('#meter').isHidden());
      await thisTab.click();
      await p.getByRole('button', { name: 'Stop measuring' }).waitFor();
      await p.locator('#showLink').click();
      assert.ok(await p.locator('#meter').isHidden());
      assert.ok(await p.locator('#diagnostics').isVisible());
      assert.doesNotMatch(await p.locator('body').innerText(), /AB61278C|AEE712CA|media.example/);
      await thisTab.click();
      await p.getByRole('button', { name: 'Stop measuring' }).click();
      await p.locator('#meterIntro').waitFor();
      assert.equal(await p.locator('#meterIDs').textContent(), '');
      await backToSite.click();
      await p.locator('#siteRows .ledger').first().waitFor();
      assert.deepEqual(errors, []);
      await p.close();
    }
    console.log(
      'Precision popup passed consent, live totals, profile labels, diagnostic isolation, reset and both themes.',
    );
  } finally {
    await browser?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
