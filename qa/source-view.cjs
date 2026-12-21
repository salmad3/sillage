'use strict';
// Exercise the browser-specific views with a synthetic report, including
// reported, ambiguous and missing sources. Never read the live database.
const assert = require('node:assert/strict'),
  path = require('node:path'),
  fs = require('node:fs');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright-core');
const fixture = require('./fixture.json');
const cases = fixture.cases;
const group = fixture.triage.groups[0];
const spread = group.notes.find((n) => n.kind === 'spread');
const extra = group.notes.find((n) => n.kind === 'burst');
const ram = Object.values(cases).find((r) => r.note.kind === 'ram');
const d = cases[spread.id],
  name = 'Brave Browser';
group.notes = [{ ...extra, kind: 'ram', t: spread.t - 90, title: 'High resident memory', app: name }, spread];
group.first = group.notes[0].t;
cases[extra.id] = {
  ...ram,
  note: group.notes[0],
  anchor: { note: extra.id, app: name, t: group.notes[0].t },
};
group.app = spread.app = d.note.app = d.anchor.app = name;
group.kinds = ['ram', 'spread'];
group.level = 'review';
fixture.triage.counts.urgent--;
fixture.triage.counts.review++;
fixture.snapshot.triage = fixture.triage;
d.related = [];
d.assessment = {
  level: 'review',
  title: 'Check the destinations',
  reason: 'An address count alone cannot establish what was sent. One site can use many servers.',
  action:
    'Check the newly observed networks and the largest uploads. Look closer if this happened while idle.',
};
d.processes[0].name = 'Browser network helper';
const ip = d.peers[0].remote;
const match = {
  source: 'checkout.example',
  host: 'assets.example',
  kind: 'site',
  ip,
  port: 443,
  first: spread.t - 1,
  last: spread.t - 1,
  atEvent: true,
  appeared: true,
};
d.browser = {
  enabled: true,
  matches: [
    match,
    { ...match, host: 'static.example', source: 'articles.example', appeared: false },
    {
      ...match,
      host: 'sync.example',
      source: 'abcdefghiabcdefghiabcdefghiabcde',
      kind: 'extension',
      appeared: false,
      atEvent: false,
      last: spread.t - 12,
    },
    {
      ...match,
      source: '',
      kind: 'unknown',
      host: 'storage.example',
      atEvent: false,
      appeared: false,
      last: spread.t - 24,
    },
  ],
};
const fallback =
  process.env.HOME +
  '/Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell';
const exe = process.env.MACSCOPE_CHROMIUM || (fs.existsSync(fallback) ? fallback : chromium.executablePath());
(async () => {
  const browser = await chromium.launch({ headless: true, executablePath: exe });
  try {
    const p = await browser.newPage({ viewport: { width: 1340, height: 875 }, colorScheme: 'dark' });
    const fail = [];
    p.setDefaultTimeout(4000);
    p.on('pageerror', (e) => fail.push(e.message));
    await p.route(/^https?:/, (r) => {
      fail.push('External request');
      return r.abort();
    });
    await p.addInitScript((f) => {
      window.mock = f;
      window.webkit = {
        messageHandlers: {
          bridge: {
            postMessage(m) {
              let data = f.snapshot;
              if (m.action === 'triage') data = f.triage;
              if (m.action === 'eventDetail') data = f.cases[m.note];
              if (m.action === 'investigate') data = f.investigate;
              if (m.action === 'icons') data = {};
              if (m.action === 'rules') data = f.rules;
              if (m.action === 'identity')
                data = { signature: 'valid', developer: 'Sample signer', identifier: 'example.synthetic' };
              if (m.action === 'braveLink') data = { enabled: m.enabled, listening: m.enabled, last: 0 };
              if (m.action === 'showBrave') data = true;
              if (m.action === 'copy') window.copied = m.text;
              setTimeout(
                () => window.receive({ id: m.id, ok: true, data: structuredClone(data) }),
                m.action === 'eventDetail' && data?.note?.kind === 'ram' ? 200 : 10,
              );
            },
          },
        },
      };
    }, fixture);
    await p.goto(pathToFileURL(path.resolve(__dirname, '../scope/index.html')).href);
    const click = async (key, val) =>
      p
        .locator('[data-act="' + key + '"]' + (val != null ? '[data-val="' + val + '"]' : ''))
        .first()
        .click();
    const check = async () =>
      assert(
        await p.evaluate(() =>
          ['rvDetail', 'caseInline', 'braveSetup'].every((id) => {
            const x = document.getElementById(id);
            return !x || x.scrollWidth <= x.clientWidth + 1;
          }),
        ),
      );
    await p.waitForSelector('#chart svg');
    await click('nav', 'signals');
    await p.waitForSelector('.cfFinding');
    assert.match(await p.innerText('.cfFacts'), /checkout.example/);
    assert.doesNotMatch(await p.innerText('.cfFacts'), /articles.example/);
    await click('casePick', extra.id);
    await click('casePick', spread.id);
    await p.waitForTimeout(250);
    assert.match(await p.innerText('.cfFacts'), /checkout.example/);
    await click('caseVerify');
    await p.waitForSelector('.cfIdentity strong');
    assert.match(await p.innerText('.cfIdentity'), /Sample signer/);
    await click('caseTab', 'origins');
    assert.equal(await p.locator('.cfOrigin').count(), 4);
    assert.match(await p.innerText('#caseInline'), /Reported extension ID/);
    assert.match(await p.innerText('#caseInline'), /Unknown initiator/);
    await p.mouse.move(0, 0);
    await p.evaluate(() => {
      el('status').textContent = 'Synthetic sample';
      el('rvDetail').scrollTop = 0;
    });
    await p.screenshot({ path: path.join(__dirname, 'sources.png') });
    await p.setViewportSize({ width: 880, height: 600 });
    for (const key of ['origins', 'nets', 'processes', 'brief']) {
      await click('caseTab', key);
      await check();
    }
    await p.evaluate((id) => {
      window.mock.cases[id].browser = { enabled: false, matches: [] };
    }, spread.id);
    await click('caseReload');
    await p.waitForSelector('.cfFinding');
    await click('caseTab', 'origins');
    assert.match(await p.innerText('#caseInline'), /Source unknown/);
    await click('caseSetup');
    await click('caseToggle', 'on');
    await p.waitForSelector('.cfSetup');
    assert.match(await p.innerText('.cfSetup'), /same folder in each browser/);
    const addresses = [
      'chrome://extensions',
      'brave://extensions',
      'edge://extensions',
      'vivaldi://extensions',
    ];
    assert.deepEqual(
      await p.locator('#extensionPage option').evaluateAll((options) => options.map((o) => o.value)),
      addresses,
    );
    for (const address of addresses) {
      await p.selectOption('#extensionPage', address);
      await click('caseBraveURL');
      assert.equal(await p.evaluate(() => window.copied), address);
      await check();
    }
    await click('caseToggle', 'off');
    await p.waitForSelector('.cfSetup', { state: 'hidden' });
    assert.deepEqual(fail, []);
    console.log(
      'Synthetic request sources, browser setup addresses, signature control, rapid switching and narrow layouts passed',
    );
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
