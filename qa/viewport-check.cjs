'use strict';
// node qa/viewport-check.cjs after generating qa/fixture.json. The bundled page
// runs in a fresh offline context for each size and never receives a real bridge.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright-core');
const fixture = require('./fixture.json');
const dashboard = fs.readFileSync(path.resolve(__dirname, '../scope/index.html'), 'utf8');
const sizes = [
  [880, 600],
  [1120, 700],
  [1340, 875],
  [1728, 1024],
];
const schemes = ['light', 'dark'];
const cachedShell = path.join(
  process.env.HOME,
  'Library/Caches/ms-playwright/chromium_headless_shell-1243/chrome-headless-shell-mac-arm64/chrome-headless-shell',
);
const executablePath =
  process.env.MACSCOPE_CHROMIUM || (fs.existsSync(cachedShell) ? cachedShell : chromium.executablePath());

// Only answer the read operations needed for these two views. No file access,
// clipboard, native menu, app controls, history database or real browser profile.
function mock(f) {
  f.snapshot.appearance = 'system';
  window.viewportErrors = [];
  window.webkit = {
    messageHandlers: {
      bridge: {
        postMessage(m) {
          let data;
          switch (m.action) {
            case 'snapshot':
              data = { ...f.snapshot, span: m.span };
              break;
            case 'icons':
              data = {};
              break;
            case 'triage':
              data = f.triage;
              break;
            case 'eventDetail':
              data = f.cases[m.note];
              break;
            case 'rules':
              data = f.rules;
              break;
            case 'investigate':
              data = f.investigate;
              break;
            default:
              window.viewportErrors.push('unexpected bridge request ' + m.action);
          }
          queueMicrotask(() =>
            window.receive({
              id: m.id,
              ok: data !== undefined,
              data: structuredClone(data),
              error: 'No synthetic result',
            }),
          );
        },
      },
    },
  };
}

// Reject clipped controls or two panes occupying the same region. Deliberately
// scrollable tables, lists, inspectors and evidence panels may be taller than
// their viewport. Column resizing and ellipsized cells may extend horizontally.
function measure({ review, scheme }) {
  const failures = [];
  const all = (sel) =>
    [...document.querySelectorAll(sel)].filter((e) => {
      const b = e.getBoundingClientRect();
      return b.width > 0 && b.height > 0 && getComputedStyle(e).visibility !== 'hidden';
    });
  const describe = (e) =>
    e.id || (e.dataset.act && [e.dataset.act, e.dataset.val].join('/')) || e.className || e.localName;
  const rect = (e) => e.getBoundingClientRect();
  const check = (ok, msg) => {
    if (!ok) failures.push(msg);
  };
  const inside = (e) => {
    const b = rect(e);
    check(
      b.left >= -1 && b.right <= innerWidth + 1 && b.top >= -1 && b.bottom <= innerHeight + 1,
      describe(e) + ' outside window',
    );
  };
  const requireBox = (selector, width = 1, height = 1) => {
    const [e] = all(selector);
    if (!e) return failures.push('missing ' + selector);
    inside(e);
    const b = rect(e);
    check(
      b.width >= width && b.height >= height,
      selector + ' unusably small (' + Math.round(b.width) + ' x ' + Math.round(b.height) + ')',
    );
  };
  const fit = (selector) => {
    for (const e of all(selector)) {
      const excess = e.scrollWidth - e.clientWidth;
      check(excess <= 1, describe(e) + ' horizontal overflow ' + excess + 'px');
    }
  };
  const separate = (selector) => {
    const elements = all(selector);
    for (const [i, a] of elements.entries()) {
      const p = rect(a);
      for (const b of elements.slice(i + 1)) {
        const q = rect(b);
        const dx = Math.min(p.right, q.right) - Math.max(p.left, q.left);
        const dy = Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top);
        check(
          dx <= 1 || dy <= 1,
          describe(a) + ' overlaps ' + describe(b) + ' by ' + Math.round(dx) + ' x ' + Math.round(dy),
        );
      }
    }
  };
  const controls = (selector) => {
    separate(selector);
    for (const e of all(selector)) {
      inside(e);
      const b = rect(e);
      const hit = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
      if (!e.disabled) check(hit && e.contains(hit), describe(e) + ' obstructed');
      const named =
        e.getAttribute('aria-label') || e.innerText.trim() || e.getAttribute('aria-labelledby') || e.title;
      check(named, describe(e) + ' has no accessible label');
    }
  };

  check(document.documentElement.dataset.ink === scheme, 'theme did not apply');
  check(document.documentElement.scrollHeight <= innerHeight + 1, 'document vertical overflow');
  requireBox('.topnav');
  requireBox('#scroll');
  requireBox('#pages [data-val="overview"]');
  requireBox('#pages [data-val="signals"]');
  requireBox('#siteTraffic', innerWidth > 1040 ? 80 : 40, 28); // Only an icon in small windows
  requireBox('#toggle');
  requireBox('#freeze');
  fit('html,body,main,.topnav,#pages,.utilities,#scroll,#controls,.filters');
  separate('aside, main');
  separate('.topnav .brand,#pages,.topnav .utilities');
  controls('.topnav button,.utilities #status');
  const current = review ? 'signals' : 'overview';
  check(
    all('#pages [data-val="' + current + '"]:is(.sel,[aria-current=page])').length === 1,
    'active page not indicated',
  );

  if (!review) {
    requireBox('#sharedPlot', 200, 65);
    requireBox('#content', 240, 82);
    requireBox('#inspector', 180, 100);
    requireBox('#inspector .selectedName');
    requireBox('#content tbody tr');
    requireBox('#deskFoot');
    requireBox('#controls [data-act=deskTab][aria-pressed=true]');
    fit(
      '#tape,.trackTools,#chart,#trackLabels,#values,.deskTabs,#deskFoot,' +
        '#inspector,.selectedName,.quickActions,.linkedTabs,.mixSelect',
    );
    separate('#tape,#timeSash,#sash,#inspector,#controls,#content,#deskFoot');
    separate('#trackLabels,#sharedPlot,#values');
    separate('.trackTools > *');
    controls('.trackTools button,#trackLabels button');
    controls('.deskTabs button,.selectedName button,.quickActions button,#deskFoot button');
    check(all('#content thead th').length >= 2, 'no visible table header');
    check(
      all('#chart[tabindex],#sash[tabindex],#timeSash[tabindex]').length === 3,
      'missing keyboard chart or resize control',
    );
  } else {
    check(!all('#deskFoot').length, 'monitor footer visible in Review');
    requireBox('.rvListItems', 120, 90);
    requireBox('#rvDetail', 250, 120);
    requireBox('#rvDetail h1');
    requireBox('.rvBar [data-act=transportOpen]');
    requireBox('[data-act=ackGroup]');
    requireBox('.cfFinding h2');
    requireBox('.rvListItems [data-act=reviewSelect][aria-pressed=true]');
    fit('#content,.rv,.rvBar,.rvListItems,.rvFoot,#rvDetail,.rvHeader,.cfBar,.cfFinding,#caseInline');
    separate('#controls,#content');
    separate('.rvBar,.rvSplit,.rvFoot');
    separate('.rvList,#rvDetail');
    separate('.rvLevels,.rvUtils');
    separate('.rvHeader > *');
    separate('.rvFoot > *');
    controls('.filters button,.filters input,.filters select,.rvBar button,.rvHeader button,.cfBar button');
    check(all('.rvListItems [data-act=reviewSelect]').length >= 2, 'no second review group');
  }
  return failures;
}

async function run(browser, width, height, scheme) {
  const page = await browser.newPage({
    viewport: { width, height },
    colorScheme: scheme,
    reducedMotion: 'reduce',
    offline: true,
    serviceWorkers: 'block',
  });
  const issues = [];
  page.setDefaultTimeout(4000);
  page.on('pageerror', (e) => issues.push(e.message));
  await page.route('**/*', (r) => {
    issues.push('unexpected external asset');
    return r.abort();
  });
  const view = async (review) => {
    const name = review ? 'Review' : 'Monitor';
    await page.evaluate(async () => {
      await document.fonts.ready;
      await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    });
    const problems = await page.evaluate(measure, { review, scheme });
    issues.push(...problems.map((s) => name + ' ' + s));
    if (process.argv.includes('--screenshots')) {
      const file = ['synthetic', name, width, scheme].join('-') + '.png';
      await page.screenshot({ path: path.join(__dirname, file) });
    }
  };
  try {
    await page.evaluate(mock, fixture);
    await page.setContent(dashboard);
    await page.waitForSelector('#chart svg');
    await view(false);
    const current = page.locator('#content tbody tr[aria-current=true]');
    assert.equal(await current.count(), 1);
    assert.equal(await current.getAttribute('data-val'), '0');
    await page.locator('#chart').press('ArrowLeft');
    await page.waitForSelector('#stamp');
    await page.keyboard.press('Escape');
    await page.locator('#content tbody tr').first().press('ArrowDown');
    await page.waitForSelector('#content tbody tr:nth-child(2).chosen');
    assert.equal(await current.count(), 1);
    assert.equal(await current.getAttribute('data-val'), '1');
    await page.evaluate(() => refresh());
    assert.equal(await current.count(), 1);
    assert.equal(await current.getAttribute('data-val'), '1');
    const review = page.locator('#pages [data-val=signals]');
    await review.press('Enter');
    await page.waitForSelector('.cfFinding');
    assert.ok(await review.evaluate((b) => b === document.activeElement), 'Review lost keyboard focus');
    await view(true);
    await page.click('#caseInline [data-val=nets]');
    await page.waitForSelector('#caseInline .cfNet');
    await page.click('#caseInline [data-val=brief]');
    await page.waitForSelector('#caseInline .cfFinding');
    await page.locator('.rvListItems [data-act=reviewSelect]').first().press('ArrowDown');
    await page.waitForFunction(
      (name) => document.querySelector('#rvDetail h1')?.textContent === name,
      fixture.triage.groups[1].app,
    );
    await page.click('#pages [data-val=overview]');
    await page.waitForSelector('#chart svg');
    issues.push(...(await page.evaluate(() => window.viewportErrors)));
  } catch (e) {
    issues.push(e.message.slice(0, 300));
  } finally {
    await page.close();
  }
  return issues.map((problem) => width + 'x' + height + ' ' + scheme + ' ' + problem);
}

(async () => {
  const browser = await chromium.launch({ headless: true, executablePath });
  try {
    const failures = [];
    for (const [width, height] of sizes) {
      const results = await Promise.all(schemes.map((scheme) => run(browser, width, height, scheme)));
      failures.push(...results.flat());
    }
    assert.equal(failures.length, 0, failures.join('\n'));
    console.log('Monitor and Review passed 4 viewport sizes in both themes, with keyboard checks.');
  } finally {
    await browser.close();
  }
})().catch((e) => {
  console.error(e.message);
  process.exitCode = 1;
});
