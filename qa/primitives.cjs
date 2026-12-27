'use strict';

// The reference is usable from a checkout, without a server or the desktop bridge.
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright-core');

function luminance(rgb) {
  return rgb.match(/\d+/g).slice(0, 3).reduce((sum, value, i) => {
    const v = Number(value) / 255;
    return sum + [0.2126, 0.7152, 0.0722][i] * (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
  }, 0.05);
}

async function exercise(browser, width, colorScheme) {
  const page = await browser.newPage({
    viewport: { width, height: 850 }, offline: true, reducedMotion: 'reduce', colorScheme,
  });
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));
  page.on('request', (r) => { if (!r.url().startsWith('file:')) errors.push(r.url()); });
  await page.goto(pathToFileURL(path.resolve(__dirname, '../docs/design.html')).href);
  await page.evaluate(() => document.fonts.ready);
  assert.equal(await page.locator('html').getAttribute('data-ink'), colorScheme);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  const periods = page.locator('[data-period]');
  const active = page.locator('[data-period][aria-pressed=true]');
  assert.equal(await active.count(), 1);
  await page.keyboard.press('Tab');
  assert.ok(await page.locator('#appearance').evaluate((n) => n === document.activeElement));
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  const first = await periods.first().innerText();
  await page.keyboard.press('Tab');
  assert.equal(await active.innerText(), first);
  const pairs = await page.evaluate(() => {
    const style = (selector) => getComputedStyle(document.querySelector(selector));
    const focused = style(':focus-visible');
    const selected = style('[data-period][aria-pressed=true]');
    const primary = style('button[data-intent=primary]');
    if (focused.outlineStyle === 'none' || !selected.boxShadow.includes('inset')) throw Error('Missing state');
    return [
      [focused.outlineColor, style('body').backgroundColor, 3],
      [selected.color, selected.backgroundColor, 4.5],
      [primary.color, primary.backgroundColor, 4.5],
    ];
  });
  for (const [a, b, min] of pairs) {
    const ratio = luminance(a) / luminance(b);
    assert.ok(Math.max(ratio, 1 / ratio) >= min, [a, b, min].join(' '));
  }
  await page.locator('#preview').click();
  assert.ok(await page.locator('dialog [value=cancel]').evaluate((n) => n === document.activeElement));
  assert.match(await page.locator('#scope').innerText(), /Field Notes.*17\.0 MiB/);
  const allow = page.locator('dialog [data-intent=primary]');
  assert.ok(await allow.isDisabled());
  await page.locator('#match').check();
  assert.ok(await allow.isEnabled());
  await page.keyboard.press('Escape');
  await page.keyboard.press('Enter');
  assert.ok(await allow.isDisabled(), 'A new preview must start unconfirmed');
  await page.locator('#match').check();
  await allow.click();
  assert.equal(await page.locator('dialog[open]').count(), 0);
  await page.locator('#appearance').click();
  assert.notEqual(await page.locator('html').getAttribute('data-ink'), colorScheme);
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.MACSCOPE_CHROMIUM });
  try {
    for (const width of [320, 390, 1360])
      for (const scheme of ['light', 'dark']) await exercise(browser, width, scheme);
    console.log('Offline primitive reference passed at phone and desktop widths in both appearances.');
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
