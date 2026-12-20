'use strict';

// UI and export consume an explicit status schema. A new field in a worker
// reply cannot silently add identifying data to the clipboard or page.
const el = (id) => document.getElementById(id);
const version = chrome.runtime.getManifest().version;
const number = new Intl.NumberFormat();
const localTime = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});
const modes = {
  waiting: ['Waiting for activity', 'Browse a public site or check the link.'],
  idle: ['Ready to reconnect', 'The next eligible request starts the helper.'],
  connecting: ['Checking link…', 'Contacting the local helper.'],
  ready: ['Linked to Sillage', 'The local helper is ready.'],
  missing: ['Setup needed', 'In Sillage, open Settings → Request sources → Set up again.'],
  denied: ['Link blocked', 'Check site access for Site Inspector and the local helper registration.'],
  timeout: ['Helper timed out', 'Resume monitoring in Sillage and check the link again.'],
  unavailable: ['Link unavailable', 'Open Sillage and resume monitoring.'],
  worker_unavailable: [
    'Site Inspector unavailable',
    'Reload Site Inspector on Brave’s Extensions page and reopen this panel.',
  ],
};
const counts = ['responses', 'eligible', 'checks', 'sent', 'acks', 'delivered', 'pending', 'dropped'];
const times = ['startedAt', 'lastAck', 'checkedAt', 'retryAfter'];
const iso = (v) => (v ? new Date(v).toISOString() : null);
let serial = 0,
  checking = false,
  active = null,
  noticeTimer;

function notice(message, tone = 'ok') {
  clearTimeout(noticeTimer);
  el('foot').dataset.active = tone;
  el('foot').textContent = message;
  noticeTimer = setTimeout(() => {
    noticeTimer = undefined;
    el('foot').dataset.active = 'false';
    el('foot').textContent = counterNote();
  }, 3600);
}
function counterNote() {
  if (el('loss').dataset.loss === 'true') return 'Some records were skipped or unconfirmed.';
  return 'Counts reset when the worker restarts.';
}
function sanitize(reply) {
  if (!reply || !Object.hasOwn(modes, reply.code) || typeof reply.code !== 'string') throw Error();
  const s = { code: reply.code };
  for (const k of [...counts, ...times]) {
    if (!Number.isSafeInteger(reply[k]) || reply[k] < 0 || (times.includes(k) && reply[k] > 8640000000000000))
      throw Error();
    s[k] = reply[k];
  }
  s.series =
    Array.isArray(reply.series) &&
    reply.series.length === 30 &&
    reply.series.every((n) => Number.isSafeInteger(n) && n >= 0)
      ? reply.series
      : [];
  return s;
}
function statusSnapshot(s) {
  return JSON.stringify(
    {
      schema: 'macscope.companion/v1',
      version,
      sampledAt: iso(Date.now()),
      code: s.code,
      counters: Object.fromEntries(counts.map((k) => [k, s[k] ?? null])),
      times: Object.fromEntries(times.map((k) => [k, iso(s[k])])),
    },
    null,
    2,
  );
}
// Hold a fixed thirty-bin view while reading it, then return to the latest
// sample on blur, Escape or pointer exit. No browsing data enters the graph.
let latestPlot = null,
  heldPlot = null,
  cursor = -1,
  style = 'mesh';
const axis = el('plot');
const svgNS = 'http://www.w3.org/2000/svg';
function plotNode(tag, attributes, text) {
  const n = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attributes)) n.setAttribute(k, String(v));
  if (text !== undefined) n.textContent = text;
  return n;
}
function plotLine(xs, ys) {
  // Monotone cubic. Keep all extrema on real bin boundaries.
  const slope = ys.slice(1).map((y, i) => (y - ys[i]) / (xs[i + 1] - xs[i]));
  const d = ys.map((_, i) =>
    i === 0
      ? slope[0]
      : i === ys.length - 1
        ? slope[i - 1]
        : slope[i - 1] * slope[i] <= 0
          ? 0
          : (2 * slope[i - 1] * slope[i]) / (slope[i - 1] + slope[i]),
  );
  const pt = (x, y) => x.toFixed(1) + ' ' + y.toFixed(1);
  let line = 'M' + pt(xs[0], ys[0]);
  for (let i = 1; i < xs.length; i++) {
    const dx = (xs[i] - xs[i - 1]) / 3;
    line +=
      'C' +
      pt(xs[i - 1] + dx, ys[i - 1] + dx * d[i - 1]) +
      ' ' +
      pt(xs[i] - dx, ys[i] - dx * d[i]) +
      ' ' +
      pt(xs[i], ys[i]);
  }
  return line;
}
function draw() {
  const src = heldPlot || latestPlot;
  if (!src) return;
  const v = src.values,
    svg = el('series'),
    W = axis.clientWidth,
    H = axis.clientHeight;
  if (W < 30 || H < 50) return;
  const base = H - 25,
    width = W - 10,
    bin = width / 30;
  const x = (i) => 5 + bin * (i + 0.5);
  const max = Math.max(1, ...v),
    total = v.reduce((a, b) => a + b, 0);
  const count = cursor < 0 ? total : v[cursor];
  const measured = v.length ? number.format(count) : '—';
  el('minute').textContent = measured;
  el('minute').dataset.long = String(measured.length > 7);
  const interval = (i) => new Date(src.time - (29 - i) * 2000).toLocaleTimeString('en-GB', { hour12: false });
  const caption = cursor < 0 ? 'Records delivered · 60 s' : interval(cursor) + ' · 2 s';
  el('axisCaption').textContent = caption;
  el('scale').textContent = total ? 'Peak ' + number.format(max) + ' / 2 s' : 'Per 2 s';
  axis.setAttribute('aria-valuenow', String(cursor < 0 ? 30 : cursor + 1));
  axis.setAttribute(
    'aria-valuetext',
    cursor < 0
      ? v.length
        ? measured + ' in the last minute'
        : 'Unavailable'
      : measured + ' at ' + interval(cursor),
  );
  const items = [];
  const add = (t, a, s) => items.push(plotNode(t, a, s));
  const path = (d, stroke, w, opacity = 1) =>
    add('path', { d, stroke, fill: 'none', 'stroke-width': w, opacity });
  for (let i = 0; i <= 30; i++) {
    const xx = 5 + bin * i;
    path('M' + xx + ' ' + (base + 1) + 'v' + (i % 5 ? 3 : 6), '#929e98', 0.75);
    if (i % 5 === 0) {
      add('path', { d: 'M' + xx + ' 2V' + base, stroke: '#414944', 'stroke-dasharray': '1 4' });
      add(
        'text',
        { x: xx, y: H - 3, 'text-anchor': i === 0 ? 'start' : i === 30 ? 'end' : 'middle' },
        i === 30 ? 'NOW' : i === 0 ? '−60s' : '−' + (60 - i * 2),
      );
    }
  }
  for (const y of [base, base * 0.55, base * 0.1])
    path('M5 ' + y + 'h' + width, '#48514b', 0.7, y === base ? 1 : 0.42);
  el('noData').hidden = !!total || cursor >= 0;
  el('noData').textContent = !v.length ? 'No data available' : 'No deliveries this minute';
  const amp = base * (style === 'mesh' ? 0.68 : 0.9);
  const xs = v.map((_, i) => x(i)),
    ys = v.map((n) => base - (n * amp) / max);
  if (total && style === 'mesh') {
    for (let j = 12; j > 0; j--) {
      const f = j / 12;
      const smoothed = v.map((_, i) => {
        let weight = 0,
          sum = 0;
        for (let k = Math.max(0, i - 8); k <= Math.min(i + 8, 29); k++) {
          const p = Math.exp(-0.5 * ((k - i) / (0.09 + f * 1.56)) ** 2);
          weight += p;
          sum += ys[k] * p;
        }
        return sum / weight - f * base * 0.27;
      });
      path(
        plotLine(
          xs.map((n, i) => n + f * (W * 0.06) * (1 - i / 29)),
          smoothed,
        ),
        '#dee7d9',
        0.85,
        0.73 - f * 0.47,
      );
    }
    add('path', { d: plotLine(xs, ys), class: 'measured' });
  }
  v.forEach((n, i) => {
    const height = style === 'bars' ? Math.max(1, base - ys[i]) : Math.max(1, (base - ys[i]) * 0.13);
    const barWidth = style === 'bars' ? Math.max(2, bin * 0.6) : 1.25;
    add('rect', {
      x: x(i) - barWidth / 2,
      y: base - height,
      width: barWidth,
      height,
      fill: i === cursor ? '#f8f8ed' : n ? (style === 'bars' ? '#ff764b' : '#a34a31') : '#63716b',
    });
  });
  if (cursor >= 0 || (total && style === 'mesh')) {
    const i = cursor < 0 ? 29 : cursor;
    if (cursor >= 0) path('M' + x(i) + ' 1V' + base, '#f5f4ee', 1);
    add('circle', {
      cx: x(i),
      cy: ys[i],
      r: cursor < 0 ? 3.2 : 4,
      fill: cursor < 0 ? '#ff7345' : '#fffdf6',
      stroke: '#171a18',
      'stroke-width': 1,
    });
  }
  svg.replaceChildren(...items);
}
function series(values) {
  latestPlot = { values, time: Math.floor(Date.now() / 2000) * 2000 };
  if (!values.length) {
    cursor = -1;
    heldPlot = null;
  }
  if (!heldPlot) draw();
}
function inspectBin(i) {
  if (!latestPlot?.values.length) return;
  if (!heldPlot) heldPlot = latestPlot;
  cursor = Math.max(0, Math.min(29, i));
  draw();
}
function release() {
  cursor = -1;
  heldPlot = null;
  draw();
}
axis.addEventListener('pointermove', (e) =>
  inspectBin(
    Math.floor((30 * (e.clientX - axis.getBoundingClientRect().left - 5)) / (axis.clientWidth - 10)),
  ),
);
axis.addEventListener('pointerleave', release);
axis.addEventListener('blur', release);
axis.addEventListener('keydown', (e) => {
  const i = cursor < 0 ? 29 : cursor;
  if (e.key === 'Escape' && cursor >= 0) {
    e.preventDefault();
    e.stopPropagation();
    release();
    return;
  }
  const n = { ArrowLeft: i - 1, ArrowRight: i + 1, Home: 0, End: 29 }[e.key];
  if (Number.isInteger(n)) {
    e.preventDefault();
    inspectBin(n);
  }
});
for (const key of ['mesh', 'bars'])
  el(key).addEventListener('click', () => {
    style = key;
    for (const k of ['mesh', 'bars']) el(k).setAttribute('aria-pressed', String(style === k));
    release();
  });
new ResizeObserver(draw).observe(axis);
function render(s) {
  let [label, hint] = modes[s.code];
  const good = s.code === 'ready';
  if (good && s.lastAck) {
    const elapsed = Math.max(0, Math.floor((Date.now() - s.lastAck) / 1000));
    hint =
      'Last delivery ' +
      (elapsed < 3 ? 'just now' : elapsed < 60 ? elapsed + 's ago' : Math.floor(elapsed / 60) + 'm ago') +
      '.';
  }
  const wait = Math.ceil((s.retryAfter - Date.now()) / 1000);
  if (wait > 0) hint += ' Auto-retry on traffic in ' + wait + 's.';
  document.body.dataset.tone = good
    ? 'good'
    : ['idle', 'connecting', 'waiting'].includes(s.code)
      ? 'idle'
      : 'warn';
  if (el('label').textContent !== label) el('label').textContent = label;
  el('hint').textContent = hint;
  for (const k of counts) el(k).textContent = s[k] === undefined ? '—' : number.format(s[k]);
  for (const k of times.slice(0, 3)) el(k).textContent = s[k] ? localTime.format(s[k]) : '—';

  el('loss').dataset.loss = String(!!s.dropped);
  if (!noticeTimer) el('foot').textContent = counterNote();
  series(s.series || []);
  active = statusSnapshot(s);
  if (!el('preview').open) el('json').textContent = active;
  el('copy').disabled = false;
}

async function refresh(manual = false) {
  if (checking || (!manual && document.hidden)) return;
  const id = ++serial;
  if (manual) {
    checking = true;
    el('test').disabled = true;
    el('test').textContent = 'Checking…';
    el('copy').disabled = true;
  }
  let timer;
  try {
    const data = await Promise.race([
      chrome.runtime.sendMessage({ action: manual ? 'checkLink' : 'health' }),
      new Promise((_, reject) => {
        timer = setTimeout(reject, 5500);
      }),
    ]);
    if (id !== serial) return;
    const s = sanitize(data);
    render(s);
    if (manual) {
      if (s.code === 'ready') notice('Local check passed');
      else notice(modes[s.code][0], 'warn');
    }
  } catch {
    if (id === serial) render({ code: 'worker_unavailable' });
  } finally {
    clearTimeout(timer);
    if (manual) {
      checking = false;
      el('test').disabled = false;
      el('test').textContent = 'Check link';
    }
  }
}
el('preview').addEventListener('toggle', () => {
  if (!el('preview').open && active) el('json').textContent = active;
});
el('version').textContent = version;
el('test').addEventListener('click', () => refresh(true));
el('expand').addEventListener('click', async () => {
  try {
    await chrome.runtime.openOptionsPage();
  } catch {
    notice('Open Site Inspector’s options from the extensions menu.', 'warn');
  }
});
let copyReset;
el('copy').addEventListener('click', async () => {
  if (!active || checking) return;
  try {
    await navigator.clipboard.writeText(el('preview').open ? el('json').textContent : active);
    notice('Status copied');
    clearTimeout(copyReset);
    el('copyLabel').textContent = 'JSON copied';
    copyReset = setTimeout(() => {
      el('copyLabel').textContent = 'Copy status JSON';
    }, 2200);
  } catch {
    if (document.body.classList.contains('page')) {
      el('preview').open = true;
      const select = window.getSelection();
      select.selectAllChildren(el('json'));
      notice('Press ⌘C to copy', 'warn');
    } else notice('Use Diagnostics to copy.', 'warn');
  }
});
for (const details of document.querySelectorAll('details')) {
  details.addEventListener('toggle', () => {
    if (details.open && !document.body.classList.contains('page'))
      details.scrollIntoView({ block: 'nearest' });
  });
}
// Only the browser action can ask for the current site. Never merge site data into
// the health snapshot, clipboard data or the embedded diagnostics page.
let isPopup = false,
  snapshot = null,
  siteSequence = 0,
  siteBusy = false,
  viewSite = 'all',
  ordering = 'bytes',
  reverse = true,
  selectedHost = '',
  lastFocus = null,
  siteCursor = -1,
  pendingSite = null;
const siteEl = el('site'),
  plotSite = el('sitePlot');
const clockSite = (t) => new Date(t * 1000).toLocaleTimeString('en-GB', { hour12: false });
const safeInt = (n) => Number.isSafeInteger(n) && n >= 0;
const textNode = (tag, text, cls = '') => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  n.textContent = text;
  return n;
};
function sizeSite(n) {
  if (!safeInt(n)) return '—';
  let i = 0;
  while (n >= 1024 && i < 5) {
    n /= 1024;
    i++;
  }
  return n.toFixed(!i || n >= 100 ? 0 : n >= 10 ? 1 : 2) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'][i];
}
function siteBytes(row) {
  return row.rx + row.tx;
}
function displayAmount(row, n) {
  const value = sizeSite(n).split(' ');
  row.textContent = value[0];
  if (value[1]) row.append(textNode('small', value[1]));
}
function attention(r) {
  return r.flags > 0 || r.signals > 0;
}
function validateSite(raw, host) {
  if (
    !raw ||
    raw.host !== host ||
    typeof host !== 'string' ||
    !/^[a-z0-9.-]{1,253}$/.test(host) ||
    !raw.enabled ||
    !Array.isArray(raw.rows) ||
    raw.rows.length > 64 ||
    !Array.isArray(raw.series) ||
    raw.series.length !== 30 ||
    !raw.series.every(safeInt) ||
    ![
      'rx',
      'tx',
      'connections',
      'sharedConnections',
      'total',
      'start',
      'end',
      'matches',
      'navigations',
      'flags',
      'signals',
    ].every((k) => safeInt(raw[k])) ||
    raw.series.reduce((s, n) => s + n, 0) !== siteBytes(raw) ||
    raw.total < raw.rows.length ||
    raw.end < raw.start
  )
    return false;
  const names = new Set();
  for (const r of raw.rows) {
    if (
      !r ||
      typeof r.host !== 'string' ||
      !/^[a-z0-9:.\-]{1,253}$/.test(r.host) ||
      names.has(r.host) ||
      (r.browserOnly &&
        (!safeInt(r.observations) ||
          !r.observations ||
          siteBytes(r) ||
          r.matches ||
          r.connections ||
          r.sharedConnections ||
          r.signals ||
          r.flags)) ||
      ![
        'rx',
        'tx',
        'connections',
        'sharedConnections',
        'first',
        'last',
        'matches',
        'navigations',
        'flags',
        'signals',
      ].every((k) => safeInt(r[k])) ||
      !Array.isArray(r.ips) ||
      !Array.isArray(r.ports) ||
      !Array.isArray(r.events) ||
      !r.ips.every((x) => typeof x === 'string' && /^[a-f0-9:.]{1,45}$/.test(x)) ||
      !r.ports.every((x) => safeInt(x) && x > 0 && x <= 65535) ||
      !r.events.every(
        (e) =>
          e &&
          safeInt(e.t) &&
          safeInt(e.port) &&
          typeof e.signal === 'string' &&
          /^[A-Z_0-9]{1,70}$/.test(e.signal) &&
          typeof e.pattern === 'string',
      )
    )
      return false;
    names.add(r.host);
  }
  return true;
}
function drawTraffic() {
  if (!snapshot || !el('overviewSite').clientWidth) return;
  const { series: v, rx, tx, connections, end } = snapshot;
  const total = rx + tx;
  const peak = Math.max(...v, 1);
  const W = plotSite.clientWidth,
    H = plotSite.clientHeight,
    y = H - 21;
  const width = W - 12;
  const xs = v.map((n, i) => 6 + ((i + 0.5) * width) / 30),
    ys = v.map((n) => y - (n / peak) * (y - 15));
  const nodes = [];
  const add = (t, attrs, txt) => nodes.push(plotNode(t, attrs, txt));
  const line = (d, stroke, opacity = 1, w = 0.8) =>
    add('path', { d, stroke, opacity, fill: 'none', 'stroke-width': w });
  for (let i = 0; i <= 30; i++) {
    const x = 6 + (i * width) / 30;
    if (i % 6 === 0) {
      add('path', { d: 'M' + x + ' 1V' + y, stroke: '#47514a', 'stroke-dasharray': '1 4' });
      add(
        'text',
        { x, y: H - 2, 'text-anchor': i === 30 ? 'end' : i ? 'middle' : 'start' },
        i === 30 ? 'NOW' : '−' + (5 - i / 6) + 'm',
      );
    }
    line('M' + x + ' ' + (y + 1) + 'v' + (i % 6 ? 2 : 5), '#808d82');
  }
  line('M6 ' + y + 'h' + width, '#49554e');
  for (let j = 7; total && j > 0; j--) {
    const f = j / 7;
    const ridges = ys.map((_, i) => {
      let s = 0,
        q = 0;
      for (let k = Math.max(0, i - 6); k <= Math.min(29, i + 6); k++) {
        const a = Math.exp(-0.5 * ((k - i) / (0.12 + 1.4 * f)) ** 2);
        s += ys[k] * a;
        q += a;
      }
      return s / q - f * 12;
    });
    line(
      plotLine(
        xs.map((x, i) => x + f * (1 - i / 29) * 15),
        ridges,
      ),
      '#d8e1d9',
      0.7 - 0.45 * f,
    );
  }
  if (total) line(plotLine(xs, ys), '#ff774e', 1, 1.8);
  el('siteNoPlot').hidden = !!total;
  el('siteNoPlot').textContent = snapshot.total
    ? 'No unambiguous byte estimate'
    : 'No matched traffic in this window';
  const i = siteCursor >= 0 ? siteCursor : 29;
  if (siteCursor >= 0) line('M' + xs[i] + ' 0V' + y, '#fffdf5', 1, 1);
  if (total)
    add('circle', {
      cx: xs[i],
      cy: ys[i],
      r: 3.4,
      fill: siteCursor < 0 ? '#ff7143' : '#fffdf5',
      stroke: '#191c1b',
    });
  el('siteSeries').replaceChildren(...nodes);
  const stamp = clockSite(end - 299 + 10 * i);
  const amount = siteCursor < 0 ? (connections ? total : null) : v[i] || null;
  displayAmount(el('amount'), amount);
  el('amountLabel').textContent = siteCursor < 0 ? 'Est. traffic · 5 min' : stamp + ' · 10 s';
  plotSite.setAttribute('aria-valuenow', String(i + 1));
  plotSite.setAttribute(
    'aria-valuetext',
    (amount === null ? 'No estimate' : sizeSite(amount)) +
      (siteCursor < 0 ? ' over five minutes' : ' at ' + stamp),
  );
}
function scrubSite(i) {
  if (!snapshot || !siteBytes(snapshot)) return;
  siteCursor = Math.min(29, Math.max(0, i));
  drawTraffic();
}
function endScrub() {
  if (siteCursor < 0) return;
  siteCursor = -1;
  if (pendingSite) {
    const next = pendingSite;
    pendingSite = null;
    renderSite(next);
  } else drawTraffic();
}
plotSite.addEventListener('pointermove', (e) =>
  scrubSite(
    Math.floor(((e.clientX - plotSite.getBoundingClientRect().left - 6) * 30) / (plotSite.clientWidth - 12)),
  ),
);
plotSite.addEventListener('pointerleave', endScrub);
plotSite.addEventListener('blur', endScrub);
plotSite.addEventListener('keydown', (e) => {
  const i = siteCursor < 0 ? 29 : siteCursor;
  const n = { Home: 0, End: 29, ArrowRight: i + 1, ArrowLeft: i - 1 }[e.key];
  if (Number.isInteger(n)) {
    e.preventDefault();
    scrubSite(n);
  }
});
new ResizeObserver(drawTraffic).observe(plotSite);
function messageRow(title, message) {
  const n = textNode('div', '', 'siteEmpty');
  n.append(textNode('strong', title), textNode('span', message));
  return n;
}
function renderRows(reset = false) {
  if (!snapshot) return;
  const area = el('siteRows'),
    scroll = reset ? 0 : area.scrollTop;
  const focus = area.contains(document.activeElement) ? document.activeElement.dataset.host : '';
  const query = el('findField').value.trim().toLowerCase();
  const rows = snapshot.rows.filter((r) => (viewSite === 'all' || attention(r)) && r.host.includes(query));
  const key = (r) => (ordering === 'bytes' ? siteBytes(r) : r[ordering]);
  const cmp = (a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0);
  rows.sort((a, b) => (reverse ? -1 : 1) * cmp(a, b) || a.host.localeCompare(b.host));
  el('destTab').setAttribute('aria-pressed', String(viewSite === 'all'));
  el('riskTab').setAttribute('aria-pressed', String(viewSite === 'risk'));
  for (const btn of el('order').querySelectorAll('button')) {
    const sel = btn.dataset.key === ordering;
    btn.setAttribute('aria-pressed', String(sel));
    btn.dataset.arrow = reverse ? '↓' : '↑';
    btn.title =
      'Sort by ' + btn.textContent.toLowerCase() + (sel ? (reverse ? ' · descending' : ' · ascending') : '');
  }
  const peak = Math.max(1, ...rows.map(siteBytes));
  const nodes = rows.map((r) => {
    const button = textNode('button', '', 'ledger');
    button.dataset.host = r.host;
    const flag = attention(r);
    const score = r.connections ? sizeSite(siteBytes(r)) : '—';
    button.title =
      r.host +
      ' · ' +
      (flag ? 'Review suggested · ' : '') +
      (r.connections
        ? score + ' estimated'
        : r.sharedConnections
          ? 'Shared connections excluded'
          : 'No attributed bytes');
    button.setAttribute(
      'aria-label',
      r.host +
        (flag ? ', review suggested' : '') +
        ', ' +
        (r.browserOnly ? 'seen in this tab, ' : r.matches + ' matches, ') +
        (r.connections ? score + ' estimated' : 'no estimate'),
    );
    const weight = textNode('span', score, 'weight');
    if (siteBytes(r)) {
      const bar = textNode('i', '');
      bar.style.width = (71 * siteBytes(r)) / peak + 'px';
      weight.append(bar);
    }
    const name = textNode('span', '', 'host' + (flag ? ' flag' : ''));
    const clip = textNode('span', '', 'domainClip');
    clip.append(textNode('bdi', r.host));
    name.append(clip);
    button.append(name, textNode('span', r.browserOnly ? 'Seen' : number.format(r.matches), 'hits'), weight);
    button.onclick = () => openItem(r, button);
    return button;
  });
  if (!rows.length) {
    if (query) nodes.push(messageRow('No matching hosts', 'Clear the filter to see other destinations.'));
    else if (!snapshot.total)
      nodes.push(
        messageRow(
          'No observations yet',
          'Use this site while Sillage is running. Cached or unmatched requests may not appear.',
        ),
      );
    else if (!snapshot.checks)
      nodes.push(
        messageRow(
          'Connection checks are off',
          'To record warnings, open Review → Browser activity → Controls in Sillage.',
        ),
      );
    else
      nodes.push(
        messageRow(
          'No recorded connection warnings',
          snapshot.limitedChecks
            ? 'Some checks are off. See Review → Browser activity → Controls.'
            : 'This covers recorded connection checks only. It cannot establish that a site is safe.',
        ),
      );
  }
  area.replaceChildren(...nodes);
  area.scrollTop = scroll;
  if (focus) (nodes.find((n) => n.dataset.host === focus) || el('destTab')).focus({ preventScroll: true });
}
function renderSite(data) {
  if (siteCursor >= 0 && snapshot?.host === data.host) {
    pendingSite = data;
    return;
  }
  if (snapshot?.host !== data.host) {
    viewSite = 'all';
    selectedHost = '';
    resetFilter();
    siteCursor = -1;
    pendingSite = null;
    ordering = 'bytes';
    reverse = true;
  }
  snapshot = data;
  el('siteState').hidden = true;
  el('siteView').hidden = false;
  el('overviewSite').hidden = false;
  el('siteDetail').hidden = true;
  el('siteHost').replaceChildren(textNode('bdi', data.host));
  el('siteHost').title = data.host;
  el('siteRx').textContent = sizeSite(data.connections ? data.rx : null);
  el('siteTx').textContent = sizeSite(data.connections ? data.tx : null);
  el('destCount').textContent = number.format(data.total);
  const watch = data.rows.filter(attention).length;
  el('riskCount').textContent = watch
    ? String(watch) + (data.truncated && watch === data.rows.length ? '+' : '')
    : data.checks
      ? '0'
      : 'Off';
  el('riskTab').dataset.warn = String(!!watch);
  el('riskTab').title = watch
    ? 'View destinations with connection warnings'
    : data.checks
      ? 'No recorded warnings in these checks'
      : 'Recording is off';
  el('coverage').textContent = data.truncated
    ? 'Showing ' + data.rows.length + ' of ' + data.total
    : (data.sampled && data.end - data.sampled > 15
        ? 'Data stale · '
        : !data.checks
          ? 'Checks off · '
          : data.limitedChecks
            ? 'Limited · '
            : '') +
      number.format(data.connections) +
      ' connections · ' +
      number.format(data.sharedConnections) +
      ' shared';
  drawTraffic();
  renderRows();
}
const warnings = {
  interception: [
    'Interception certificate blocked',
    'The browser blocked a certificate associated with traffic inspection. A local inspection tool may be involved.',
    'Keep the warning in place. Check any expected VPN or network inspection with its administrator.',
  ],
  revoked: [
    'Revoked certificate',
    'The browser rejected a certificate its issuer had revoked.',
    'Do not bypass the warning or enter credentials. Contact the site owner through a trusted channel.',
  ],
  pin: [
    'Certificate pin mismatch',
    'The certificate chain lacked the key the browser expected for this host.',
    'Do not bypass the block. Check whether other networks show the same warning.',
  ],
  cluster: [
    'Certificate failures across hosts',
    'Certificates failed validation for several hosts around the same time. A clock error, network sign-in or filtering service could explain the pattern.',
    'Check the Mac clock and network. Keep certificate warnings in place.',
  ],
  repeat: [
    'Repeated secure connection errors',
    'The browser reported several secure connection errors at this destination. A server configuration problem or local filtering could explain them.',
    'Check whether the page failed to load. If this persists, compare on a trusted network.',
  ],
  fallback: [
    'HTTP after a secure connection error',
    'The browser received an HTTP response after a secure connection failed at the same host. The requests may be unrelated.',
    'Use the HTTPS address. Avoid sending private information over HTTP.',
  ],
  redirect: [
    'Redirect toward HTTP',
    'An HTTPS response pointed to an unencrypted address. The browser may have blocked or upgraded the next request.',
    'Verify the final address before entering sensitive information.',
  ],
};
function detailText(tag, content, cls) {
  const node = textNode(tag, content, cls);
  el('detailBody').append(node);
  return node;
}
function pairSite(label, value) {
  const n = detailText('div', '', 'detailStat');
  n.append(textNode('span', label), textNode('b', value));
}
function headingSite(title) {
  const h = detailText('h2', title);
  h.tabIndex = -1;
  h.focus({ preventScroll: true });
}
function openDetailSite(name, button) {
  lastFocus = button;
  selectedHost = name;
  ++siteSequence;
  siteBusy = false;
  siteEl.removeAttribute('aria-busy');
  el('overviewSite').hidden = true;
  el('siteDetail').hidden = false;
  el('captured').textContent = 'Snapshot · ' + clockSite(snapshot.end);
  el('updateSite').hidden = true;
  el('detailBody').replaceChildren();
  el('detailBody').scrollTop = 0;
}
function openItem(r, button) {
  openDetailSite(r.host, button);
  headingSite(r.host);
  const note = detailText('div', '', 'pair');
  for (const [label, value] of [
    ['Est. received', r.rx],
    ['Est. sent', r.tx],
  ]) {
    const part = textNode('div', label);
    part.append(textNode('b', sizeSite(r.connections ? value : null)));
    note.append(part);
  }
  const seen = new Set();
  for (const event of r.events) {
    const key = event.pattern || event.signal;
    if (seen.has(key)) continue;
    seen.add(key);
    const why =
      warnings[event.pattern] ||
      (event.signal === 'HTTP_RESPONSE'
        ? [
            'HTTP response observed',
            'This response used unencrypted HTTP. Sillage cannot see the content.',
            'Use HTTPS for sensitive activity.',
          ]
        : event.signal.startsWith('ERR_CERT')
          ? [
              'Certificate error',
              'The browser reported a certificate problem for this destination. A single error can be temporary.',
              'Keep any browser warning in place. Check the hostname and Mac clock.',
            ]
          : [
              'Secure connection error',
              'The browser could not establish a secure connection.',
              'If the issue persists, check the destination and network.',
            ]);
    const item = detailText('div', '', 'evidence');
    item.append(
      textNode('h3', why[0]),
      textNode('p', why[1]),
      textNode('b', why[2]),
      textNode('div', clockSite(event.t) + ' · ' + event.signal + ' · Port ' + event.port, 'legend'),
    );
  }
  if (r.browserOnly) {
    detailText('h3', 'Seen in this tab');
    detailText(
      'p',
      'The browser saw a response in this tab. Sillage found no matching socket, so the byte count is unknown. Short transfers can finish between samples.',
    );
  }
  if (!r.events.length)
    detailText(
      'p',
      !snapshot.checks
        ? 'Connection checks are off.'
        : 'No recorded connection warning for this destination in this window.',
    );
  if (r.navigations)
    detailText(
      'p',
      r.navigations === r.matches
        ? 'Direct navigation to this hostname.'
        : 'Includes direct navigation to this hostname.',
    );
  if (r.sharedConnections) detailText('p', 'Some connections were ambiguous. Their bytes are excluded.');
  if (!r.matches && !r.browserOnly)
    detailText('p', 'A connection check can fail before a response or address is available.');
  detailText('h3', 'Observed evidence');
  if (r.browserOnly) pairSite('Observed responses', number.format(r.observations));
  else pairSite('Response matches', number.format(r.matches));
  pairSite('Matched connections', number.format(r.connections));
  if (r.sharedConnections) pairSite('Shared or unclear', number.format(r.sharedConnections));
  if (r.signals) pairSite('Connection checks', number.format(r.signals));
  if (r.first) pairSite('First to last', clockSite(r.first) + ' – ' + clockSite(r.last));
  if (r.ports.length) pairSite('Ports', r.ports.join(', '));
  for (const [index, ip] of r.ips.entries()) pairSite(index ? '' : 'Public address', ip);
  if (!r.browserOnly && (r.truncated || r.signals > seen.size))
    detailText('p', 'For more detail, open Review → Browser activity in Sillage.');
}
function explain() {
  openDetailSite('help', el('explainSite'));
  headingSite('How to read this site');
  detailText('h3', 'One hostname, across tabs');
  detailText(
    'p',
    'The five-minute view includes requests the browser attributes to this exact hostname and direct visits to it. Other tabs on the same host can contribute. Frames and workers may report a different source.',
  );
  detailText('h3', 'Seen in this tab');
  detailText(
    'p',
    'Seen means the browser reported a response in this tab but Sillage found no matching socket. These observations stay in memory for up to five minutes while the link is active. They add no bytes to the estimate.',
  );
  detailText('h3', 'Traffic is an estimate');
  detailText(
    'p',
    'Sillage compares the response address, port and time with the browser’s public sockets. Only a single clear match contributes bytes sent and received. Shared or parallel connections are excluded. Reused connections can carry other traffic.',
  );
  detailText(
    'p',
    'Matches count distinct recorded observations. They can combine several requests. A dash means no attributable bytes. The bright line shows ten-second totals. The fine lines smooth those totals. Move over the plot or use the arrow keys to inspect it.',
  );
  detailText('h3', 'Review markers');
  detailText(
    'p',
    'An orange diamond marks a recorded connection issue or HTTP observation. Some are single events. Select a destination to see what was reported. A quiet result does not establish that a site is safe.',
  );
  detailText(
    'p',
    'Coverage depends on site access, recording settings and the local sampler. Private windows, cached responses, local addresses and unmatched sockets are excluded. No URL paths, cookies or page contents appear in the report.',
  );
  pairSite('Snapshot', clockSite(snapshot.end));
  if (snapshot.sampled) pairSite('Latest Mac sample', clockSite(snapshot.sampled));
  pairSite('Checks', !snapshot.checks ? 'Off' : snapshot.limitedChecks ? 'Limited' : 'On');
  pairSite('Response matches', number.format(snapshot.matches));
  pairSite('Connections', number.format(snapshot.connections));
  pairSite('Shared or unclear', number.format(snapshot.sharedConnections));
  if (snapshot.truncated)
    detailText(
      'p',
      'Up to 64 destinations appear here, with flagged destinations first. Totals cover all observed destinations. Open Review → Browser activity in Sillage for more detail.',
    );
  detailText('h3', 'Current hostname');
  detailText('p', snapshot.host);
}
function returnToSite() {
  selectedHost = '';
  el('overviewSite').hidden = false;
  el('siteDetail').hidden = true;
  el('updateSite').hidden = false;
  el('detailBody').replaceChildren();
  if (lastFocus?.isConnected) lastFocus.focus({ preventScroll: true });
  lastFocus = null;
  drawTraffic();
  readSite();
}
function resetFilter() {
  el('siteFilter').hidden = true;
  el('findField').value = '';
  el('findSite').setAttribute('aria-expanded', 'false');
}
function filterSite(open) {
  if (open) {
    el('siteFilter').hidden = false;
    el('findSite').setAttribute('aria-expanded', 'true');
    el('findField').focus();
  } else {
    resetFilter();
    renderRows(true);
    el('findSite').focus();
  }
}
function clearSite() {
  snapshot = pendingSite = lastFocus = null;
  siteCursor = -1;
  selectedHost = '';
  el('siteView').hidden = true;
  el('siteState').hidden = false;
  el('siteRows').replaceChildren();
  el('detailBody').replaceChildren();
  el('siteSeries').replaceChildren();
  el('siteHost').textContent = '';
  el('siteHost').title = '';
  for (const k of ['amount', 'siteRx', 'siteTx', 'destCount', 'riskCount', 'coverage', 'captured'])
    el(k).textContent = '';
  plotSite.removeAttribute('aria-valuetext');
  el('updateSite').hidden = false;
  resetFilter();
}
function showState(code) {
  clearSite();
  const copy = {
    restricted: [
      'No public site here',
      'Open a public HTTP or HTTPS site in a regular browser window. Internal pages, private windows, IP addresses and local names are excluded.',
    ],
    changed: ['The active page changed', 'Reopen Site Inspector on the site you want to check.'],
    disabled: [
      'Site recording is off',
      'In Sillage, open Settings → Request sources to manage recording.',
    ],
    loading: ['Checking site activity…', 'Looking for matches in the last five minutes.'],
    unavailable: [
      'Site data unavailable',
      'Open Sillage on this Mac and resume monitoring. Choose Link above to check the local helper.',
    ],
  }[code] || ['Could not read site data', 'Reload Site Inspector on Brave’s Extensions page and try again.'];
  el('stateTitle').textContent = copy[0];
  el('stateMessage').textContent = copy[1];
  el('retrySite').hidden = code === 'loading' || code === 'restricted';
}
async function readSite() {
  if (siteBusy || !isPopup || siteEl.hidden || document.hidden || selectedHost) return;
  siteBusy = true;
  const id = ++siteSequence;
  siteEl.setAttribute('aria-busy', 'true');
  let timer;
  try {
    const data = await Promise.race([
      chrome.runtime.sendMessage({ action: 'site' }),
      new Promise((_, reject) => {
        timer = setTimeout(reject, 6100);
      }),
    ]);
    if (id !== siteSequence) return;
    if (data?.code !== 'ready' || !data.site) {
      showState(data?.code || 'unavailable');
      return;
    }
    if (data.site.enabled === false) {
      showState('disabled');
      return;
    }
    if (!validateSite(data.site, data.host)) {
      showState('invalid');
      return;
    }
    renderSite(data.site);
  } catch {
    if (id === siteSequence) showState('unavailable');
  } finally {
    clearTimeout(timer);
    if (id === siteSequence) {
      siteBusy = false;
      siteEl.removeAttribute('aria-busy');
    }
  }
}
function switchSite(open) {
  ++siteSequence;
  siteBusy = false;
  siteEl.removeAttribute('aria-busy');
  el('showLink').hidden = false;
  el('showLink').querySelector('span').textContent = open ? 'Link' : 'Site';
  el('showLink').title = open ? 'Local link and delivery counters' : 'Return to the site inspector';
  el('diagnostics').hidden = open;
  siteEl.hidden = !open;
  window.scrollTo(0, 0);
  if (open) {
    showState('loading');
    readSite();
  } else {
    clearSite();
    refresh();
    draw();
  }
}
el('showLink').onclick = () => switchSite(siteEl.hidden);
el('retrySite').onclick = el('updateSite').onclick = () => {
  endScrub();
  readSite();
};
el('returnSite').onclick = returnToSite;
el('explainSite').onclick = explain;
el('destTab').onclick = () => {
  viewSite = 'all';
  renderRows(true);
};
el('riskTab').onclick = () => {
  viewSite = 'risk';
  renderRows(true);
};
el('findSite').onclick = () => filterSite(el('siteFilter').hidden);
el('stopFind').onclick = () => filterSite(false);
el('findField').oninput = () => renderRows(true);
for (const button of el('order').querySelectorAll('button'))
  button.onclick = () => {
    const k = button.dataset.key;
    reverse = k === ordering ? !reverse : k !== 'host';
    ordering = k;
    renderRows(true);
  };
document.addEventListener('keydown', (e) => {
  if (!isPopup || siteEl.hidden || !snapshot || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === 'Escape') {
    if (selectedHost) returnToSite();
    else if (siteCursor >= 0) endScrub();
    else if (!el('siteFilter').hidden) filterSite(false);
    else return;
    e.preventDefault();
  } else if (e.key === '/' && !selectedHost && document.activeElement !== el('findField')) {
    e.preventDefault();
    filterSite(true);
  } else if (e.target.closest('#siteRows') && ['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
    const next =
      e.key === 'Home'
        ? el('siteRows').firstElementChild
        : e.key === 'End'
          ? el('siteRows').lastElementChild
          : e.key === 'ArrowDown'
            ? e.target.nextElementSibling
            : e.target.previousElementSibling;
    e.preventDefault();
    next?.focus();
  }
});
function diagnosticsPage() {
  document.body.classList.add('page');
  el('diagnostics').hidden = false;
}
chrome.tabs
  .getCurrent()
  .then((tab) => {
    if (tab) {
      diagnosticsPage();
      return;
    }
    isPopup = true;
    switchSite(true);
  })
  .catch(diagnosticsPage);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (isPopup && !siteEl.hidden) {
      ++siteSequence;
      siteBusy = false;
      showState('loading');
    }
  } else {
    refresh();
    readSite();
  }
});
refresh();
setInterval(() => refresh(), 2000);
setInterval(() => {
  if (snapshot) readSite();
}, 8000);
