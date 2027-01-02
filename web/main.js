'use strict';
const el = (id) => document.getElementById(id),
  esc = (v) =>
    String(v ?? '').replace(
      /[&<>"']/g,
      (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
    ),
  encode = (v) => esc(encodeURIComponent(v)),
  decode = (v) => decodeURIComponent(v);
const icon = (k) => `<svg viewBox="0 0 24 24" aria-hidden="true" class="i">${icons[k] || ''}</svg>`;
const btn = (act, label, ic = '', cls = '', v = '', attrs = '') =>
  `<button class="${cls}" data-act="${act}" data-val="${encode(v)}" ${attrs}>${ic ? icon(ic) : ''}${esc(label)}</button>`;
const link = (act, label, v = '') =>
  `<button class="link" data-act="${act}" data-val="${encode(v)}">${esc(label)}${icon('chevron-right')}</button>`;
const N = (n) => Number(n || 0).toLocaleString('en-US'),
  pct = (n) => (Number(n) || 0).toFixed(1) + '%',
  cl = (x, a, b) => Math.max(a, Math.min(x, b));
function socketRTT(ms, round = false, missing = '—') {
  if (!Number.isFinite(ms) || (!ms && !windowsHost)) return missing;
  return (round ? Math.round(ms) : ms) + ' ms';
}
function byte(n, sp = false, html = false) {
  if (n == null || !Number.isFinite(+n)) return '—';
  let i = 0,
    v = Math.max(n, 0);
  while (v >= 1024 && i < 4) {
    i++;
    v /= 1024;
  }
  const suffix = ['B', 'KiB', 'MiB', 'GiB', 'TiB'][i] + (sp ? '/s' : '');
  return v.toFixed(!i || v >= 100 ? 0 : v >= 10 ? 1 : 2) + (html ? `<span>${suffix}</span>` : ' ' + suffix);
}
const rate = (n) => byte(n, true);
const ts = (t, day = false, secs = true) => {
  if (!t) return '—';
  const d = new Date(t * 1000);
  return (
    (day ? d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) + ' · ' : '') +
    d.toTimeString().slice(0, secs ? 8 : 5)
  );
};
const ago = (t) => {
  let n = Math.max(0, (S?.now || 0) - t);
  return n < 60
    ? 'Just now'
    : n < 3600
      ? Math.floor(n / 60) + 'm ago'
      : n < 86400
        ? Math.floor(n / 3600) + 'h ago'
        : Math.floor(n / 86400) + 'd ago';
};
const addr = (a, b) => (a ? (a.includes(':') ? '[' + a + ']' : a) + (b ? ':' + b : '') : '—'),
  endpoint = (f) => (f.proto === 'ICMP' ? f.remote : addr(f.remote, f.rport)),
  local = (f) => (f.proto === 'ICMP' ? f.local : addr(f.local, f.lport));
const tag = (label, c = '') => `<span class="tag ${c}">${esc(label)}</span>`;
// The setting's note says whether closed connections are reported right now.
const shortConnections = () =>
  !S.sample
    ? ''
    : S.sample.sources?.events
      ? 'Connections that open and close between samples are recorded with their final byte counts. '
      : windowsHost
        ? 'Connections that open and close between samples can be missed. Recording them needs administrator access. '
        : 'Close reports are unavailable, so connections that open and close between samples can be missed. ';
const state = (s) =>
  tag(
    String(s || 'Unknown')
      .replaceAll('_', ' ')
      .toLowerCase(),
    s === 'ESTABLISHED' || s === 'CONNECTED'
      ? 'good'
      : s === 'LISTEN'
        ? 'info'
        : s?.startsWith('SYN')
          ? 'wait'
          : '',
  );
const unreadable = (message, detail = '', ic = 'search') =>
  `<div class="empty"><div class="sicon info">${icon(ic)}</div><h3>${esc(message)}</h3><p>${esc(detail)}</p></div>`;
const title = (text, sub = '', extra = '') =>
  `<div class="topline"><div class="flex"><h2 class="clip">${esc(text)}</h2>${sub ? `<small>${esc(sub)}</small>` : ''}</div>${extra}</div>`;
const panel = (html) => `<div class="panel">${html}</div>`;
const metrics = (rows) =>
  `<div class="panel mini">${rows.map(([label, val, col]) => `<div><small>${esc(label)}</small><strong class="clip ${col || ''}">${esc(val)}</strong></div>`).join('')}</div>`;
const segments = (act, names, value) =>
  `<div class="segments">${Object.entries(names)
    .map(([k, label]) => btn(act, label, '', k == value ? 'selected' : '', k, `aria-pressed="${k == value}"`))
    .join('')}</div>`;
const kv = (rows) =>
  rows.map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><span>${esc(v ?? '—')}</span></div>`).join('');
const closeChoices = (value) => segments('onClose', { keep: 'Keep recording', quit: 'Quit' }, value);
const pages = {
  overview: ['Monitor', 'layout-dashboard'],
  apps: ['Applications', 'app-window'],
  flows: ['Connections', 'network'],
  links: ['Interfaces', 'radio-tower'],
  explore: ['Investigate', 'scan-search'],
  history: ['History', 'history'],
  signals: ['Review', 'flag'],
  lab: ['Packet Lab', 'layers'],
  settings: ['Settings', 'settings-2'],
  runs: ['Runs', 'square-terminal'],
  changes: ['Changes', 'calendar-days'],
  map: ['Map', 'route'],
  protection: ['File check', 'file-search'],
};
// Ten pages have a number key. Later ones open from the menu or the search.
const pageKey = (key) => {
  const n = Object.keys(pages).indexOf(key) + 1;
  return n > 10 ? '' : (windowsHost ? 'Ctrl ' : '⌘') + (n % 10);
};
const rangeLabels = { 300: '5m', 900: '15m', 3600: '1h', 86400: '24h', 604800: '7d' };
let traceGen = 0;
let S = null,
  view = 'overview',
  scope = 'all',
  q = '',
  page = 0,
  sortKey = '',
  sortDown = true,
  span = 300,
  hSpan = 86400,
  hType = 'connections',
  filterApp = '',
  historyData = null,
  hSeq = 0,
  activeNote = 'all',
  lab = null,
  labTab = 'flows',
  labBusy = false,
  labError = '',
  inspect = null,
  drawerTab = 'flows',
  drawerPage = 0,
  rows = [],
  ticket = 0,
  latest = 0,
  dead = false;
const pending = new Map(),
  cached = new Map();
const windowsHost = !!window.chrome?.webview;
const postNative = (payload) => {
  if (windowsHost) window.chrome.webview.postMessage(payload);
  else window.webkit.messageHandlers.bridge.postMessage(payload);
};
if (windowsHost) {
  window.chrome.webview.addEventListener('message', ({ data }) => {
    if (data.siteTrafficTick) return window.__siteTrafficTick(data.siteTrafficTick);
    const reply = data.packet || data;
    if (data.settings && typeof reply.data?.live === 'boolean' && 'tick' in reply.data) {
      Object.assign(reply.data, data.settings);
      const { live, sample, menuBar } = reply.data;
      const text = !live ? 'Paused' : !menuBar ? 'Recording' : sample?.sources.physicalRates
        ? '↓ ' + rate(sample.down) + '   ↑ ' + rate(sample.up)
        : 'Waiting for network counters';
      postNative({ id: ++ticket, action: 'trayText', text: 'Sillage · ' + text, live });
    }
    window.receive(reply);
  });
  document.querySelector('.command kbd').textContent = 'Ctrl K';
  document.querySelector('.command').title = 'Search everything (Ctrl K)';
  document.addEventListener('keydown', (e) => {
    if (!e.ctrlKey || e.altKey || e.metaKey || document.querySelector('dialog[open]')) return;
    if (!e.shiftKey && /^[0-9]$/.test(e.key)) window.__go(+e.key || 10);
    else if (e.shiftKey && e.key.toLowerCase() === 'p') window.__pause();
    else if (e.shiftKey && e.key.toLowerCase() === 'f') window.__freeze();
    else return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }, true);
}
let lateTransition = null;
function request(action, params = {}) {
  const id = ++ticket;
  const transition = ['pause', 'resume', 'clear'].includes(action);
  if (transition) lateTransition = null;
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(
      () => {
        pending.delete(id);
        if (transition) lateTransition = { id, action };
        reject(Object.assign(Error('Local engine took too long to respond.'), { timeout: true }));
      },
      ['saveReport', 'pickTrace', 'pickScan', 'braveLink'].includes(action) ? 900000 : action === 'demoTrace' ? 60000 : 18000,
    );
    pending.set(id, { resolve, reject, timeout });
    postNative({ id, action, ...params });
  });
}
window.receive = (msg) => {
  // A timeout doesn't cancel the engine's command. A hidden, paused page
  // won't poll for another snapshot until it learns recording has resumed.
  if (lateTransition && msg.id === lateTransition.id) {
    const { action } = lateTransition;
    lateTransition = null;
    // Clear already returned the post-deletion dashboard. A retry could
    // fail or be skipped, leaving the previous session on screen.
    if (msg.ok && action === 'clear') return refresh(action, {}, msg);
    const live = msg.ok ? msg.data?.live : msg.live;
    if (S && typeof live === 'boolean') {
      recordingState(action, live, msg.error || 'Waiting for an updated reading.');
      if (msg.ok) refresh();
      else toast(msg.error);
    }
    return;
  }
  const p = pending.get(msg.id);
  if (!p) return;
  if (lateTransition && msg.id > lateTransition.id && msg.ok && msg.data?.tick != null) lateTransition = null;
  clearTimeout(p.timeout);
  pending.delete(msg.id);
  if (msg.ok) p.resolve(msg.data);
  else p.reject(Object.assign(Error(msg.error || 'Request failed'), { live: msg.live }));
};
let toastTimer;
function toast(text) {
  el('toast').textContent = text;
  el('toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el('toast').hidden = true), 4500);
}
function who(a, detail = '') {
  let name = a.app || 'Unknown',
    pid = a.pid || 0;

  let val = cached.get(pid);
  return `<div class="awho">${pid ? `<span class="avatar" data-pid="${Number(pid)}">${val ? `<img alt="" src="${val}">` : ''}</span>` : ''}<div class="clip" title="${esc(name)}">${esc(name)}${detail ? `<small>${esc(detail)}</small>` : ''}</div></div>`;
}
let getting = false;
async function getIcons() {
  if (getting || !S || view === 'history' || view === 'lab' || view === 'explore') return;
  const ids = [
    ...new Set(
      Array.from(document.querySelectorAll('[data-pid]'), (n) => +n.dataset.pid).filter(
        (pid) => pid > 0 && !cached.has(pid),
      ),
    ),
  ].slice(0, 40);
  if (!ids.length) return;
  getting = true;
  const before = new Map((S.sample?.processes || []).map((p) => [p.pid, p.lifetime || p.started]));
  try {
    const got = await request('icons', { pids: ids });
    if (cached.size > 3000) cached.clear();
    const after = new Map((S?.sample?.processes || []).map((p) => [p.pid, p.lifetime || p.started]));
    for (const pid of ids)
      if (before.has(pid) && after.get(pid) === before.get(pid))
        cached.set(pid, got[pid]?.startsWith('data:image/png;base64,') ? got[pid] : null);
    for (const n of document.querySelectorAll('[data-pid]')) {
      const val = cached.get(+n.dataset.pid);
      if (val && !n.firstElementChild) n.innerHTML = `<img alt="" src="${val}">`;
    }
  } catch {
  } finally {
    getting = false;
  }
}
function mountNavigation() {
  const { overview: home, ...others } = pages;
  for (const key of Object.keys({ overview: home, changes: 0, map: 0, ...others })) {
    if (['apps', 'flows', 'links'].includes(key)) continue;
    const [label, symbol] = pages[key];
    const shortcut = pageKey(key);
    const title = `title="${esc(label)}${shortcut && ` (${shortcut})`}"`;
    if (key === 'settings') {
      el('preferences').innerHTML = btn('nav', '', symbol, '', key, title + ' aria-label="Settings"');
    } else if (key === 'protection') {
      el('siteTraffic').insertAdjacentHTML('afterend', btn('nav', label, symbol, '', key,
        'id="protection" aria-label="File check" title="Check a file for malware"'));
    } else {
      el('pages').insertAdjacentHTML('beforeend', btn('nav', label, '', '', key, title));
    }
  }
  el('findIcon').innerHTML = icon('search');
  el('bookmarks').innerHTML = icon('bookmark');
  el('siteTraffic').insertAdjacentHTML('afterbegin', icon('panels-top-left'));
}

function sidebar() {
  // Keep the buttons mounted so a new sample or a badge change leaves focus in place.
  const current = inDesk() ? 'overview' : view;
  for (const button of document.querySelectorAll('#pages button, #preferences button, #protection')) {
    const key = button.dataset.val;
    button.classList.toggle('sel', key === current);
    if (key === current) button.setAttribute('aria-current', 'page');
    else button.removeAttribute('aria-current');
    if (key === 'signals') {
      const badge = reviewBadge();
      if (badge !== (button.dataset.badge || '')) {
        button.innerHTML = esc(pages[key][0]) + badge;
        button.dataset.badge = badge;
      }
    }
  }
  document.body.classList.toggle('bench', inDesk());
  el('heading').textContent = pages[view][0];
  applyInk();

  if (!S) return;
  setTools();
  let ok = S.live && !S.error && S.sample;
  el('status').textContent = S.live ? (S.error ? 'Delayed' : ok ? 'Live' : 'Starting') : 'Paused';
  el('status').className = ok ? '' : 'paused';
  const action = S.live ? 'pause' : 'resume', label = S.live ? 'Pause' : 'Resume';
  el('toggle').innerHTML = icon(S.live ? 'pause' : 'play');
  el('toggle').setAttribute('aria-label', label);
  el('toggle').dataset.act = action;
  const setting = el('collectionToggle');
  if (setting && setting.dataset.act !== action) {
    setting.dataset.act = action;
    setting.innerHTML = icon(S.live ? 'pause' : 'play') + label;
  }
  el('sync').textContent = S.sample ? ts(S.sample.ts) : 'On demand';
  el('status').title = statusSummary();
  if (ok && !frozen && (!sourceAvailable('physical') || !sourceAvailable('rates'))) {
    el('status').textContent = 'Partial';
    el('status').className = 'paused';
  }
  if (frozen) {
    el('status').textContent = 'Frozen';
    el('status').className = 'paused';
  }
  graphStatus();
  el('notices').textContent = [
    frozen
      ? 'View frozen at ' + ts(S.sample?.ts) + '. Monitoring continues. Return to live to see new activity.'
      : '',
    S.error,
    ...(S.sample?.warnings || []),
    windowsHost && S.apps.some((a) => a.measured && a.partial)
      ? '* App rates include only connections with verified counters.'
      : '',
  ]
    .filter(Boolean)
    .join('  ');
}
function controls() {
  if (inDesk()) {
    deskControls();
    return;
  }
  let h = '',
    search = (hint) =>
      `<label class="search">${icon('search')}<input id="search" type="search" autocomplete="off" aria-label="${esc(hint)}" placeholder="${esc(hint)}" value="${esc(q)}"></label>`;
  if (view === 'history' || view === 'signals') {
    let type =
      view === 'history'
        ? segments('htype', { connections: 'Connections', processes: 'Processes', totals: 'App totals' }, hType)
        : segments('reviewMode', { queue: 'To review', events: 'All events' }, reviewMode) +
          (reviewMode === 'events' ? segments('notes', { all: 'All', new: 'Unreviewed' }, activeNote) : '');
    let range = `<select aria-label="History window" id="window">${Object.entries({
      300: '5 minutes',
      900: '15 minutes',
      3600: '1 hour',
      86400: '24 hours',
      604800: '7 days',
    })
      .filter(([k]) => k <= S.retention)
      .map(([k, v]) => `<option value="${k}" ${hSpan == k ? 'selected' : ''}>Last ${v}</option>`)
      .join('')}</select>`;
    h =
      search(
        view === 'signals'
          ? 'Search apps and events'
          : hType === 'totals'
            ? 'Search by app'
            : 'Search recorded activity',
      ) +
      type +
      range +
      btn('refreshHistory', '', 'refresh-cw', '', '', 'aria-label="Refresh results" title="Refresh results"') +
      (filterApp ? btn('unfilter', filterApp.slice(0, 23), 'x') : '');
  }
  if (view === 'lab' && lab && !labBusy)
    h =
      search('Search trace metadata') +
      btn('forget', 'Close trace', 'x') +
      btn('import', 'Open capture', 'folder-open', 'primary');
  if (view === 'history' || (view === 'signals' && reviewMode === 'events') || (view === 'lab' && lab))
    h += btn(
      'exportPage',
      '',
      'download',
      '',
      '',
      'title="Save this page as CSV" aria-label="Save this page as CSV"',
    );
  if (view === 'explore') h = exploreControls();
  el('controls').innerHTML = h ? `<div class="filters">${h}</div>` : '';
}

function table(columns, list, type = '', empty = 'No matching results') {
  if (!list.length) return unreadable(empty);
  const sortable = !inspect && ['app', 'process', 'flow', 'link'].includes(type);
  const headers = columns
    .map(([k, label, width, fmt, num]) => {
      const sort = sortable && k ? ` data-sort="${k}" tabindex="0"` : '';
      const active = sort && k === sortKey;
      const direction = active ? ` aria-sort="${sortDown ? 'descending' : 'ascending'}"` : '';
      const arrow = active ? icon(sortDown ? 'arrow-down' : 'arrow-up') : '';
      return `<th style="width:${width}%" class="${num ? 'num' : ''}"${sort}${direction}>${esc(label)} ${arrow}</th>`;
    })
    .join('');
  return `<table data-kind="${type}"><thead><tr>${headers}</tr></thead><tbody>${list
    .map((item) => {
      let attrs = '';
      if (type) {
        rows.push({ type, item });
        attrs = `data-act="inspect" data-val="${rows.length - 1}" tabindex="0"`;
      }
      return `<tr ${attrs}>${columns
        .map(([k, l, w, fmt, num]) => {
          let value = item[k],
            html = fmt ? fmt(item) : esc(value ?? '—');
          return `<td class="${num ? 'num' : ''}" title="${esc(!fmt || ['remote', 'local'].includes(k) ? value : '')}">${html}</td>`;
        })
        .join('')}</tr>`;
    })
    .join('')}</tbody></table>`;
}
const interfaceErrors = (i) => i.rxErrors + i.txErrors;
function sorted(items, key, desc = true) {
  const k = sortKey || key,
    down = sortKey ? sortDown : desc;
  const val = (a) => {
    if (k === 'speed') return a.up + a.down;
    if (k === 'errors') return interfaceErrors(a);
    return a[k];
  };
  return items.slice().sort((a, b) => {
    let x = val(a),
      y = val(b);
    return (
      (typeof x === 'string' ? x.localeCompare(y) : x - y) * (down ? -1 : 1) ||
      (b.connections || 0) - (a.connections || 0) ||
      (b.tx || 0) - (a.tx || 0) ||
      String(a.app).localeCompare(String(b.app))
    );
  });
}
function pager(total, size = 60, off = page * size, act = 'page') {
  if (total <= size && off === 0) return '';
  return `<div class="pager"><span>${N(Math.min(total, off + 1))}–${N(Math.min(off + size, total))} of ${N(total)}</span><div class="row">${btn(act, '', 'chevron-left', '', -1, 'aria-label="Previous page" ' + (off <= 0 ? 'disabled' : ''))}${btn(act, '', 'chevron-right', '', 1, 'aria-label="Next page" ' + (off + size >= total ? 'disabled' : ''))}</div></div>`;
}
const mono = (v) => `<span class="mono">${esc(v)}</span>`;
const speedCols = (w, kind = 'rates') => [
  ['down', 'Down', w, (a) => `<span class="down">${liveRates(a.down, kind, a)}</span>`, 1],
  ['up', 'Up', w, (a) => `<span class="up">${liveRates(a.up, kind, a)}</span>`, 1],
];
const dot = (val) => (val ? N(val) : '—');
const has = (a, keys, search = q) =>
  !search ||
  keys.some((k) =>
    String(a[k] ?? '')
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
function appsTable(short = false) {
  if (scope === 'processes') {
    let tasks = sorted(
      S.sample.processes.filter((p) => has(p, ['pid', 'name', 'app', 'ppid'])),
      'cpu',
    );
    return panel(
      title(N(tasks.length) + ' processes', 'Click a process to inspect its parent, memory use and start time.') +
        table(
          [
            ['app', 'Application', 24, (t) => who(t)],
            ['name', 'Executable', 25],
            ['pid', 'PID', 9, null, 1],
            ['ppid', 'Parent', 10, null, 1],
            ['cpu', 'CPU', 10, (t) => (t.cpuKnown === false ? '—' : pct(t.cpu)), 1],
            ['rss', 'Memory', 11, (t) => (t.rssKnown === false ? '—' : byte(t.rss)), 1],
            ['started', 'Start', 11, (t) => ts(t.started), 1],
          ],
          tasks.slice(page * 60, page * 60 + 60),
          'process',
        ) +
        pager(tasks.length),
    );
  }
  let names = new Set(S.sample.processes.filter((p) => has(p, ['pid', 'name', 'ppid'])).map((p) => p.app));
  let list = sorted(
    S.apps.filter(
      (a) =>
        (scope === 'all' ||
          (scope === 'pins' && pinned(a.app)) ||
          (scope === 'online' && a.connections) ||
          (scope === 'busy' && a.up + a.down > 0)) &&
        (names.has(a.app) || has(a, ['app', 'pid'])),
    ),
    'speed',
  );
  let cols = short
    ? [
        ['app', 'Application', 31, (a) => marked(a)],
        ['speed', 'Trend', 17, (a) => spark(a.spark)],
        ['connections', 'Peers', 10, (a) => dot(a.connections), 1],
        ...speedCols(16),
        ['cpu', 'CPU', 10, (a) => pct(a.cpu), 1],
      ]
    : [
        ['app', 'Application', 24, (a) => marked(a, a.processes + ' process' + (a.processes === 1 ? '' : 'es'))],
        ['speed', 'Trend', 10, (a) => spark(a.spark)],
        ['connections', 'Peers', 9, (a) => dot(a.connections), 1],
        ['listeners', 'Listen', 8, (a) => dot(a.listeners), 1],
        ...speedCols(13),
        ['cpu', 'CPU', 10, (a) => pct(a.cpu), 1],
        ['rss', 'Memory', 13, (a) => byte(a.rss), 1],
      ];
  const h = short
    ? title('App activity', '', link('nav', 'All apps', 'apps'))
    : title(
        N(list.length) + ' app groups',
        'Includes system processes. CPU is per core. Memory is summed resident size.',
      );
  return panel(
    h +
      table(cols, short ? list.slice(0, 8) : list.slice(page * 60, page * 60 + 60), 'app') +
      (short ? '' : pager(list.length)),
  );
}
function flowsTable() {
  let list = sorted(
    S.sample.flows.filter(
      (f) =>
        (scope === 'all' ||
          (scope === 'peers' && f.peer) ||
          (scope === 'listen' && f.listen) ||
          (scope === 'bound' && isUdpBinding(f)) ||
          (scope === 'internet' && f.scope === 'Internet') ||
          scope.toUpperCase() === f.proto) &&
        matchesAdvanced(f) &&
        has(f, [
          'app',
          'name',
          'pid',
          'proto',
          'remote',
          'rport',
          'lport',
          'local',
          'interface',
          'scope',
          'state',
          'service',
        ]),
    ),
    'speed',
  );
  let cols = [
    ['app', 'App / PID', 21, (f) => who(f, 'PID ' + f.pid)],
    [
      'remote',
      'Endpoint',
      24,
      (f) =>
        `<div class="clip" title="${esc(endpoint(f))}">${mono(f.peer ? endpoint(f) : local(f))}<small>${esc(f.peer ? f.scope : 'Local binding')} · ${esc(f.interface || (windowsHost ? 'Unassigned' : 'Any'))}</small></div>`,
    ],
    ['proto', 'Type', 8, (f) => esc(f.service || f.proto)],
    ['state', 'State', 14, (f) => state(f.state)],
    ...speedCols(12),
    ['rtt', 'RTT', 9, (f) => socketRTT(f.rtt, true), 1],
  ];
  return panel(
    title(
      N(list.length) + ' sockets',
      'Choose a row for endpoints, timing, process identity and observed bytes.',
    ) +
      (scope === 'bound'
        ? '<div class="bindingInfo">UDP sockets with a local port and no fixed peer. Binding does not establish outside access.</div>'
        : '') +
      table(cols, list.slice(page * 60, page * 60 + 60), 'flow') +
      pager(list.length),
  );
}
function interfaces() {
  let list = sorted(S.sample.interfaces, 'speed');
  return panel(
    title(
      'Interface counters',
      'Only physical interfaces count toward network totals. Tunnels, loopback and other interfaces appear separately.',
    ) +
      table(
        [
          [
            'name',
            'Interface',
            15,
            (i) => `<div class="row">${icon(i.kind === 'tunnel' ? 'shield' : 'network')}${esc(i.name)}</div>`,
          ],
          ['kind', 'Type', 15],
          ...speedCols(14, 'physical'),
          ['rx', 'Received', 15, (i) => byte(i.rx), 1],
          ['tx', 'Sent', 15, (i) => byte(i.tx), 1],
          ['errors', 'Errors', 12, (i) => N(interfaceErrors(i)), 1],
        ],
        list,
        'link',
      ) +
      `<div class="pager">Received and sent are cumulative interface counters. Select an interface to see its sockets.</div>`,
  );
}
function note(n, short = false) {
  let reviewed = !!n.reviewed,
    cls = reviewed ? 'good' : n.level === 'Info' ? 'info' : '';
  let a = `<div class="sicon ${cls}">${icon(reviewed ? 'check' : { cpu: 'cpu', ram: 'memory-stick', burst: 'trending-up', upload: 'arrow-up-right', spread: 'globe', listen: 'radio-tower', first: 'globe' }[n.kind] || 'triangle-alert')}</div>`;
  let action = `data-act="incident" data-val="${n.id}" tabindex="0" aria-label="Investigate ${esc(n.app)} · ${esc(n.title)}"`;
  return `<div class="signal" ${action}>${a}<div class="flex"><div class="between"><h3>${esc(n.title)}</h3><span style="white-space:nowrap" class="hint">${short ? ago(n.t) : ts(n.t, true)}</span></div>${short ? `<p class="clip">${esc(n.app)}${reviewed ? ' · Reviewed' : ''}</p>` : `<p>${esc(n.app)} · ${esc(n.body)}</p><div class="row actionline" style="margin-top:10px">${btn('review', reviewed ? 'Mark unreviewed' : 'Mark reviewed', reviewed ? 'undo-2' : 'check', '', n.id + ':' + Number(!reviewed))}${link('incident', 'Investigate', n.id)}${link('appHistory', 'History', n.app)}</div>`}</div></div>`;
}

function overview() {
  return appsTable();
}
function historyTable() {
  if (!historyData) return panel('<div class="blank">Reading local history…</div>');
  let { rows: list, total, offset } = historyData;
  if (view === 'signals')
    return panel(
      title(
        N(total) + (total === 1 ? ' event' : ' events'),
        'Recorded events include reviewed items unless filtered.',
        link('rulesPage', 'Alert rules'),
      ) +
        (list.length
          ? list.map((n) => note(n)).join('')
          : unreadable('No matching alerts', 'No recorded alert matches this time window and filter.', 'search')) +
        pager(total, 150, offset),
    );
  if (hType === 'totals')
    return panel(
      title(
        N(total) + ' apps with traffic',
        'Sampled socket bytes in the selected window, grouped by minute. Includes VPN and local traffic.',
      ) +
        table(
          [
            ['app', 'Application', 28, (t) => who({ app: t.app })],
            ['rx', 'Received', 16, (t) => byte(t.rx), 1],
            ['tx', 'Sent', 16, (t) => byte(t.tx), 1],
            ['bytes', 'Total', 16, (t) => byte(t.bytes), 1],
            ['minutes', 'Active min', 10, null, 1],
            ['last', 'Last minute', 14, (t) => ts(t.last, true, false), 1],
          ],
          list,
          'totals',
          'No app traffic recorded in this window',
        ) +
        pager(total, 150, offset),
    );
  let flows = hType === 'connections';
  let common = [
    ['app', 'Application', 24, (t) => who({ ...t, pid: 0 }, t.name + ' · ' + t.pid)],
    ['first', 'First seen', 18, (t) => esc(ts(t.first, true))],
    ['last', 'Last seen', 17, (t) => esc(ts(t.last, true))],
  ];
  let cols = flows
    ? [
        common[0],
        [
          'remote',
          'Endpoint',
          24,
          (t) =>
            `<div class="clip">${mono(t.scope === 'Any' ? local(t) : endpoint(t))}<small>${esc(t.proto)} · ${esc(t.state)}</small></div>`,
        ],
        common[2],
        ['rx', 'Received', 13, (t) => byte(t.rx), 1],
        ['tx', 'Sent', 12, (t) => byte(t.tx), 1],
        ['interface', 'Interface', 10, (t) => esc(t.interface || '—'), 1],
      ]
    : [
        ...common,
        ['ppid', 'Parent PID', 12, null, 1],
        ['cpu', 'Peak CPU', 13, (t) => (t.cpuKnown === false ? '—' : pct(t.cpu)), 1],
        ['rss', 'Peak RSS', 16, (t) => (t.rssKnown === false ? '—' : byte(t.rss)), 1],
      ];
  return panel(
    title(
      N(total) + (flows ? ' socket records' : ' process records'),
      flows
        ? 'Last seen in this period. Totals cover the whole observed socket lifetime.'
        : 'First and last observations while Sillage was running. Peak values are sampled.',
    ) +
      table(cols, list, 'saved', 'No recorded activity matches this selection') +
      pager(total, 150, offset),
  );
}
async function history() {
  let seq = ++hSeq,
    hist = view === 'signals' ? 'signals' : hType;
  try {
    if (inQueue()) return await readReview(seq);
    let data = await request('history', {
      view: hist,
      span: hSpan,
      offset: page * 150,
      app: filterApp,
      search: q,
      onlyNew: activeNote === 'new',
    });
    if (hSeq !== seq || !['history', 'signals'].includes(view)) return;
    historyData = data;
    render();
  } catch (e) {
    toast(e.message);
  }
}
function labPage() {
  const ready = windowsHost ? S.tools.packetLab : S.tools.wireshark && S.tools.zeek;
  const builtIn = windowsHost && (lab ? lab.engine === 'builtin' : !S.tools.wireshark);
  const intro = builtIn
    ? 'Read connection totals and visible DNS, HTTP and TLS details with the built-in reader.'
    : 'Combine Wireshark process details with Zeek connection logs.';
  const tools = builtIn
    ? panel(
        title('Built-in reader', 'Local processing only') +
          '<p class="bodycopy">TCP analysis starts at the opening handshake and covers 16 KiB in each direction.</p>' +
          (S.tools.zeek
            ? '<p class="bodycopy">For stream reassembly and more protocols, quit Sillage and run <b>Set up Packet Lab.cmd</b> beside Sillage.exe. Setup downloads Wireshark once.</p>'
            : ''),
      )
    : panel(
        title(windowsHost ? 'Wireshark and Zeek' : 'Analysis tools', 'Local processing only') +
          ['wireshark', 'zeek']
            .map(
              (k) =>
                `<div class="preference"><div><h3>${k === 'zeek' ? 'Zeek' : 'Wireshark · TShark'}</h3><p>${k === 'zeek' ? 'Connection records and visible DNS, TLS and HTTP metadata' : 'File statistics and process attribution from pcapng'}</p></div>${tag(S.tools[k] ? 'Available' : 'Missing', S.tools[k] ? 'good' : 'wait')}</div>`,
            )
            .join(''),
      );
  if (!lab || labBusy)
    return (
      panel(
        `<div class="labintro"><div class="sicon good">${icon('layers')}</div><h2>${labBusy ? 'Analyzing locally…' : 'Inspect a saved capture'}</h2><p class="bodycopy">${labBusy ? 'Extracting protocol and process details. You can use the other views while this runs.' : intro + ' Open one local PCAP or PCAPNG file up to 50 MiB and 250,000 packets. Results stay out of your activity history.'}</p>${labBusy ? '' : `<div class="row">${btn('import', 'Open capture', 'folder-open', 'primary', '', ready ? '' : 'disabled')}${btn('sample', 'Try synthetic sample', 'flask-conical', '', '', ready ? '' : 'disabled')}</div>`}${labError ? `<p class="amber" style="margin-top:14px">${esc(labError)}</p>` : ''}</div>`,
      ) + tools
    );
  let options = { flows: 'Connections', dns: 'DNS', tls: 'TLS', http: 'HTTP' };
  let cols = {
    flows: [
      ['app', 'App / PID', 21, (t) => who({ app: t.app }, t.pid ? 'PID ' + t.pid : 'No metadata')],
      ['remote', 'Responder', 24, (t) => mono(endpoint(t))],
      ['service', 'Service', 12, (t) => esc((t.service || t.proto).toUpperCase())],
      ['host', 'Name', 21],
      ['tx', 'Sent', 11, (t) => byte(t.tx), 1],
      ['rx', 'Reply', 11, (t) => byte(t.rx), 1],
    ],
    dns: [
      ['app', 'App', 22],
      ['query', 'Query', 30],
      ['answers', 'IP answers', 33, (t) => esc(t.answers.join(', ') || '—')],
      ['status', 'Status', 15],
    ],
    tls: [
      ['app', 'App', 27],
      ['host', 'Server name', 48],
      ['version', 'TLS version', 25],
    ],
    http: [
      ['app', 'App', 24],
      ['host', 'Host', 42],
      ['method', 'Method', 17],
      ['status', 'Response', 17, (t) => esc(t.status || '—')],
    ],
  };
  let list = lab[labTab].filter((a) => has(a, Object.keys(a)));
  return (
    panel(
      title(
        lab.filename,
        `${N(lab.packets)} packets · ${byte(lab.bytes)} · ${lab.duration.toFixed(3)} s · ${builtIn ? 'Built-in reader' : 'Wireshark and Zeek'}`,
        segments('labTab', options, labTab),
      ) +
        [...lab.warnings, labError]
          .filter(Boolean)
          .map((s) => `<div class="signal amber">${esc(s)}</div>`)
          .join('') +
        table(
          cols[labTab],
          list.slice(page * 60, page * 60 + 60),
          labTab === 'flows' ? 'trace' : '',
          'No matching ' + options[labTab] + ' records',
        ) +
        pager(list.length) +
        `<div class="pager">${N(list.length)} records shown by filter · Directions are relative to the connection originator.</div>`,
    ) + tools
  );
}
const historyWindows = { 3600: '1 hour', 86400: '1 day', 604800: '7 days' };
function snapshotCount(s) {
  return N(s.count) + ' of ' + N(s.limit) + ' saved' + (s.skipped ? ' · Some snapshots were skipped' : '');
}
function snapshotPreference(s) {
  if (!s) return '';
  return `<div class="preference actionline" role="group" aria-labelledby="snapshotTitle" aria-describedby="snapshotInfo">
    <div style="flex:1 1 380px"><h3 id="snapshotTitle">Alert snapshots · <span id="snapshotCount">${snapshotCount(s)}</span></h3>
    <p id="snapshotInfo">Keep the flagged minute’s totals on this computer for up to ${historyWindows[s.seconds]}. Detailed snapshots can include process names, PIDs, ports and public IPs, plus up to 30 minutes of uploads to the top public recipient. Local AI and MCP each need separate approval for a redacted summary of one alert.</p></div>
    <div class="row actionline">
    ${segments('snapshotMode', { off: 'Off', totals: 'Totals', details: 'Details' }, s.mode)}
    ${btn('clearSnapshots', 'Clear snapshots', '', 'danger', '', s.count ? '' : 'disabled')}</div></div>`;
}
function settings() {
  const pref = (label, info, action = '') =>
    `<div class="preference"><div><h3>${esc(label)}</h3><p>${esc(info)}</p></div>${action}</div>`;
  return `<div class="stack wide">${panel(
    title('Appearance') +
      pref(
        'Theme',
        'Follow the system theme or choose one for this window.',
        segments('appearance', { system: 'System', light: 'Light', dark: 'Dark' }, S.appearance || 'system'),
      ) +
      pref(
        'Reading the charts',
        'The copper edge shows sampled values. Gray lines smooth the same readings. Lines mode keeps just the measured trace. Each track uses its own scale.',
        segments('projection', { mesh: 'Surface', flat: 'Lines' }, projection),
      ) +
      title('Collection & privacy') +
      pref(
        'On demand',
        'Every 3 seconds while Sillage is running. Quit to stop. No login helper, remote dashboard or packet recording.',
        btn(S.live ? 'pause' : 'resume', S.live ? 'Pause' : 'Resume', S.live ? 'pause' : 'play', '', '', 'id="collectionToggle"'),
      ) +
      braveSettings() +
      agentPreference() +
      pref('Provider history', 'Keep a record of when your internet was slow or down. While it is on, small test messages go out at least every 30 seconds.',
         btn('pvOpen', 'Provider history', 'calendar-days')) +
      pref('Browser activity','Review request sources, certificate errors and insecure redirects. Choose which checks to record and when to flag a pattern.',
         btn('transportOpen','Browser activity','shield-check')) +
      pref(
        'When you close the window',
        `Sillage can stay in the ${windowsHost ? 'notification area' : 'menu bar'} and keep recording until you quit.`,
        closeChoices(S.onClose),
      ) +
      pref(
        windowsHost ? 'Notification area' : 'Menu bar monitor',
        windowsHost ? 'Show current rates when you hover over the Sillage icon.' : 'Show throughput in the menu bar while this app is running.',
        btn(
          'menu',
          S.menuBar ? 'Enabled' : 'Off',
          S.menuBar ? 'check' : 'panel-top',
          S.menuBar ? 'highlight' : '',
        ),
      ) +
      pref(
        'History window',
        'Older records expire while open and on the next launch. Limits of 500,000 sockets, 2,000,000 socket deltas, 100,000 processes, 250,000 app minutes and 10,000 alerts can shorten this window.',
        segments('retention', historyWindows, S.retention),
      ) +
      snapshotPreference(S.alertSnapshots) +
      pref(
        'Local database · ' + byte(S.size),
        'Clearing history removes all recorded activity, the daily record for Changes, the provider history, pinned apps and saved views. It also closes the open trace and pauses collection.',
        btn('clear', 'Clear history', 'trash-2', 'danger'),
      ),
  )}${rulesPage()}${panel(
    title('Visibility limits') +
      pref(
        'Process and connection sampling',
        windowsHost
          ? shortConnections() + 'Windows reports TCP counters and active UDP peers. An asterisk marks partial app rates. A dash means no measurement. Protected processes can be missed. HTTP/3 requires browser confirmation in Precision.'
          : shortConnections() + 'Protected processes and some UDP peers may be missed. Sillage groups helper processes with their app when possible. No command arguments are saved.',
      ) +
      pref(
        'Traffic and encryption',
        'Network totals cover physical interfaces. Socket bytes may include loopback and VPN activity. No reverse DNS requests or TLS interception. Hostnames may appear in saved captures and matched browser requests.',
      ),
  )}</div>`;
}

function closeDrawer() {
  crumbs = [];
  identityRecord = null;
  inspect = null;
  el('shade').hidden = el('drawer').hidden = true;
  el('drawer').innerHTML = '';
  document.querySelector('main').inert = false;
  document.querySelector('aside').inert = false;
}
function drawDetail() {
  if (!inspect) return;
  const { type, item: r } = inspect,
    d = el('drawer');
  let head = '',
    body = '';
  const appActions = (name) =>
    `<div class="row actionline">${btn('appHistory', 'Connection history', 'history', '', name)}${btn('processHistory', 'Process history', 'cpu', '', name)}</div>`;
  if (type === 'app' || type === 'link') {
    const byApp = type === 'app',
      a = byApp ? S.apps.find((a) => a.app === r.app) : S.sample?.interfaces.find((i) => i.name === r.name);
    if (!a) {
      head = esc(r.app || r.name);
      body =
        unreadable('No longer visible', 'The selected item is missing from the latest sample.') +
        (byApp ? appActions(r.app) : '');
    } else {
      head = byApp ? who(a) : '<h2>' + esc(a.name) + '</h2>';
      body = metrics([
        ['Download', liveRates(a.down, byApp ? 'rates' : 'physical', a), 'down'],
        ['Upload', liveRates(a.up, byApp ? 'rates' : 'physical', a), 'up'],
        ...(byApp
          ? [
              ['CPU · per core', pct(a.cpu)],
              ['Resident size', byte(a.rss)],
            ]
          : [
              ['Interface type', a.kind],
              ['Errors', N(interfaceErrors(a))],
            ]),
      ]);
      if (byApp) body += appButtons(a) + appActions(a.app);
      let flows = S.sample.flows
        .filter((f) => (byApp ? f.app === a.app : f.interface === a.name))
        .sort((a, b) => b.up + b.down - (a.up + a.down) || b.rx + b.tx - (a.rx + a.tx));
      let procs = byApp ? S.sample.processes.filter((f) => f.app === a.app).sort((a, b) => b.cpu - a.cpu) : [];
      let sockets = !byApp || drawerTab === 'flows',
        list = sockets ? flows : procs;
      let cols = sockets
        ? [
            [
              'remote',
              'Endpoint',
              46,
              (f) =>
                `<div class="clip">${mono(f.peer ? endpoint(f) : local(f))}<small>${esc(f.app)} · ${esc(f.service || f.proto)} · ${esc(f.state)}</small></div>`,
            ],
            ...speedCols(27),
          ]
        : [
            [
              'name',
              'Process',
              43,
              (f) => `<div class="clip">${esc(f.name)}<small>Parent ${f.ppid}</small></div>`,
            ],
            ['pid', 'PID', 15],
            ['cpu', 'CPU', 18, (p) => pct(p.cpu), 1],
            ['rss', 'RSS', 24, (p) => byte(p.rss), 1],
          ];
      drawerPage = cl(drawerPage, 0, Math.max(0, Math.ceil(list.length / 30) - 1));
      body += panel(
        title(
          'Details',
          '',
          byApp
            ? segments(
                'dtab',
                { flows: 'Sockets · ' + flows.length, processes: 'Processes · ' + procs.length },
                drawerTab,
              )
            : '',
        ) +
          table(
            cols,
            list.slice(drawerPage * 30, drawerPage * 30 + 30),
            sockets ? 'flow' : 'process',
            sockets ? 'No visible sockets' : 'No visible processes',
          ) +
          pager(list.length, 30, drawerPage * 30, 'dpage'),
      );
    }
  } else if (type === 'trace') {
    head = '<h2>Trace connection</h2>';
    body = panel(
      kv([
        ['App', r.app],
        ['PID', r.pid || 'Unknown'],
        ['Originator', local(r)],
        ['Responder', endpoint(r)],
        ['Name', r.host || 'Unavailable'],
        ['Protocol', r.proto],
        r.proto === 'ICMP' ? ['ICMP type pair', r.lport + ' / ' + r.rport] : ['Service', r.service || 'Unknown'],
        [lab?.engine === 'builtin' ? 'Connection state' : 'Zeek state', r.state],
        ['Connection ID', r.uid],
        ['Duration', r.duration.toFixed(3) + ' seconds'],
        ['Originator IP bytes', byte(r.tx)],
        ['Reply IP bytes', byte(r.rx)],
      ]) +
        `<div class="inset row actionline">${btn('traceIP', 'Find responder in local history', 'history', '', r.remote)}${btn('copy', 'Copy endpoint', 'copy', '', endpoint(r))}</div>`,
    );
  } else {
    head = who(type === 'saved' ? { app: r.app } : r, 'PID ' + r.pid);
    const fields = [['Process', r.name]];
    if (r.ppid != null) fields.push(['Parent PID', r.ppid]);
    if (r.started) fields.push(['Process started', ts(r.started, true)]);
    if (r.first || r.since) fields.push(['First observed', ts(r.first || r.since, true)]);
    if (r.last) fields.push(['Last observed', ts(r.last, true)]);
    if (r.remote != null) {
      fields.push(
        ['Protocol', r.service || r.proto],
        ['State', r.state],
        ['Interface', r.interface || 'Not assigned'],
        ['Local endpoint', local(r)],
        ['Remote endpoint', r.scope === 'Any' ? 'No fixed peer' : endpoint(r)],
        ['Address scope', r.scope],
        [windowsHost ? 'Smoothed RTT' : 'Average RTT', socketRTT(r.rtt, false, 'Unavailable')],
      );
      if (type === 'flow')
        fields.push(
          ['Download', liveRates(r.down, 'rates', r)],
          ['Upload', liveRates(r.up, 'rates', r)],
          ['Socket received', r.observed === false ? '—' : byte(r.rx)],
          ['Socket sent', r.observed === false ? '—' : byte(r.tx)],
          ['Retransmitted', byte(r.retrans)],
        );
      fields.push(['Observed in', r.observed === false ? '—' : byte(r.seenRx ?? r.rx)], ['Observed out', r.observed === false ? '—' : byte(r.seenTx ?? r.tx)]);
    } else
      fields.push(
        [type === 'saved' ? 'Peak CPU' : 'CPU', pct(r.cpu)],
        [type === 'saved' ? 'Peak memory' : 'Resident size', byte(r.rss)],
      );
    body =
      inspectionExtras(type, r) +
      panel(
        title(
          type === 'saved' ? 'Historical record' : 'Sample at ' + ts(inspect.time),
          type === 'flow' ? 'Observed bytes start with the monitoring baseline.' : '',
        ) + kv(fields),
      ) +
      appActions(r.app);
    if (S.apps.some((a) => a.app === r.app))
      body += `<div style="margin-top:14px">${link('detailApp', 'Open app details', r.app)}</div>`;
  }
  const y = d.scrollTop;
  d.innerHTML = `<div class="dhead"><div class="row flex">${crumbs.length ? btn('backDetail', '', 'arrow-left', 'ghost', '', 'aria-label="Back to previous item"') : ''}${head}</div>${btn('closeDrawer', '', 'x', 'ghost', '', 'aria-label="Close details"')}</div>${body}`;
  d.scrollTop = y;
  getIcons();
}
function openDetail(obj, back = false) {
  if (!obj) return;
  if (crumbs.length > 32) crumbs.shift();
  if (inspect && !back) crumbs.push({ obj: inspect, tab: drawerTab, dp: drawerPage });
  identityRecord = null;
  inspect = { ...obj, time: S.sample?.ts };
  drawerTab = 'flows';
  drawerPage = 0;
  el('tip').hidden = true;
  el('shade').hidden = el('drawer').hidden = false;
  document.querySelector('main').inert = true;
  document.querySelector('aside').inert = true;
  drawDetail();
  el('drawer').scrollTop = 0;
  el('drawer').querySelector('button').focus();
}
function render() {
  if (!S) return;
  releaseMenu();
  let content = el('content'),
    scroll = el('scroll'),
    y = scroll.scrollTop;
  const focus = document.activeElement?.closest?.('tr[data-act]');
  const prevContentY = content.scrollTop,
    prevContentX = content.scrollLeft;
  const savedFocus = document.activeElement?.closest(
    '#inspector [data-act],#inspector summary,#tape button,#chart:focus',
  );
  const focusKey = savedFocus && [
    savedFocus.dataset.act,
    savedFocus.dataset.val,
    savedFocus.parentElement.dataset.vital,
    savedFocus.parentElement.dataset.alert,
    savedFocus.id,
  ];
  let remembered = focus && rows[+focus.dataset.val];
  rows = [];
  el('tip').hidden = true;
  const views = {
    overview,
    explore: explorePage,
    apps: appsTable,
    flows: flowsTable,
    links: interfaces,
    history: historyTable,
    signals: inQueue() ? reviewPage : historyTable,
    settings,
    lab: labPage,
    runs: runsPage,
    changes: dailyChanges,
    map: () => (mapHtml = pathMap()),
    protection: protectionPage,
  };
  if (!S.sample && ['overview', 'apps', 'flows', 'links'].includes(view)) {
    content.innerHTML = panel(
      unreadable(
        S.live ? 'Taking the first sample…' : 'Monitoring is paused',
        S.live ? 'Rates start with the second sample.' : 'Resume to collect new readings.',
        'activity',
      ),
    );
  } else {
    content.innerHTML = views[view]();
  }
  if (inQueue()) showEvidence();
  if (inspect) drawDetail();
  prepareColumns();
  if (inDesk()) {
    mountStudio();
    content.scrollTop = prevContentY;
    content.scrollLeft = prevContentX;
    if (focusKey && !inspect)
      Array.from(document.querySelectorAll('#inspector [data-act],#inspector summary,#tape button,#chart'))
        .find((n) =>
          [n.dataset.act, n.dataset.val, n.parentElement.dataset.vital, n.parentElement.dataset.alert, n.id].every(
            (v, i) => v === focusKey[i],
          ),
        )
        ?.focus({ preventScroll: true });
  }
  scroll.scrollTop = y;
  if (remembered) {
    let ix = rows.findIndex(
      (r) =>
        r.type === remembered.type &&
        (inDesk()
          ? rowId(r) === rowId(remembered)
          : r.item.id
            ? r.item.id === remembered.item.id
            : r.item.app === remembered.item.app),
    );
    document.querySelector('tr[data-val="' + ix + '"]')?.focus({ preventScroll: true });
  }
  chart();
  getIcons();
}
function go(next, sub = 'all', app = '', query = '') {
  agentClose();
  ivClose();
  closeTransport();
  closeCase();
  releaseMenu();
  rowHeld = false;
  peerScope = 'all';
  closeDrawer();
  showBooks(false);
  el('layoutMenu').hidden = true;
  solo = '';
  deskSelection = null;
  linkedTab = 'peers';
  filtersShown = !!query || !['all', 'processes'].includes(sub);
  studioScrub = false;
  brushing = false;
  if (!pages[next]) return;
  const former = view;
  if (former === 'runs' && next !== 'runs') dropRunData();
  if (former === 'map' || next === 'map') resetMap();
  if (former === 'protection' && next !== former) closeProtection();
  clearTimeout(histTimer);
  view = next;
  resetReview(sub);
  filterOpen = false;
  adv = {};
  if (next !== 'explore') exSeq++;
  if (next === 'explore' && former !== 'explore' && !hasCustomExplore) {
    resetExplore();
  }
  hasCustomExplore = false;
  if (!inDesk()) for (const key of ['tape', 'inspector', 'deskFoot']) el(key).replaceChildren();
  el('content').scrollTop = 0;
  el('inspector').scrollTop = 0;
  scope = sub;
  page = 0;
  q = query;
  sortKey = '';
  filterApp = app;
  activeNote = 'all';
  historyData = null;
  hSeq++;
  if (!app) hType = 'connections';
  if ((next === 'signals' || app) && S) hSpan = S.retention;
  el('scroll').scrollTop = 0;
  sidebar();
  controls();
  render();
  if (view === 'explore') fetchExplore();
  if (view === 'settings') getRules();
  if (view === 'history' || view === 'signals') history();
  if (view === 'runs') fetchRuns(true);
  if (view === 'changes') {
    changeDay = null;
    fetchChanges(true);
  }
  if (view === 'map') fetchMap(true);
  if (view === 'protection' && next !== former) fileAction('scanStatus');
}
// A transition can take effect before the engine fails to read history.
function recordingState(action, live, error) {
  liveGraph = null;
  const state = { ...S, live, error, agentAccess: null };
  ivValidate(action, state);
  agentSnapshot(state);
  frozen = false;
  held = null;
  S = state;
  sidebar();
  if (windowsHost) postNative({
    id: ++ticket, action: 'trayText', text: live ? 'Sillage · Recording' : 'Sillage · Paused', live,
  });
}
let reading = false,
  mutating = false;
const holdingView = () => rowHeld || actionMenu || frozen || brushing || columnsBusy || splitBusy || studioScrub;
async function refresh(action = 'snapshot', params = {}, received = null) {
  const read = action === 'snapshot';
  let seq = latest;
  if (!received) {
    if (mutating) return;
    if (read && reading) return refreshGraph();
    // A hidden tick may be the only wake-up during a history write.
    if (read && (document.hidden || liveGraph || S?.now - S?.sample?.ts > 2 * S?.interval)) refreshGraph();
    if (['pause', 'resume', 'clear'].includes(action)) liveGraph = null;
    if (action === 'clear') {
      resetMap();
      resetRuns();
    }
    if (read) reading = true;
    else mutating = true;
    seq = ++latest;
  }
  try {
    const data = received ? received.data : await request(action, { span, ...params });
    if (seq !== latest) return;
    if (action === 'clear') {
      resetMap();
      resetRuns();
    }
    ivValidate(action, data);
    agentSnapshot(data);
    if (read && holdingView()) {
      held = data;
      return;
    }
    if (!read) {
      frozen = false;
      held = null;
    }
    const prevNew = S?.new;
    const first = !S,
      changed = S?.span !== data.span || S?.tick !== data.tick || Boolean(S?.sample) !== Boolean(data.sample);
    const prevTasks = S?.sample?.processes;
    if (cached.size && prevTasks && data.sample?.processes) {
      const ids = new Map(data.sample.processes.map((p) => [p.pid, p.lifetime || p.started]));
      for (const p of prevTasks) if ((p.lifetime || p.started) !== ids.get(p.pid) || !ids.has(p.pid)) cached.delete(p.pid);
    }
    if (data.sample?.ts < S?.sample?.ts) liveGraph = null;
    S = data;
    if (!graphTail().length) liveGraph = null;
    if (caseState && caseState.note.t < S.now - S.retention) {
      closeCase();
      el('caseInline')?.replaceChildren('Event expired.');
    }
    if (el('braveStatus')) el('braveStatus').textContent = braveStateLabel(S.brave||{});
    if (read && el('snapshotCount') && S.alertSnapshots) {
      el('snapshotCount').textContent = snapshotCount(S.alertSnapshots);
      document.querySelector('[data-act=clearSnapshots]').disabled = !S.alertSnapshots.count;
      for (const button of document.querySelectorAll('[data-act=snapshotMode]')) {
        const selected = button.dataset.val === S.alertSnapshots.mode;
        if (button.classList.contains('selected') === selected) continue;
        button.classList.toggle('selected', selected);
        button.setAttribute('aria-pressed', String(selected));
      }
    }
    updateCoverage();
    span = Math.min(span, S.retention);
    hSpan = Math.min(hSpan, S.retention);
    sidebar();
    if (first) restoreLayout(data.layout);
    if (first && document.querySelector('meta[name=macscope-review]')) {
      go('signals');
      return;
    }
    if (first || !read) controls();
    if (first || !read || (changed && ['overview', 'apps', 'flows', 'links'].includes(view))) render();
    // A queue refresh can mint a new evidence revision and eventually
    // evict the one pinned by the open investigation. Keep polling policy.
    const updateReview = view === 'signals' && !reviewBusy && (!inQueue() || !ivDialog.open) &&
      (prevNew !== S.new || reviewExpired());
    if ((first || !read || updateReview) && ['history', 'signals'].includes(view)) history();
    if (view === 'runs') fetchRuns(!read);
    if (view === 'changes') fetchChanges(!read);
    if (view === 'map') fetchMap(!read);
    if (action === 'clear') toast('History cleared. Monitoring paused.');
    return true;
  } catch (e) {
    if (seq === latest) {
      if (read && e.timeout && graphStatus()) return;
      toast(e.message);
      if (S && typeof e.live === 'boolean') return recordingState(action, e.live, e.message);
      el('status').textContent = 'Unavailable';
      el('status').className = 'paused';
    }
  } finally {
    if (!received) {
      if (read) reading = false;
      else mutating = false;
    }
  }
}
let histTimer;
function redo(search = false) {
  page = 0;
  el('scroll').scrollTop = 0;
  if (inDesk()) el('content').scrollTop = 0;
  if (view === 'history' || view === 'signals') {
    clearTimeout(histTimer);
    if (search) {
      hSeq++;
      histTimer = setTimeout(history, 190);
    } else history();
  } else render();
}
async function traceOpen(action) {
  if (labBusy) return;
  let generation = ++traceGen;
  labBusy = true;
  labError = '';
  controls();
  render();
  try {
    const result = await request(action);
    if (result && generation === traceGen) {
      lab = result;
      labTab = 'flows';
      if (view === 'lab') {
        q = '';
        page = 0;
      }
    }
  } catch (e) {
    labError = e.message;
  } finally {
    labBusy = false;
    if (view === 'lab') {
      controls();
      render();
    } else toast(labError || 'Packet lab is ready');
  }
}
async function dispatch(b) {
  let a = b.dataset.act,
    v = decode(b.dataset.val || '');
  if (S && a === 'agentManage') return agentOpen(b);
  if (S && a?.startsWith('transport')) return transportAction(a, v, b);
  if (S && (a === 'incident' || a?.startsWith('case'))) return caseAction(a,v,b);
  if (S && runActions.has(a)) return runAction(a, v);
  if (S && changeActions.has(a)) return changeAction(a, v);
  if (S && mapActions.has(a)) return mapAction(a, v);
  if (S && checkActions.has(a)) return checkAction(a, v);
  if (S && pvActions.has(a)) return pvAction(a, v);
  if (S && scanActions.has(a)) return fileAction(a);
  if (S && reviewActions.has(a)) return reviewAction(a, v, b);
  if (S && studioAction(a, v, b)) return;
  if (S && (await extraAction(a, v, b))) return;
  if (b.dataset.sort !== undefined) {
    if (inspect) return;
    let k = b.dataset.sort;
    sortDown =
      sortKey === k
        ? !sortDown
        : !['app', 'name', 'local', 'remote', 'proto', 'interface', 'state', 'kind'].includes(k);
    sortKey = k;
    page = 0;
    render();
    return;
  }
  if (a === 'nav' && S) {
    go(v);
    return;
  }
  if (!S) return;
  switch (a) {
    case 'pause':
    case 'resume':
      await refresh(a);
      break;
    case 'span':
      if (frozen) {
        toast('Return to live to change the timeline.');
        break;
      }
      span = +v;
      await refresh('snapshot');
      render();
      break;
    case 'scope':
      el('content').scrollTop = 0;
      scope = v;
      page = 0;
      controls();
      redo();
      break;
    case 'jump':
      if (v === 'processes') {
        go('apps', 'processes');
      } else go(v === 'online' ? 'apps' : 'flows', v);
      break;
    case 'inspect':
      if (rows[+v]?.type === 'totals') {
        hType = 'connections';
        filterApp = rows[+v].item.app;
        q = '';
        controls();
        redo();
      } else if (rows[+v]?.type === 'exploreApp') {
        refine({ app: rows[+v].item.app });
      } else if (rows[+v]?.type === 'destination') {
        refine({ remote: rows[+v].item.remote });
      } else if (rows[+v]?.type === 'result') {
        openDetail({ type: 'saved', item: rows[+v].item });
      } else openDetail(rows[+v]);
      break;
    case 'closeDrawer':
      closeDrawer();
      render();
      break;
    case 'detailApp':
      openDetail({ type: 'app', item: S.apps.find((a) => a.app === v) || { app: v } });
      break;
    case 'page':
      if (inDesk()) el('content').scrollTop = 0;
      page = Math.max(0, page + Number(v));
      el('scroll').scrollTop = 0;
      if (['history', 'signals'].includes(view)) history();
      else render();
      break;
    case 'dpage':
      drawerPage = Math.max(0, drawerPage + Number(v));
      render();
      break;
    case 'dtab':
      drawerTab = v;
      drawerPage = 0;
      render();
      break;
    case 'appHistory':
    case 'processHistory':
      hType = a === 'appHistory' ? 'connections' : 'processes';
      go('history', 'all', v);
      break;
    case 'htype':
      hType = v;
      controls();
      redo();
      break;
    case 'notes':
      activeNote = v;
      controls();
      redo();
      break;
    case 'unfilter':
      filterApp = '';
      controls();
      redo();
      break;
    case 'refreshHistory':
      reviewEvidence = null;
      history();
      break;
    case 'review': {
      let [id, value] = v.split(':');
      undoReview = null;
      await request('review', { note: Number(id), value: !!Number(value) });
      await refresh();
      if (view === 'explore') fetchExplore();
      else if (view === 'signals') history();
      else if (inDesk()) {
        const n = S.signals.find((n) => n.id === Number(id));
        if (n) n.reviewed = +value;
        paintSide();
      }
      break;
    }
    case 'snapshotMode':
    case 'clearSnapshots': {
      const clear = a === 'clearSnapshots';
      if (mutating || !S.alertSnapshots || (!clear && v === S.alertSnapshots.mode)) break;
      let prompt;
      if (clear)
        prompt = 'Permanently delete all saved snapshots? Alerts, other history and your snapshot setting stay unchanged.';
      else if (v === 'details')
        prompt = 'Save process names, PIDs, listening ports and public IPs with future alerts? These details can outlast individual connection records. Snapshots exclude browser hostnames and file paths.';
      else if (v === 'off')
        prompt = 'Stop saving snapshots and permanently delete all existing snapshots? Alerts and other history will remain.';
      else if (S.alertSnapshots.mode === 'details')
        prompt = 'Switch to Totals and permanently delete snapshots saved in Details mode? Alerts and other history will remain.';
      if (prompt && !confirm(prompt)) break;
      if (await refresh('alertSnapshots', clear ? { clear: true } : { mode: v })) {
        document.querySelector('[data-act=snapshotMode][aria-pressed=true]')?.focus({ preventScroll: true });
        if (clear) toast('Snapshots cleared. Alerts and other history remain.');
      }
      break;
    }
    case 'retention':
      if (+v === S.retention) break;
      if (
        +v < S.retention &&
        !confirm(
          'Permanently remove activity older than the new history window?' +
            (S.alertSnapshots ? ' This deletes any snapshot whose flagged minute starts before the new window.' : '') +
            (S.retention < 604800 ? '' : ' This also erases the daily record for Changes and provider history.') +
            (S.providerEnabled ? ' Provider checks pause until you choose seven days again.' : ''),
        )
      )
        return;
      if (+v === 604800 && S.providerEnabled &&
          !confirm('Choosing seven days will resume provider checks. Sillage sends small test messages to your router, provider and companies your apps use. Continue?'))
        return;
      resetExplore();
      historyData = null;
      undoReview = null;
      resetReview();
      await refresh('retention', { seconds: +v });
      break;
    case 'clear':
      if (mutating) {
        toast('Wait for the current change to finish before clearing history.');
        return;
      }
      if (
        !confirm(
          'Permanently delete all Sillage history, the daily record for Changes, alerts, snapshots, recorded runs, pins and saved views, discard the open trace and pause monitoring? The original capture file stays unchanged.',
        )
      )
        return;
      held = null;
      frozen = false;
      deskSelection = null;
      solo = '';
      el('inspector').innerHTML = '';
      el('tape').innerHTML = '';
      el('deskFoot').innerHTML = '';
      resetExplore();
      crumbReset();
      undoReview = null;
      resetReview();
      cached.clear();
      traceGen++;
      lab = null;
      labError = '';
      historyData = null;
      inspect = null;
      await refresh('clear');
      break;
    case 'labTab':
      labTab = v;
      controls();
      redo();
      break;
    case 'import':
    case 'sample':
      traceOpen(a === 'import' ? 'pickTrace' : 'demoTrace');
      break;
    case 'forget':
      lab = null;
      q = '';
      page = 0;
      labError = '';
      controls();
      render();
      break;
  }
}
document.addEventListener('click', (e) => {
  let b = e.target.closest('[data-act],[data-sort]');
  // Letting go of selected text inside a row is not a click on the row.
  if (b && !b.matches('button') && !getSelection().isCollapsed) return;
  if (b && !b.disabled) dispatch(b).catch((e) => toast(e.message));
});
el('shade').onclick = () => {
  closeDrawer();
  render();
};
document.addEventListener('keydown', (e) => {
  if (caseDialog.open || transportDialog.open || ivDialog.open || agentDialog.open) return;
  if (paletteKeys(e) || reviewKeys(e)) return;
  if (e.key === 'Escape' && inspect) {
    closeDrawer();
    render();
  }
  if (e.key === 'Enter' && e.target.matches('tr[data-act],th[data-sort],.signal[data-act]')) e.target.click();
  if ((e.metaKey || (windowsHost && e.ctrlKey)) && e.key.toLowerCase() === 'f' && !inspect) {
    e.preventDefault();
    if (inDesk()) {
      if (view === 'links') go('flows');
      filtersShown = true;
      controls();
    } else if (!el('search')) go('flows');
    el('search')?.focus();
  }
});
document.addEventListener('input', (e) => {
  if (e.target.id === 'search') {
    q = e.target.value.trim();
    redo(true);
  }
});
document.addEventListener('change', (e) => {
  if (e.target.id === 'window') {
    hSpan = +e.target.value;
    redo();
  }
});
window.addEventListener('resize', () => {
  chart();
  el('tip').hidden = true;
});
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refresh();
});
installHotkeys();
mountNavigation();
sidebar();
refresh();
setInterval(() => {
  if (!document.hidden) refresh();
}, 3000);
