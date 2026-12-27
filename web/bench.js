let deskSelection = null,
  linkedTab = 'peers',
  filtersShown = false,
  solo = '',
  deskIndex = 0,
  deskRefresh = false;
const defaultLayout = {
  tracks: ['down', 'up'],
  pane: 'selection',
  split: 34,
  height: 248,
  project: 'mesh',
  dense: true,
};
let layout = { ...defaultLayout },
  layoutSeq = 0;
const inDesk = () => ['overview', 'apps', 'flows', 'links'].includes(view);
const glyph = (a, ic, label, v = '', cls = '') =>
  btn(a, '', ic, cls, v, 'title="' + esc(label) + '" aria-label="' + esc(label) + '"');
const trackNames = { down: 'Download', up: 'Upload', cpu: 'CPU', peers: 'Peers' };
function restoreLayout(data) {
  layout = data || { ...defaultLayout };
  projection = layout.project;
  applyDeskSize();
}
function applyDeskSize() {
  const host = el('scroll');
  host.style.setProperty('--sideWidth', layout.split + '%');
  const cap = Math.max(125, host.clientHeight - 225);
  host.style.setProperty(
    '--tapeHeight',
    cl(
      layout.height === defaultLayout.height && host.clientHeight < 660
        ? host.clientHeight * 0.355
        : layout.height,
      Math.min(cap, 66 + layout.tracks.length * 45),
      cap,
    ) + 'px',
  );
  host.classList.toggle('wideDesk', layout.pane === 'hidden');
  host.classList.toggle('dense', layout.dense);
  for (const [id, value, unit] of [['sash', layout.split, '%'], ['timeSash', layout.height, ' pixels']]) {
    el(id).setAttribute('aria-valuenow', value);
    el(id).setAttribute('aria-valuetext', value + unit);
  }
}
async function saveLayout() {
  const seq = ++layoutSeq;
  try {
    let result = await request('layout', { layout: { ...layout } });
    if (seq === layoutSeq && result?.tracks) S.layout = result;
  } catch (e) {
    toast('Could not save layout. ' + e.message);
  }
}
function layoutMenu() {
  const labels = { selection: 'Selection', system: 'System', alerts: 'Review', hidden: 'Off' };
  const check = (k, label, val, checked) =>
    `<button role="menuitemcheckbox" aria-checked="${checked}" data-act="${k}" data-val="${val}">${checked ? icon('check') : '<i></i>'}${esc(label)}</button>`;
  el('layoutMenu').innerHTML = `<div class="menuBlock"><h3>Time tracks</h3>${Object.entries(trackNames)
    .map(([k, n]) => check('setTrack', n, k, layout.tracks.includes(k)))
    .join('')}</div><div class="menuBlock"><h3>Right pane</h3>${Object.entries(labels)
    .map(([k, n]) => check('pane', n, k, k === layout.pane))
    .join(
      '',
    )}</div><div class="menuBlock">${check('density', 'Compact rows', '', layout.dense)}${check('projection', 'Chart surface', projection === 'mesh' ? 'flat' : 'mesh', projection === 'mesh')}</div><div class="menuBlock">${btn('layoutReset', 'Reset layout', 'rotate-ccw')}</div>`;
}
function deskControls() {
  const tab = view === 'links' || view === 'flows' ? view : scope === 'processes' ? 'processes' : 'apps';
  const names = { apps: 'Applications', flows: 'Connections', processes: 'Processes', links: 'Interfaces' };
  const tabs = Object.entries(names)
    .map(([k, l]) => btn('deskTab', l, '', tab === k ? 'active' : '', k, `aria-pressed="${tab === k}"`))
    .join('');
  const filters = tab !== 'links';
  const active = filterCount() || q || !['all', 'processes'].includes(scope);
  const actions =
    (filters
      ? glyph(
          'deskFilter',
          'list-filter',
          'Search and filter this table',
          '',
          active || filtersShown ? 'highlight' : '',
        ) + glyph('saveView', 'bookmark-plus', 'Save current view')
      : '') + glyph('exportPage', 'download', 'Save this page as CSV');
  let search = '';
  if (filters && filtersShown) {
    const query = `<label class="search">${icon('search')}<input id="search" type="search" aria-label="Search table" placeholder="${tab === 'flows' ? 'App, IP, port, PID' : 'Name or PID'}" autocomplete="off" value="${esc(q)}"></label>`;
    const options =
      tab === 'apps'
        ? { all: 'All', online: 'Connected', busy: 'Transferring', pins: 'Pinned' }
        : tab === 'flows'
          ? {
              all: 'All',
              peers: 'Peers',
              internet: 'Public',
              listen: 'TCP listen',
              tcp: 'TCP',
              udp: 'UDP',
              ...(!windowsHost ? { bound: 'UDP bound' } : {}),
            }
          : null;
    search = `<div class="filters">${query}${options ? segments('scope', options, scope) : ''}${tab === 'flows' ? glyph('moreFilters', 'sliders-horizontal', 'Advanced filters', '', filterOpen ? 'highlight' : '') : ''}${glyph('clearFilters', 'x', 'Clear and close filters')}</div>${tab === 'flows' ? filterPanel() : ''}`;
  }
  el('controls').innerHTML = `<div class="deskTabs"><div>${tabs}</div><div>${actions}</div></div>${search}`;
}
function inspectorMarkup(obj) {
  if (!obj) return unreadable('No selection', 'Select a table row for details.', 'panel-right');
  const { item: r, type } = obj;
  const head = `<div class="selectedName">${type === 'app' ? appGlyph(r) : ''}<strong class="clip" title="${esc(r.app || r.name)}">${esc(r.app || r.name)}</strong>${type === 'app' ? glyph('pin', pinned(r.app) ? 'pin-off' : 'pin', pinned(r.app) ? 'Unpin' : 'Pin app', r.app) : ''}${glyph('expandItem', 'maximize-2', 'Open full inspector')}</div>${r.app ? appPriority(r.app, true) : ''}`;
  const show = (a, b) => `<div class="sideStat"><small>${esc(a)}</small><span>${esc(b)}</span></div>`;
  const peer = (r) =>
    `<button class="peerRow" data-act="peerDetail" data-val="${S.sample.flows.indexOf(r)}"><span class="clip" title="${esc(endpoint(r))}">${esc(r.peer ? endpoint(r) : local(r))}</span><small>${esc(r.service || r.proto)}</small><span>${liveRates(r.up + r.down, 'rates', r)}</span></button>`;
  const flows = S.sample.flows
    .filter((f) => {
      if (type === 'link') return f.interface === r.name;
      if (type === 'app') return f.app === r.app;
      return f.pid === r.pid && (!windowsHost || (f.lifetime && f.lifetime === r.lifetime));
    })
    .sort((a, b) => b.up + b.down - a.up - a.down);
  const visibleFlows =
    type === 'app' && peerScope !== 'all' ? flows.filter((f) => peerClass(f) === peerScope) : flows;
  const list =
    visibleFlows.map(peer).join('') ||
    '<small class="sideHint">' +
      (peerScope !== 'all' && type === 'app'
        ? 'Nothing in this scope at the last sample. Select All to reset.'
        : sourceAvailable('network')
          ? 'No visible sockets'
          : 'Socket data unavailable') +
      '</small>';
  const ip = r.remote && r.scope !== 'Any';
  if (type === 'link')
    return (
      head +
      kv([
        ['Type', r.kind],
        ['Received', byte(r.rx)],
        ['Sent', byte(r.tx)],
        ['Errors', N(interfaceErrors(r))],
      ]) +
      `<h3 class="sideHeading">Sockets · ${flows.length}</h3>` +
      list
    );
  const exploreButton = labelArrow('focusApp', 'Investigate', r.app);
  if (type === 'flow')
    return (
      head +
      `<div class="quickActions">${exploreButton}${ip ? labelArrow('focusIP', 'Trace IP', r.remote) : ''}</div>` +
      kv([
        ['Process', r.name + ' · ' + r.pid],
        ['Local', local(r)],
        ['Remote', ip ? endpoint(r) : 'No fixed peer'],
        ['Interface', r.interface || (windowsHost ? 'Unassigned' : 'Any')],
        ...(r.status ? [['Counters', r.status]] : []),
        ['State', r.state],
        ['Round trip', socketRTT(r.rtt)],
        ['Observed in', r.observed === false ? '—' : byte(r.seenRx)],
        ['Observed out', r.observed === false ? '—' : byte(r.seenTx)],
        ['Retransmitted', byte(r.retrans)],
      ]) +
      btn('expandItem', 'Process and signature', 'fingerprint', 'ghost')
    );
  if (type === 'process')
    return (
      head +
      `<div class="quickActions">${exploreButton}${labelArrow('expandItem', 'Process family', '')}</div>` +
      kv([
        ['Executable', r.name],
        ['PID', r.pid],
        ['Parent', r.ppid],
        ['Started', ts(r.started, true)],
        ['Resident', r.rssKnown === false ? '—' : byte(r.rss)],
        ['CPU', r.cpuKnown === false ? '—' : pct(r.cpu)],
      ]) +
      `<h3 class="sideHeading">Sockets · ${flows.length}</h3>` +
      list
    );
  const processes = S.sample.processes.filter((p) => p.app === r.app).sort((a, b) => b.cpu - a.cpu);
  const alerts = S.signals.filter((n) => n.app === r.app);
  const tabs = segments(
    'linkedTab',
    { peers: 'Sockets ' + flows.length, processes: 'Processes ' + processes.length, alerts: 'Alerts' },
    linkedTab,
  );
  const procs = processes
    .map(
      (p) =>
        `<button data-act="relative" data-val="${p.pid}" class="peerRow"><span class="clip">${esc(p.name)}</span><small>${p.pid}</small><span>${pct(p.cpu)}</span></button>`,
    )
    .join('');
  const notices =
    alerts
      .map(
        (n) =>
          `<button class="incidentLine" data-act="incident" data-val="${n.id}"><span>${esc(n.title)}</span><small>${ts(n.t)}</small></button>`,
      )
      .join('') || '<small class="sideHint">No matches among recent alerts.</small>';
  const observed = flows.filter((f) => f.peer),
    addresses = new Set(observed.map((f) => f.remote)),
    pub = new Set(observed.filter((f) => f.scope === 'Internet').map((f) => f.remote)),
    out = observed.reduce((sum, f) => sum + (f.seenTx || 0), 0);
  const summary = `<div class="appStats">${show('Distinct IPs', sourceAvailable('network') ? N(addresses.size) : '—')}${show('Public IPs', sourceAvailable('network') ? N(pub.size) : '—')}${show('Observed out', sourceAvailable('network') && (!windowsHost || observed.some((f) => f.observed)) ? byte(out) : '—')}</div>`;
  const focus = btn(
    'solo',
    solo === r.app ? 'Show totals' : 'Isolate traffic',
    'scan-line',
    solo ? 'highlight' : 'ghost',
    r.app,
  );
  return (
    head +
    summary +
    `<div class="quickActions">${focus}${exploreButton}</div><div class="linkedTabs">${tabs}</div>` +
    (linkedTab === 'peers'
      ? networkOverview(flows) +
        `<div class="peerRow titles"><small>Endpoint</small><small>Type</small><small>Total rate</small></div>` +
        list
      : linkedTab === 'processes'
        ? procs
        : notices + link('appAlerts', 'Review this app', r.app))
  );
}
function rowId(o) {
  const r = o.item;
  return o.type === 'app'
    ? r.app
    : o.type === 'link'
      ? r.name
      : o.type === 'flow'
        ? [r.pid, r.started, r.id, local(r), endpoint(r), r.proto].join('|')
        : r.pid + '|' + (r.lifetime || r.started);
}
function paintSide() {
  const box = el('inspector'),
    old = box.scrollTop;
  if (layout.pane === 'hidden') {
    box.innerHTML = '';
    return;
  }
  const top = `<div class="deskTabs"><div>${Object.entries({
    selection: 'Inspector',
    system: 'System',
    alerts: 'Review',
  })
    .map(([k, v]) => btn('pane', v, '', layout.pane === k ? 'active' : '', k, 'aria-pressed="' + (layout.pane === k) + '"'))
    .join('')}</div>${glyph('pane', 'panel-right-close', 'Hide inspector', 'hidden')}</div>`;
  box.innerHTML =
    top +
    (layout.pane === 'system'
      ? vitalList()
      : layout.pane === 'alerts'
        ? compactReview()
        : inspectorMarkup(rows[deskIndex]));
  box.scrollTop = old;
  for (const node of box.querySelectorAll('details'))
    node.ontoggle = () => {
      if (node.isConnected) {
        openVitals = box.querySelector('[data-vital][open]')?.dataset.vital || '';
        openAlert = Number(box.querySelector('[data-alert][open]')?.dataset.alert || 0);
      }
    };
}
function markDeskRow(tr, current) {
  tr.classList.toggle('chosen', current);
  if (current) tr.setAttribute('aria-current', 'true');
  else tr.removeAttribute('aria-current');
}
function selectRow(i, focus = false) {
  const current = rows[i];
  if (!current) return;
  if (deskSelection !== rowId(current)) peerScope = 'all';
  deskIndex = i;
  deskSelection = rowId(current);
  const box = el('content');
  for (const tr of box.querySelectorAll('tbody tr')) markDeskRow(tr, +tr.dataset.val === i);
  if (layout.pane !== 'selection') {
    layout.pane = 'selection';
    applyDeskSize();
    saveLayout();
  }
  el('inspector').scrollTop = 0;
  paintSide();
  if (solo && current.type === 'app') {
    solo = current.item.app;
    mountTape();
    chart();
    paintSide();
  }
  if (focus) {
    let tr = box.querySelector('tr[data-val="' + i + '"]');
    tr?.focus({ preventScroll: true });
    tr?.scrollIntoView({ block: 'nearest' });
  }
}
function mountStudio() {
  applyDeskSize();
  el('scroll').classList.toggle('waiting', !S.sample);
  if (!S.sample) {
    for (let id of ['inspector', 'tape', 'deskFoot']) el(id).innerHTML = '';
    return;
  }
  const n = el('content').querySelectorAll('tr[data-act=inspect]').length;
  let i = deskSelection === null ? 0 : rows.slice(0, n).findIndex((o) => rowId(o) === deskSelection);
  if (i < 0) {
    i = 0;
    deskSelection = null;
    peerScope = 'all';
    solo = '';
  }
  deskIndex = n ? i : -1;
  if (n && deskSelection === null) deskSelection = rowId(rows[i]);
  if (n && layout.pane === 'selection') {
    const tr = el('content').querySelector('tr[data-val="' + i + '"]');
    if (tr) markDeskRow(tr, true);
  }
  const m = S.sample.system,
    h = S.sample.health;
  const status = (key, name, value) =>
    `<button data-act="stat" data-val="${key}"><span>${name}</span>${esc(value)}</button>`;
  el('deskFoot').innerHTML =
    status('system', 'CPU', pct(m.cpu)) +
    status('ram', 'Memory', byte(m.usedRam)) +
    status('rtt', 'Median RTT', h?.rtt != null ? h.rtt + ' ms' : '—') +
    status('peers', 'Peers', sourceAvailable('network') ? N(S.sample.peers) : '—') +
    status('listen', 'TCP listen', sourceAvailable('network') ? N(S.sample.listeners) : '—') +
    status('processes', 'Processes', sourceAvailable('processes') ? N(S.sample.processes.length) : '—') +
    `<span>${S.live ? 'Sampled' : 'Last sample'} ${ts(S.sample.ts)}</span>`;
  paintSide();
  mountTape();
}
function changeLayout(settings) {
  Object.assign(layout, settings);
  projection = layout.project;
  applyDeskSize();
  if (inDesk()) render();
  else if (el('rules')) render();
  if (!el('layoutMenu').hidden) layoutMenu();
  saveLayout();
}
function studioAction(a, v, b) {
  switch (a) {
    case 'arrange':
      el('layoutMenu').hidden = !el('layoutMenu').hidden;
      layoutMenu();
      break;
    case 'layoutReset':
      solo = '';
      changeLayout({ ...defaultLayout });
      break;
    case 'setTrack': {
      const tracks = Object.keys(trackNames).filter((k) =>
        k === v ? !layout.tracks.includes(k) : layout.tracks.includes(k),
      );
      if (!tracks.length) {
        toast('Keep at least one track visible.');
        break;
      }
      solo = '';
      changeLayout({ tracks });
      break;
    }
    case 'pane':
      changeLayout({ pane: v });
      break;
    case 'density':
      changeLayout({ dense: !layout.dense });
      break;
    case 'projection':
      changeLayout({ project: v });
      break;
    case 'bookmarks':
      showBooks(el('savedList').hidden);
      break;
    case 'deskTab':
      go(v === 'processes' ? 'apps' : v, v === 'processes' ? 'processes' : 'all');
      break;
    case 'deskFilter':
      filtersShown = !filtersShown;
      controls();
      if (filtersShown) el('search')?.focus();
      break;
    case 'clearFilters':
      go(view, scope === 'processes' ? 'processes' : 'all');
      break;
    case 'peerScope':
      peerScope = v;
      paintSide();
      el('inspector').querySelector('[data-act=peerScope][aria-pressed=true]')?.focus({ preventScroll: true });
      break;
    case 'linkedTab':
      linkedTab = v;
      paintSide();
      break;
    case 'peerDetail': {
      let item = S.sample.flows[+v];
      if (item) openDetail({ type: 'flow', item });
      break;
    }
    case 'appAlerts':
      go('signals', 'all', v);
      break;
    case 'solo':
      solo = solo === v ? '' : v;
      if (solo) deskSelection = solo;
      mountTape();
      chart();
      paintSide();
      break;
    case 'expandItem':
      if (rows[deskIndex]) openDetail(rows[deskIndex]);
      break;
    case 'inspect':
      if (!inDesk() || inspect || !b.closest('#content') || layout.pane === 'hidden') return false;
      selectRow(+v);
      break;
    case 'stat':
      if (['processes', 'peers', 'listen'].includes(v)) {
        go(v === 'processes' ? 'apps' : 'flows', v);
        break;
      }
      openVitals = v === 'system' ? 'cpu' : v;
      changeLayout({ pane: 'system' });
      break;
    case 'trackPeak':
      inspectTrack(v);
      break;
    default:
      return false;
  }
  return true;
}
function installBench() {
  document.addEventListener('pointerdown', (e) => {
    if (!e.target.closest('#layoutMenu,[data-act=arrange]')) el('layoutMenu').hidden = true;
  });
  document.addEventListener(
    'keydown',
    (e) => {
      if (e.key === 'Escape') el('layoutMenu').hidden = true;
      if (!inDesk() || inspect || !e.target.matches('#content tr[data-act]')) return;
      if (e.key === 'Enter' || e.key === ' ') {
        e.stopImmediatePropagation();
        e.preventDefault();
        openDetail(rows[+e.target.dataset.val]);
      }
      if (['ArrowUp', 'ArrowDown'].includes(e.key)) {
        e.preventDefault();
        selectRow(
          cl(
            +e.target.dataset.val + (e.key === 'ArrowDown' ? 1 : -1),
            0,
            el('content').querySelectorAll('tbody tr').length - 1,
          ),
          true,
        );
      }
    },
    true,
  );
  el('content').addEventListener('dblclick', (e) => {
    const target = e.target.closest('tr[data-act]');
    if (!inDesk() || !target || inspect || e.target.closest('button')) return;
    openDetail(rows[+target.dataset.val]);
  });
  for (const id of ['sash', 'timeSash']) {
    const divider = el(id),
      vert = id === 'sash',
      key = vert ? 'split' : 'height',
      min = vert ? 23 : 120,
      max = vert ? 52 : 620;
    divider.setAttribute('aria-valuemin', min);
    divider.setAttribute('aria-valuemax', max);
    const set = (n) => {
      layout[key] = cl(Math.round(n), min, max);
      applyDeskSize();
      chart();
    };
    divider.onpointerdown = (e) => {
      if (e.button !== 0) return;
      e.preventDefault();
      splitBusy = true;
      divider.setPointerCapture(e.pointerId);
    };
    divider.onpointermove = (e) => {
      if (!splitBusy || !divider.hasPointerCapture(e.pointerId)) return;
      const r = el('scroll').getBoundingClientRect();
      set(vert ? ((r.right - e.clientX) * 100) / r.width : e.clientY - r.top);
    };
    divider.onpointerup =
      divider.onpointercancel =
      divider.onlostpointercapture =
        () => {
          if (splitBusy) {
            splitBusy = false;
            saveLayout();
          }
        };
    divider.ondblclick = () => {
      set(defaultLayout[key]);
      saveLayout();
    };
    divider.onkeydown = (e) => {
      if (!['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home'].includes(e.key)) return;
      e.preventDefault();
      set(
        e.key === 'Home'
          ? defaultLayout[key]
          : layout[key] + (vert ? 1 : 8) * (['ArrowLeft', 'ArrowDown'].includes(e.key) ? 1 : -1),
      );
      saveLayout();
    };
  }
  window.addEventListener('resize', () => {
    if (inDesk()) {
      applyDeskSize();
      chart();
    }
  });
}
