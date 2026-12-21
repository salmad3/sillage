let splitBusy = false,
  splitSize = 31,
  appLens = 'all',
  openVitals = '',
  openAlert = 0;
const systemDark = matchMedia('(prefers-color-scheme: dark)');
function applyInk() {
  const mode = S?.appearance || 'system';
  const scheme = mode === 'system' ? (systemDark.matches ? 'dark' : 'light') : mode;
  document.documentElement.dataset.ink = scheme;
}
function labelArrow(action, label, v) {
  return `<button data-act="${action}" data-val="${encode(v)}" class="editorial">${esc(label)}${icon('arrow-up-right')}</button>`;
}
function diagram(kind) {
  const dot = (x, y, hot = false, r = 2.3) =>
    `<circle cx="${x}" cy="${y}" r="${r}" fill="var(--${hot ? 'accent' : 'bg'})" stroke="var(--${hot ? 'accent' : 'ink2'})"/>`;
  const part = (p, hot = false) => `<path d="${p}" stroke="var(--${hot ? 'accent' : 'ink2'})"/>`;
  let g = '';
  if (kind === 'listen') {
    g =
      part('M4 13H15C24 13 22 4 31 4H48 M15 13H48 M15 13C24 13 22 22 31 22H48') +
      part('M4 13H15C24 13 22 4 31 4H38', true) +
      dot(4, 13) +
      dot(48, 4, true) +
      dot(48, 13) +
      dot(48, 22);
  } else if (kind === 'cpu' || kind === 'ram') {
    g =
      part('M2 16H9V10H16V16H23V4H30V16H37V10H44V16H51 M2 22H51') +
      part('M23 16V4H30V16', true) +
      dot(26.5, 4, true, 1.6);
  } else if (['upload', 'burst'].includes(kind)) {
    g =
      part('M3 20H13Q16 20 17 16L20 10L24 21L31 3L37 20H49') +
      part('M24 21L31 3L37 20', true) +
      dot(3, 20) +
      dot(31, 3, true, 1.8) +
      dot(49, 20);
  } else if (kind === 'spread' || kind === 'first') {
    g =
      part('M4 4H8C16 4 16 13 25 13H48 M4 13H25 M4 22H8C16 22 16 13 25 13 M25 13L30 8L35 13L30 18Z') +
      dot(4, 4) +
      dot(4, 13) +
      dot(4, 22) +
      dot(48, 13) +
      dot(30, 13, true);
  } else {
    g =
      part('M4 13Q4 5 13 5H39Q48 5 48 13Q48 21 39 21H13Q4 21 4 13 M28 18L24 21L28 24') +
      part('M5 9Q7 5 13 5H29M25 2L29 5L25 8', true) +
      dot(4, 13) +
      dot(48, 13) +
      dot(16, 5, true, 1.7);
  }
  return `<svg aria-hidden="true" class="diagram" viewBox="0 0 53 26" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none">${g}</svg>`;
}
function showBooks(show) {
  el('savedList').hidden = !show;
  el('bookmarks').classList.toggle('sel', show);
}
function installStudio() {
  applyInk();
  systemDark.addEventListener('change', applyInk);
  installBench();
  document.addEventListener('pointerdown', (e) => {
    if (!e.target.closest('#bookmarks,#savedList')) showBooks(false);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') showBooks(false);
  });
  document.fonts.ready.then(() => {
    if (S) chart();
  });
}
function meter(p) {
  const width = 102,
    pos = Number.isFinite(p) ? Math.round(cl(p, 0, 1) * width) : 0;
  return `<svg class="tickmeter" viewBox="0 0 110 21" role="presentation"><path d="M4 10.5H106" stroke="var(--line)"/>${Array.from({ length: 13 }, (_, i) => `<path d="M${4 + (width * i) / 12} ${i % 3 ? 8 : 6}V${i % 3 ? 13 : 15}" stroke="var(--stroke)"/>`).join('')}<path d="M4 10.5H${4 + pos}" stroke="var(--ink2)"/><circle cx="${pos + 4}" cy="10.5" r="2.7" fill="var(--accent)"/></svg>`;
}
function vitalList() {
  const s = S.sample,
    m = s.system,
    h = s.health || {},
    ms = (v) => (v == null || !h.samples ? '—' : Number(v).toFixed(v < 10 ? 1 : 0) + ' ms');
  const xs = S.series.slice(-30);
  const trend = (k) =>
    spark(
      xs.map((p) => ({ down: p[k], up: 0 })),
      110,
      22,
    );
  const rtt = ms(h.rtt);
  const retransNote = s.sources?.retrans === false
    ? 'Retransmission counters unavailable. '
    : windowsHost
      ? 'Bytes resent since the last poll across ' + N(s.flows.filter((f) => f.dretrans != null).length) + ' measured TCP sockets. '
      : 'New retransmissions since the last poll. ';
  const data = [
    [
      'cpu',
      'CPU',
      trend('cpu'),
      pct(m.cpu),
      m.cores + ' logical cores · per-process CPU can exceed 100%.',
      btn('jump', 'Processes', 'arrow-up-right', 'ghost', 'processes'),
    ],
    [
      'ram',
      'Memory',
      meter(m.usedRam / m.ram),
      byte(m.usedRam),
      byte(m.ram) + ' installed · ' + pct((100 * m.usedRam) / m.ram) + ' in use.',
      link('nav', 'Applications', 'apps'),
    ],
    [
      'peers',
      'Peers',
      trend('peers'),
      N(s.peers),
      N(s.online) + ' apps with a peer · ' + N(s.processes.length) + ' processes visible.',
      link('jump', 'Connected sockets', 'peers'),
    ],
    [
      'listen',
      'Listening',
      diagram('listen'),
      N(s.listeners),
      'TCP sockets accepting connections. Some may only be reachable locally.',
      link('jump', 'Listeners', 'listen'),
    ],
    [
      'rtt',
      'Round trip',
      diagram('rtt'),
      rtt,
      'Median of ' + N(h.samples) + ' socket readings · 95th percentile ' + ms(h.p95) + '.',
      link('nav', 'Connections', 'flows'),
    ],
    [
      'errors',
      'Retransmitted',
      diagram('spread'),
      s.sources?.retrans === false ? '—' : byte(h.retrans),
      retransNote +
        'Physical interface errors in this sample · ' +
        N(h.rxErrors + h.txErrors) +
        '.',
      link('nav', 'Interfaces', 'links'),
    ],
  ];
  return `<section class="vitalList"><div class="standardHead">${labelArrow('nav', 'System', 'links')}<small>${N(s.processes.length)} processes</small></div>${data.map(([k, label, g, v, description, action]) => `<details data-vital="${k}" ${k === openVitals ? 'open' : ''} name="vitals"><summary><span>${label}</span>${g}<strong>${esc(v)}</strong></summary><div class="vitalBody"><small>${esc(description)}</small>${action}</div></details>`).join('')}</section>`;
}
function studioAlerts() {
  const items = S.signals.slice(0, 7);
  const leading = labelArrow('nav', 'Alerts', 'signals');
  return `<section class="alertLedger"><div class="standardHead">${leading}${link('rulesPage', 'Rules')}</div>${items.length ? items.map((n) => `<details data-alert="${n.id}" name="alerts" ${openAlert === n.id ? 'open' : ''}><summary>${diagram(n.kind)}<div><h3>${esc(n.title)}</h3><small>${esc(n.app)}${n.reviewed ? ' · reviewed' : ''}</small></div><time>${ts(n.t, false, false)}</time></summary><div class="vitalBody"><small>${esc(n.body)}</small><div class="row">${link('incident', 'Investigate', n.id)}${btn('review', n.reviewed ? 'Undo review' : 'Review', 'check', 'ghost', n.id + ':' + Number(!n.reviewed))}</div></div></details>`).join('') : `<div class="noneYet">${diagram('rtt')}<span>No alerts recorded</span></div>`}</section>`;
}
