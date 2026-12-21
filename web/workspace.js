// Keep actions bound to a row identity. A live resort must never change the
// target while the pointer is down or while a contextual menu is open.
let rowHeld = false,
  actionMenu = null,
  peerScope = 'all';
const sourceAvailable = (kind) => {
  const src = S?.sample?.sources;
  if (!src) return !!S?.sample;
  return kind === 'physical'
    ? src.interfaces !== false && src.physicalRates !== false
    : kind === 'rates'
      ? src.network !== false && src.networkRates !== false
      : src[kind] !== false;
};
function releaseMenu(restore = false) {
  if (!actionMenu) return;
  const { host, row } = actionMenu;
  actionMenu = null;
  host.remove();
  row?.classList.remove('acting');
  if (restore && row?.isConnected) row.focus({ preventScroll: true });
}
function openRowActions(row, event) {
  const obj = rows[Number(row.dataset.val)];
  if (!obj || !inDesk() || inspect || !el('modal').hidden) return;
  releaseMenu();
  showBooks(false);
  el('layoutMenu').hidden = true;
  const a = obj.item;
  const host = document.createElement('section');
  host.id = 'actionsMenu';
  host.setAttribute('role', 'menu');
  host.setAttribute('aria-label', 'Row actions');
  const actions = [],
    name = a.app || a.name;
  const add = (label, ic, run, shortcut = '') => {
    const i = actions.push(run) - 1;
    return `<button role="menuitem" data-choice="${i}">${icon(ic)}${esc(label)}<kbd>${esc(shortcut)}</kbd></button>`;
  };
  let content =
    `<div class="actionTitle clip">${esc(name)}</div>` +
    add('Open inspector', 'panel-right-open', () => openDetail(obj), '↵');
  if (a.app) {
    if (obj.type === 'app')
      content += add(solo === a.app ? 'Show network totals' : 'Isolate traffic', 'scan-line', () => {
        selectRow(Number(row.dataset.val));
        if (solo !== a.app || wasSolo) studioAction('solo', a.app);
      });
    content +=
      add('Investigate activity', 'scan-search', () => launchExplore({ app: a.app })) +
      add('Review events', 'flag', () => go('signals', 'all', a.app)) +
      add('Connection history', 'history', () => go('history', 'all', a.app));
    if (a.peer && a.remote)
      content += add('Investigate this IP', 'globe', () => launchExplore({ remote: a.remote }));
    content += '<hr>' + add(pinned(a.app) ? 'Unpin app' : 'Pin app', 'pin', () => extraAction('pin', a.app));
  }
  const wasSolo = solo === a.app;
  const value =
    obj.type === 'flow' ? (a.peer ? endpoint(a) : local(a)) : obj.type === 'process' ? String(a.pid) : name;
  content += add(
    'Copy ' + ({ flow: 'endpoint', process: 'PID', app: 'app name', link: 'interface' }[obj.type] || 'name'),
    'copy',
    () => extraAction('copy', value),
  );
  host.innerHTML = content;
  document.body.append(host);
  row.classList.add('acting');
  actionMenu = { host, row };
  const bounds = row.getBoundingClientRect(),
    x = event?.clientX || bounds.left + 22,
    y = event?.clientY || bounds.top + 16;
  host.style.left = cl(x, 8, innerWidth - host.offsetWidth - 8) + 'px';
  host.style.top = cl(y, 8, innerHeight - host.offsetHeight - 8) + 'px';
  const items = [...host.querySelectorAll('button')];
  items[0].focus({ preventScroll: true });
  host.onclick = async (e) => {
    const item = e.target.closest('button');
    if (!item) return;
    releaseMenu(true);
    try {
      await actions[+item.dataset.choice]();
    } catch (err) {
      toast(err.message);
    }
  };
}
function menuKeys(e) {
  const host =
    actionMenu?.host ||
    (!el('layoutMenu').hidden ? el('layoutMenu') : !el('savedList').hidden ? el('savedList') : null);
  if (!host) return;
  const items = [...host.querySelectorAll('button:not([disabled])')];
  if (!items.length) return;
  const i = items.indexOf(document.activeElement);
  if (e.key === 'Escape' || e.key === 'Tab') {
    if (actionMenu) releaseMenu(true);
    else {
      const anchor = host === el('layoutMenu') ? document.querySelector('[data-act=arrange]') : el('bookmarks');
      host.hidden = true;
      showBooks(false);
      anchor?.focus({ preventScroll: true });
    }
    if (e.key === 'Tab') return;
  } else if (e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'Home' || e.key === 'End') {
    const index =
      e.key === 'ArrowDown'
        ? (i + 1) % items.length
        : e.key === 'ArrowUp'
          ? (i > 0 ? i : items.length) - 1
          : e.key === 'Home'
            ? 0
            : items.length - 1;
    items[index].focus();
  } else return;
  e.preventDefault();
  e.stopImmediatePropagation();
}
function installWorkspace() {
  document.addEventListener('keydown', menuKeys, true);
  document.addEventListener(
    'keydown',
    (e) => {
      if (!inDesk() || inspect || !el('modal').hidden) return;
      const row = e.target.closest('#content tbody tr[data-act=inspect]');
      if (!row) return;
      if ((e.key === 'F10' && e.shiftKey) || e.key === 'ContextMenu') {
        e.preventDefault();
        openRowActions(row);
      }
      if (e.key === 'Home' || e.key === 'End') {
        e.preventDefault();
        selectRow(e.key === 'Home' ? 0 : rows.length - 1, true);
      }
    },
    true,
  );
  document.addEventListener(
    'pointerdown',
    (e) => {
      if (!e.target.closest('#actionsMenu')) releaseMenu();
      if (inDesk() && e.target.closest('#content tbody,#inspector,#tape button')) rowHeld = true;
    },
    true,
  );
  for (const key of ['pointerup', 'pointercancel', 'dragend'])
    window.addEventListener(key, () => (rowHeld = false), true);
  for (const key of ['blur', 'resize'])
    window.addEventListener(key, () => {
      rowHeld = false;
      releaseMenu();
    });
  el('content').addEventListener('contextmenu', (e) => {
    const row = e.target.closest('tbody tr[data-act=inspect]');
    if (row && inDesk() && !inspect) {
      e.preventDefault();
      rowHeld = false;
      openRowActions(row, e);
    }
  });
  el('content').addEventListener('scroll', () => releaseMenu(), { passive: true });
}
const channelNames = { all: 'All', external: 'Public', near: 'Local', other: 'Other' };
function peerClass(f) {
  if (f.peer && f.scope === 'Internet') return 'external';
  return f.peer && ['Private', 'Loopback', 'Link-local'].includes(f.scope) ? 'near' : 'other';
}
function networkOverview(flows) {
  const totals = { all: 0, external: 0, near: 0, other: 0 },
    counts = { all: 0, external: 0, near: 0, other: 0 };
  const available = sourceAvailable('rates') && (!windowsHost || flows.some((f) => f.measured));
  for (const f of flows) {
    const k = peerClass(f);
    const n = (f.down || 0) + (f.up || 0);
    totals.all += n;
    totals[k] += n;
    counts.all++;
    counts[k]++;
  }
  const kinds = ['external', 'near', 'other'].filter((k) => counts[k] || peerScope === k);
  if (!sourceAvailable('network')) return '<p class="peerNotice">Socket details unavailable for this sample</p>';
  if (!flows.length && peerScope === 'all') return '';
  const bar = (k) => `<i class="share-${k}" style="width:${(100 * totals[k]) / (totals.all || 1)}%"></i>`;
  const pick = (k) => {
    const title =
      k === 'other'
        ? 'Listeners, multicast and unclassified sockets'
        : k === 'near'
          ? 'Private, loopback and link-local peers'
          : k === 'external'
            ? 'Public IP peers'
            : 'All visible sockets';
    return `<button data-act="peerScope" data-val="${k}" aria-pressed="${peerScope === k}" title="${title} · ${available ? rate(totals[k]) : 'No rate sample'}"><i class="share-${k}"></i>${channelNames[k]} <span>${N(counts[k])}</span></button>`;
  };
  return `<section class="mix"><div class="mixSummary"><span>Socket traffic</span><strong>${available ? rate(totals.all) : 'Unavailable'}</strong></div><div class="mixBar" aria-hidden="true">${available ? kinds.map(bar).join('') : ''}</div>
 <div class="mixSelect">${['all', ...kinds].map(pick).join('')}</div></section>`;
}
function liveRates(a, k = 'rates', row) {
  if (!sourceAvailable(k) || row?.measured === false) return '—';
  return rate(a) + (row?.partial ? ' *' : '');
}
function statusSummary() {
  if (!S) return '';
  const state = frozen
    ? 'View frozen. Monitoring continues.'
    : !S.live
      ? 'Paused'
      : S.error
        ? 'Delayed'
        : !S.sample
          ? 'Starting'
          : sourceAvailable('rates') && sourceAvailable('physical')
            ? 'Sampling every ' + S.interval + ' seconds'
            : 'Waiting for complete counter readings';
  return state + (S.sample ? ' · Last reading ' + ts(S.sample.ts, true) : '') + ' · Local metadata only';
}
function appGlyph(r) {
  const pid = +r.pid || 0,
    img = cached.get(pid);
  return `<span class="insGlyph" aria-hidden="true">${icon('app-window')}${pid ? `<span class="avatar" data-pid="${pid}">${img ? `<img alt="" src="${img}">` : ''}</span>` : ''}</span>`;
}
function metricAvailable(p, key, filtered = false) {
  if (!Number.isFinite(p?.[key])) return false;
  if (key === 'cpu') return true;
  if (key === 'peers') return p.detailedCoverage !== 0;
  return p[filtered ? 'detailedCoverage' : 'coverage'] !== 0;
}
function sampleSegments(points, step, ok) {
  let path = null,
    groups = [];
  for (const p of points) {
    if (!ok(p)) {
      path = null;
      continue;
    }
    if (!path || p.t - path.at(-1).t > step * 1.8) {
      path = [];
      groups.push(path);
    }
    path.push(p);
  }
  return groups;
}
function timeLabel(t, seconds) {
  const d = new Date(t * 1000);
  const day = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  return seconds >= 86400 ? day + ' ' + ts(t, false, false) : ts(t, false, seconds <= 900);
}
function trackLabel(k, points) {
  const good = points.filter((p) => metricAvailable(p, k, !!solo));
  const peak = good.length ? Math.max(...good.map((p) => p[k])) : null;
  const label = { down: 'arrow-down-left', up: 'arrow-up-right', cpu: 'cpu', peers: 'network' }[k];
  return `<button class="peakButton" data-act="trackPeak" data-val="${k}" title="Investigate the highest recorded ${trackNames[k].toLowerCase()} value" ${peak == null ? 'disabled' : ''}><span>${icon(label)}${esc(trackNames[k])}</span><small>${peak == null ? 'No readings' : 'Peak ' + (k === 'cpu' ? pct(peak) : k === 'peers' ? N(peak) : rate(peak))}</small></button>`;
}
function rateBars(now, before) {
  const peak = Math.max(now, before, 1);
  return `<div class="rvScale" aria-hidden="true"><i style="width:${(100 * now) / peak}%"></i><i style="width:${(100 * before) / peak}%"></i></div>`;
}
function groupedExplanation(g) {
  const flags = {
    ram: 'high memory use',
    cpu: 'sustained processor use',
    spread: 'many public addresses',
    listen: 'a new listening port',
    first: 'a first public connection',
    upload: 'high outgoing traffic',
    burst: 'an unusual upload',
  };
  if (g.kinds.length < 2) return '';
  const main =
    g.level === 'urgent'
      ? ['burst', 'spread', 'listen', 'first']
      : g.kinds.includes('cpu') &&
          g.kinds.includes('ram') &&
          !g.kinds.some((k) => ['burst', 'listen', 'spread', 'upload'].includes(k))
        ? ['ram', 'cpu']
        : [['burst', 'listen', 'spread', 'upload', 'cpu', 'ram', 'first'].find((k) => g.kinds.includes(k))];
  const additional = g.kinds.filter((k) => flags[k] && !main.includes(k)).map((k) => flags[k]);
  return additional.length
    ? ' Also recorded under this name during the same period — ' + additional.join(' and ') + '.'
    : '';
}
function isUdpBinding(f) {
  return f.proto === 'UDP' && !f.peer && Number(f.lport) > 0 && f.remote === '*';
}
