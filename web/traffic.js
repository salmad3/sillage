// Read-only estimates from retained Brave matches and socket samples.
// Preserve a selected interval across sorts, pages and drilldowns. An explicit
// refresh advances rolling presets. Each response belongs to one dialog/tab.
const stModes = { source: 'Sources', destination: 'Destinations' };
const stKinds = {
  site: 'Reported site',
  extension: 'Extension ID',
  navigation: 'Navigation',
  unknown: 'Unknown initiator',
  destination: 'Destination',
};
function stLocal(t) {
  const d = new Date(t * 1000);
  const two = (n) => String(n).padStart(2, '0');
  return (
    [d.getFullYear(), two(d.getMonth() + 1), two(d.getDate())].join('-') +
    ' ' +
    [d.getHours(), d.getMinutes(), d.getSeconds()].map(two).join(':')
  );
}
function stParse(value) {
  const s = value.trim().replace('T', ' ');
  if (!/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(s)) return NaN;
  const t = Date.parse(s.replace(' ', 'T')) / 1000;
  // Reject overflows and nonexistent local times instead of rolling forward.
  return Number.isFinite(t) && stLocal(t) === s ? t : NaN;
}
function stInit(c) {
  const range = c.initialRange;
  return {
    range:
      range && Number.isInteger(range.start) && Number.isInteger(range.end)
        ? { start: range.start, end: range.end }
        : { span: S.retention },
    query: { group: 'source', sort: 'traffic', desc: true, search: '', offset: 0 },
    data: null,
    draft: null,
    back: null,
    error: '',
  };
}
const stAction = (action, label, value = '', extra = '') =>
  btn('transportSite' + action, label, '', 'caseAction', value, extra);
function stCurrent(c, id) {
  return transportState === c && c.tab === 'traffic' && id === c.serial;
}
async function siteTrafficFetch(c, move = 'refresh') {
  if (transportState !== c || c.tab !== 'traffic') return;
  clearTimeout(c.timer);
  const st = (c.traffic ||= stInit(c));
  const prev = st.data;
  const id = ++c.serial;
  const body = el('trBody');
  el('trRefresh').disabled = true;
  body.setAttribute('aria-busy', 'true');
  // For rolling views, sort and select against exactly the same samples.
  const range = move !== 'refresh' && prev ? { start: prev.start, end: prev.end } : st.range;
  try {
    const d = await request('siteTraffic', { ...range, ...st.query });
    if (!stCurrent(c, id)) return;
    if (!d?.summary || !Array.isArray(d.rows) || !Array.isArray(d.details))
      throw Error('Site traffic is unavailable. Please try again.');
    if (!d.rows.length && d.offset) {
      st.query.offset = 0;
      delete st.query.select;
      delete st.query.detailOffset;
      return siteTrafficFetch(c, move);
    }
    st.data = d;
    st.query.offset = d.offset;
    st.error = '';
    const link = d.link || {};
    const status =
      link.error ||
      (!link.enabled
        ? 'Extension off'
        : !d.live || !link.listening
          ? 'Receiver paused'
          : link.last
            ? 'Last report ' + ts(link.last, true)
            : 'Waiting for a report');
    el('trState').textContent = el('trState').title = status;
  } catch (e) {
    if (!stCurrent(c, id)) return;
    st.error = e.message;
    st.data = null;
  }
  if (!stCurrent(c, id)) return;
  body.removeAttribute('aria-busy');
  el('trRefresh').disabled = false;
  stDraw(st, move);
}

function stToolbar(st) {
  const d = st.data,
    q = st.query;
  const presets = [
    [S.retention, 'All retained'],
    [420, 'Last 7 min'],
    [900, 'Last 15 min'],
    [3600, 'Last hour'],
    [86400, 'Last day'],
    [0, 'Custom'],
  ];
  const chosen = st.draft ? 0 : st.range.span || 0;
  const period = presets
    .filter(([s], i) => i === 0 || s < S.retention)
    .map(([s, label]) => `<option value="${s}" ${s === chosen ? 'selected' : ''}>${label}</option>`)
    .join('');
  const dateField = (key, label) =>
    `<input type="text" id="st${key}" aria-label="${label} local date and time" title="${label} · Local time · YYYY-MM-DD HH:MM:SS" placeholder="YYYY-MM-DD HH:MM:SS" maxlength="19" spellcheck="false" autocomplete="off" value="${esc(st.draft?.[key] ?? stLocal(d[key.toLowerCase()]))}">`;
  return `<div class="stTools">${segments('transportSiteGroup', stModes, q.group)}
    <label>${icon('search')}<input id="stSearch" type="search" maxlength="253" aria-label="Search site traffic" placeholder="Search ${q.group === 'source' ? 'sources' : 'destinations'}" autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="none" value="${esc(q.search)}"></label>
    <div class="stDates"><select id="stSpan" aria-label="Traffic period">${period}</select>
    <small>Local</small>${dateField('Start', 'Start')}${icon('arrow-right')}${dateField('End', 'End')}${btn('transportSiteApply', 'Apply', '', 'primary', '', 'id="stApply"')}</div>
   </div>
   <div id="stError" role="alert" ${st.draft ? '' : 'hidden'}>Apply the dates to update this report. Times use YYYY-MM-DD HH:MM:SS.</div>`;
}

// The three areas sum to sampled public bytes. Session counts can overlap.
const stParts = [
  ['assigned', 'Matched estimate', 'Matching samples attributed to one group.'],
  ['shared', 'Shared / unclear', 'Shared, unclear and parallel socket matches.'],
  ['unmatched', 'Unmatched', 'Sampled bytes without a matching browser response.'],
];
function stAmount(n) {
  const [value, unit] = byte(n).split(' ');
  return unit ? value + ' <em>' + unit + '</em>' : value;
}
function stReadout(st) {
  const s = st.data.summary,
    selected = stParts.find(([k]) => k === st.measure);
  if (!selected)
    return 'Only single-socket matches count toward each estimate. Shared and parallel matches stay separate. Reused connections can carry other requests.';
  const [key, label, description] = selected;
  const m = s[key];
  return `<b>${label}</b><span>${N(m.connections)} connections · ${byte(m.rx)} received · ${byte(m.tx)} sent</span><span>${description}</span>`;
}

function stOverview(st) {
  const s = st.data.summary,
    available = !!st.data.link?.enabled,
    total = s.public.traffic;
  const ratio = (n) => (available && total ? (100 * n) / total : 0);
  const part = (k) => ratio(s[k].traffic);
  // Mark every 1%, 5% and 25% at their own heights. Fixed stroke widths
  // keep the registration exact when the window changes size.
  const ticks = Array.from(
    { length: 101 },
    (_, i) => 'M' + i + ' ' + (i % 25 === 0 ? 0 : i % 5 === 0 ? 5 : 9) + 'V13',
  ).join(' ');
  const gauge = `<div class="stGauge" aria-hidden="true">
      <div class="stScale">${[0, 25, 50, 75, 100].map((n) => `<span>${n}${n === 100 ? '%' : ''}</span>`).join('')}</div>
      <svg viewBox="0 0 100 13" preserveAspectRatio="none"><path d="${ticks}" vector-effect="non-scaling-stroke"/></svg>
      <div class="stBar">${stParts.map(([k, label]) => `<i data-act="transportSiteMetric" data-val="${k}" title="${label} · ${pct(part(k))} · ${byte(s[k].traffic)}" class="st${k}" style="width:${part(k)}%"></i>`).join('')}</div>
    </div>`;
  const metrics = stParts
    .map(([k, label, description]) => {
      const m = s[k],
        share = available && total ? pct(part(k)) : '—';
      return `<button class="stMetric" data-act="transportSiteMetric" data-val="${k}" aria-pressed="${st.measure === k}"
      title="${description} ${N(m.connections)} connections · ${byte(m.rx)} received · ${byte(m.tx)} sent"
      aria-controls="stNote" ${available ? '' : 'disabled'}>
      <span><i class="st${k}"></i>${label}</span>
      <strong>${available ? stAmount(m.traffic) : '—'}</strong><small>${share}</small>
    </button>`;
    })
    .join('');
  return `<div class="stOverview" data-part="${st.measure || ''}">
    <div class="stTotal"><span>Public traffic · Brave</span><strong>${available ? stAmount(total) : '—'}</strong></div>
    ${gauge}<div class="stMeasures" role="group" aria-label="Inspect traffic breakdown">${metrics}</div>
    </div><div class="stNote" id="stNote" role="status">${stReadout(st)}</div>`;
}
function stPager(st, details = false) {
  const d = st.data;
  const [offset, total, more, shown] = details
    ? [d.detailOffset, d.detailTotal, d.detailHasMore, d.details.length]
    : [d.offset, d.filtered, d.hasMore, d.rows.length];
  const act = details ? 'transportSitePeers' : 'transportSitePage';
  return `<div class="stPager"><span role="status">${shown ? N(offset + 1) + '–' + N(offset + shown) + ' of ' + N(total) : '0 results'}</span>
    ${offset || more ? ['prev', 'next'].map((v, i) => btn(act, '', i ? 'chevron-right' : 'chevron-left', 'ghost', v, `aria-label="${i ? 'Next' : 'Previous'} ${details ? 'peer' : 'site'} page" ${(i ? !more : !offset) ? 'disabled' : ''}`)).join('') : ''}</div>`;
}
function stHead(st) {
  const q = st.query;
  const fields = {
    name: q.group === 'source' ? 'Source' : 'Destination',
    traffic: 'Traffic',
    connections: 'Connections',
    tx: 'Sent',
    rx: 'Received',
    matches: 'Matches',
    peers: 'Peers',
    last: 'Last',
  };
  const hints = {
    traffic: 'Estimated received and sent bytes in matching samples',
    connections: 'Distinct active socket sessions attributed to this group',
    tx: 'Estimated bytes sent',
    rx: 'Estimated bytes received',
    matches: 'Browser response observations, which can combine identical requests. No content is retained.',
    peers: q.group === 'source' ? 'Distinct destinations' : 'Distinct sources',
    last: 'Latest match, local time',
  };
  return `<div class="stGrid stHead">${Object.entries(fields)
    .map(([key, label]) => {
      const active = key === q.sort;
      const dir = active ? (q.desc ? 'descending' : 'ascending') : '';
      return btn(
        'transportSiteSort',
        label,
        active ? (q.desc ? 'arrow-down' : 'arrow-up') : '',
        active ? 'stSorted' : '',
        key,
        `id="stSort-${key}" title="${hints[key] || label}" aria-label="Sort by ${label}${dir ? ', ' + dir : ''}"`,
      );
    })
    .join('')}</div>`;
}
function stRow(r, i, st, max) {
  const selected = r.key === st.data.selected?.key;
  const label = stKinds[r.kind] || 'Host';
  return `<button class="stGrid stRow" id="stRow-${i}" data-act="transportSiteRow" data-val="${i}" tabindex="${selected || (!st.data.selected && !i) ? 0 : -1}" aria-pressed="${selected}">
    <span title="${esc(label + ' · ' + r.name)}">${esc(r.name)}</span>
    <span class="stVolume" title="${N(r.traffic)} bytes · scaled to this page">${stAmount(r.traffic)}<i style="width:${(100 * r.traffic) / max}%"></i></span>
    <span>${N(r.connections)}</span><span title="${N(r.tx)} bytes">${stAmount(r.tx)}</span><span title="${N(r.rx)} bytes">${stAmount(r.rx)}</span>
    <span>${N(r.matches)}</span><span>${N(r.peers)}</span><time title="${ts(r.last, true)}">${ts(r.last)}</time></button>`;
}
function stBlank(st) {
  const d = st.data;
  const query = !!st.query.search;
  const text = query
    ? 'Clear your search or try another name.'
    : !d.link?.enabled
      ? 'Connect the optional companion to match future public responses.'
      : 'Choose a different period or check which sites Site Inspector can access. Matches require browser reports and active socket samples.';
  return `<div class="trEmpty"><h2>${query ? 'No matching names' : 'No saved matches for this period'}</h2><p>${text}</p>
   ${query ? stAction('Clear', 'Clear search') : trAction('Setup', d.link?.enabled ? 'Check setup' : 'Set up Site Inspector')}</div>`;
}
function stDetail(st) {
  const d = st.data,
    r = d.selected;
  if (!r)
    return '<div class="stItem"><h2>How estimates work</h2><p>Only matching samples with one reported group contribute to its traffic. Shared or unclear activity stays separate.</p></div>';
  const label = stKinds[r.kind] || 'Host';
  const side = d.group === 'source' ? 'Destinations' : 'Sources';
  const active = r.kind === 'site' || r.kind === 'destination';
  const details = d.details
    .map((a, i) => {
      const canPivot = a.kind === 'site' || a.kind === 'destination' || a.kind === 'extension';
      return `<button data-act="transportSitePeer" data-val="${i}" class="stPeer" ${canPivot ? '' : 'disabled'} title="${esc(a.name + ' · ' + N(a.matches) + ' matches · ' + byte(a.tx) + ' sent · ' + byte(a.rx) + ' received')}"><span>${esc(a.name)}</span><span>${stAmount(a.traffic)}</span>${canPivot ? icon('chevron-right') : '<i></i>'}</button>`;
    })
    .join('');
  return `<div class="stItem"><small>${esc(label)}</small><h2>${esc(r.name)}</h2>
    <div class="stInterval">${ts(r.first, true)} – ${ts(r.last, new Date(r.first * 1000).toDateString() !== new Date(r.last * 1000).toDateString())}</div>
    <div class="stPair"><div><small>Sent</small><strong>${stAmount(r.tx)}</strong></div>
      <div><small>Received</small><strong>${stAmount(r.rx)}</strong></div></div>
    <p>${N(r.connections)} attributed connections · ${N(r.sharedConnections)} shared or unclear</p>
    ${active ? stAction('Checks', 'Find checks in retained history') : r.kind === 'extension' ? '<p>Compare this ID with brave://extensions.</p>' : '<p>The browser supplied no initiating host.</p>'}
    </div>
    <div class="stPeers"><div class="stCaption"><h3>${side}</h3><small>Est. traffic</small></div>
    ${details || '<small>No peer detail available.</small>'}
    ${d.detailOffset || d.detailHasMore ? stPager(st, true) : ''}
    <small>Peer estimates require both ends to be unambiguous. Their sum may be lower.</small></div>`;
}

function stDraw(st, move) {
  const body = el('trBody'),
    d = st.data;
  const focused = document.activeElement;
  const id = body.contains(focused) ? focused.id : '';
  const caret = id === 'stSearch' ? [focused.selectionStart, focused.selectionEnd] : null;
  const top = move === 'select' || move === 'peerPage' ? el('stList')?.scrollTop || 0 : 0;
  if (st.error) {
    body.innerHTML = `<div class="trMessage" role="alert">${esc(st.error)} ${trAction('Reload', 'Try again')} · ${stAction('Reset', 'Use retained history')}</div>`;
    return;
  }
  const s = d.summary,
    max = Math.max(1, ...d.rows.map((r) => r.traffic));
  body.innerHTML = `<div class="stView">
    <div>${stToolbar(st)}${stOverview(st)}</div>
    <div class="stSplit"><section class="stMain">
      <div id="stList" role="group" aria-label="Estimated traffic by ${d.group === 'source' ? 'source' : 'destination'}">
      ${stHead(st)}${d.rows.length ? d.rows.map((r, i) => stRow(r, i, st, max)).join('') : stBlank(st)}</div>
      <div class="stFoot">${st.back ? stAction('Back', '← Back') : ''}
      <span>${N(s.sites)} sites · ${N(s.destinations)} destinations · ${N(s.extensions)} extensions · ${N(s.matches)} matches</span>
      ${stPager(st)}</div></section>
      <section id="stDetail" aria-label="Selected group">${stDetail(st)}</section></div>
    <small class="stAbout">Connections count active socket sessions. Matches count observed responses. No content is stored. Peers count distinct ${d.group === 'source' ? 'destinations' : 'sources'}. Times are local.</small></div>`;
  el('stList').scrollTop = top;
  if (move === 'select') {
    const target = el('stList').querySelector('[aria-pressed="true"]');
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: 'nearest' });
  } else if (id && el(id)) {
    el(id).focus({ preventScroll: true });
    if (caret) el(id).setSelectionRange(...caret);
  }
}

function stQuery(c, patch, move = 'query') {
  const st = c.traffic;
  st.query = { ...st.query, offset: 0, ...patch };
  if (!Object.hasOwn(patch, 'select')) delete st.query.select;
  if (!Object.hasOwn(patch, 'detailOffset')) delete st.query.detailOffset;
  return siteTrafficFetch(c, move);
}

function stApply(c) {
  const start = stParse(el('stStart').value),
    end = stParse(el('stEnd').value);
  if (!Number.isInteger(start) || !Number.isInteger(end) || end < start) {
    el('stError').textContent =
      'Enter a valid local date and time in YYYY-MM-DD HH:MM:SS format. The end must be at or after the start.';
    el('stError').hidden = false;
    return;
  }
  const st = c.traffic;
  st.range = { start, end };
  st.draft = st.back = null;
  return stQuery(c, {}, 'refresh');
}

function siteTrafficAction(c, a, v) {
  const st = c.traffic;
  if (a === 'transportSiteReset') {
    c.traffic = null;
    c.initialRange = null;
    return siteTrafficFetch(c);
  }
  const d = st?.data;
  if (!d) return;
  const q = st.query;
  switch (a) {
    case 'transportSiteMetric': {
      if (!stParts.some(([key]) => key === v)) return;
      st.measure = st.measure === v ? '' : v;
      const summary = transportDialog.querySelector('.stOverview');
      summary.dataset.part = st.measure;
      for (const item of summary.querySelectorAll('.stMetric'))
        item.setAttribute('aria-pressed', item.dataset.val === st.measure);
      el('stNote').innerHTML = stReadout(st);
      return;
    }
    case 'transportSiteGroup':
      if (v === q.group || !Object.hasOwn(stModes, v)) return;
      st.back = null;
      return stQuery(c, { group: v, search: '' });
    case 'transportSiteSort':
      return stQuery(c, { sort: v, desc: q.sort === v ? !q.desc : v !== 'name' });
    case 'transportSiteApply':
      return stApply(c);
    case 'transportSiteClear':
      return stQuery(c, { search: '' });
    case 'transportSiteRow': {
      const row = d.rows[+v];
      if (row) return stQuery(c, { offset: d.offset, select: row.key }, 'select');
      return;
    }
    case 'transportSitePage':
      return stQuery(c, { offset: v === 'next' ? d.offset + d.rows.length : Math.max(0, d.offset - 60) });
    case 'transportSitePeers':
      if (!d.selected) return;
      return stQuery(
        c,
        {
          offset: d.offset,
          select: d.selected.key,
          detailOffset: v === 'next' ? d.detailOffset + d.details.length : Math.max(0, d.detailOffset - 60),
        },
        'peerPage',
      );
    case 'transportSitePeer': {
      const row = d.details[+v];
      if (!row) return;
      st.back = { ...q, select: d.selected.key, detailOffset: d.detailOffset };
      return stQuery(c, {
        group: d.group === 'source' ? 'destination' : 'source',
        search: row.name,
        select: row.key,
      });
    }
    case 'transportSiteBack': {
      if (!st.back) return;
      st.query = st.back;
      st.back = null;
      return siteTrafficFetch(c, 'select');
    }
    case 'transportSiteChecks':
      if (!d.selected) return;
      c.tab = 'events';
      c.filter = 'all';
      c.search = d.selected.name;
      c.page = 0;
      c.span = S.retention;
      el('trBody').innerHTML =
        '<p class="trMessage" role="status">Finding matching reports across retained history…</p>';
      return trFetch(c);
  }
}

transportDialog.addEventListener('input', (e) => {
  const c = transportState;
  if (c?.tab !== 'traffic' || !c.traffic?.data) return;
  const st = c.traffic;
  if (e.target.id === 'stSearch') {
    st.query.search = e.target.value;
    ++c.serial;
    clearTimeout(c.timer);
    c.timer = setTimeout(() => stQuery(c, {}), 200);
  } else if (['stStart', 'stEnd'].includes(e.target.id)) {
    st.draft = { Start: el('stStart').value, End: el('stEnd').value };
    el('stSpan').value = '0';
    el('stError').hidden = false;
  }
});
transportDialog.addEventListener('change', (e) => {
  const c = transportState;
  if (e.target.id !== 'stSpan' || c?.tab !== 'traffic') return;
  const st = c.traffic;
  if (+e.target.value === 0) {
    el('stStart').select();
    return;
  }
  st.range = { span: +e.target.value };
  st.draft = st.back = null;
  stQuery(c, {}, 'refresh');
});
transportDialog.addEventListener('keydown', (e) => {
  const c = transportState;
  if (c?.tab !== 'traffic' || !el('stSearch')) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f') {
    e.preventDefault();
    el('stSearch').select();
    return;
  }
  if (e.key === 'Enter' && ['stStart', 'stEnd'].includes(e.target.id)) {
    e.preventDefault();
    stApply(c);
    return;
  }
  if (e.target.dataset.act !== 'transportSiteRow') return;
  const i = +e.target.dataset.val,
    n = c.traffic.data.rows.length;
  const index = { Home: 0, End: n - 1, ArrowDown: i + 1, ArrowUp: i - 1 }[e.key];
  if (Number.isInteger(index)) {
    e.preventDefault();
    siteTrafficAction(c, 'transportSiteRow', cl(index, 0, n - 1));
  }
});
