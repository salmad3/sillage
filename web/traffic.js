// Read-only estimates from retained browser matches and socket samples.
// Follow rolling periods between interactions. Sorts and drilldowns use the
// samples on screen so a click always refers to the row the user saw.
const stModes = { source: 'Sources', destination: 'Destinations', measured: 'Measured' };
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
        : { span: Math.min(420, S.retention) },
    query: { group: 'source', sort: 'traffic', desc: true, search: '', offset: 0 },
    data: null,
    paused: false,
    retry: false,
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
function stChangeBrowser(st) {
  st.data = st.back = st.inspected = st.graph = null;
  st.query.offset = 0;
  delete st.query.select;
  delete st.query.detailOffset;
  delete st.query.tabKey;
  delete st.query.hostOffset;
}

function stStatus(st) {
  const d = st.data,
    status = el('trState'),
    toggle = el('stLive');
  toggle.hidden = !st.range.span || !!st.draft || !d;
  if (!d) {
    status.textContent = status.title = '';
    return;
  }
  const label = st.paused ? 'Resume live updates' : 'Pause live updates';
  if (toggle.title !== label) {
    toggle.innerHTML = icon(st.paused ? 'play' : 'pause');
    toggle.title = label;
    toggle.setAttribute('aria-label', label);
  }
  const receiver = trStateText(d, true);
  const mode = toggle.hidden ? 'Fixed' : st.paused ? 'Paused' : st.retry ? 'Retrying' : 'Live';
  const available = d.live && d.link?.enabled && d.link.listening && !d.link.error;
  status.textContent = mode === 'Live' && !available ? receiver : mode + ' · ' + ts(d.end);
  status.title = receiver + ' · Showing through ' + stLocal(d.end);
}

// WebKit suspends page timers behind other windows. Ask the host for a single
// wake-up after the last read settles. Expensive queries hold the sampler's
// lock, so leave more time between them. A new ticket retires any old wake-up.
function stSchedule(c, delay) {
  const st = c.traffic;
  if (!st.data || !st.range.span || st.paused || st.draft) return;
  c.liveTicket = ++ticket;
  postNative({
    action: 'siteTrafficTick',
    id: c.liveTicket,
    delay: Math.ceil(delay),
  });
}

function stInteracting() {
  return (
    document.hasFocus() &&
    (['stStart', 'stEnd'].includes(document.activeElement?.id) ||
      !!transportDialog.querySelector('button:active, #stPlot:active'))
  );
}

window.__siteTrafficTick = (id) => {
  const c = transportState;
  if (c?.tab !== 'traffic' || !c.liveTicket || id !== c.liveTicket) return;
  c.liveTicket = 0;
  if (ivSession?.transport === c) return;
  if (stInteracting()) return stSchedule(c, 500);
  siteTrafficFetch(c, 'live');
};

async function siteTrafficFetch(c, move = 'refresh') {
  if (transportState !== c || c.tab !== 'traffic') return;
  clearTimeout(c.timer);
  c.timer = 0;
  c.liveTicket = 0;
  const st = (c.traffic ||= stInit(c));
  const prev = st.data;
  const live = move === 'live';
  const started = performance.now();
  const id = ++c.serial;
  const body = el('trBody');
  if (!live) {
    el('trRefresh').disabled = true;
    if (el('sgInvestigate')) el('sgInvestigate').disabled = true;
    body.setAttribute('aria-busy', 'true');
  }
  const advance = live || move === 'refresh' || move === 'range';
  const range = !advance && prev ? { start: prev.start, end: prev.end } : st.range;
  const query = { ...range, ...st.query, browser: c.browser };
  if (prev?.revision) query.displayed = prev.revision;
  // A default first row follows live samples, but only a deliberate selection
  // takes precedence over the leader when the user chooses a new sort.
  if (advance && st.inspected) query.select ??= st.inspected.key;
  try {
    const d = await request('siteTraffic', query);
    if (!stCurrent(c, id)) return;
    if (live && ivSession?.transport === c) return;
    if (live && (st.paused || st.draft || stInteracting())) {
      return stSchedule(c, 500);
    }
    if (
      !d?.summary ||
      !Array.isArray(d.rows) ||
      !Array.isArray(d.details) ||
      d.group !== query.group ||
      (d.group === 'measured' && !msScope(d, query))
    )
      throw Error('Site traffic is unavailable. Please try again.');
    trBrowsers(c, d.browsers, d.browser);
    st.data = d;
    st.query.offset = d.offset;
    st.query.detailOffset = d.detailOffset;
    if (d.group === 'measured') st.query.hostOffset = d.hostOffset;
    if (d.selected) st.inspected = { name: d.selected.name, key: d.selected.key };
    else if (st.inspected?.key !== query.select) st.inspected = null;
    st.retry = false;
    st.error = '';
  } catch (e) {
    if (!stCurrent(c, id)) return;
    if (live) {
      st.retry = true;
      stStatus(st);
      return stSchedule(c, 10000);
    }
    st.error = e.message;
    st.data = null;
  }
  if (!live) {
    body.removeAttribute('aria-busy');
    el('trRefresh').disabled = false;
  }
  stStatus(st);
  stDraw(st, move);
  stSchedule(c, Math.max(3000, (performance.now() - started) * 10));
}

function stSetMode(mode) {
  for (const b of el('stModes').children) {
    const selected = b.dataset.val === mode;
    b.setAttribute('aria-checked', selected);
    b.classList.toggle('selected', selected);
    b.tabIndex = selected ? 0 : -1;
  }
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
  const modes = Object.entries(stModes)
    .map(([k, label]) => btn('transportSiteGroup', label, '', '', k, `id="stMode-${k}" role="radio"`))
    .join('');
  return `<div class="stTools"><div id="stModes" class="segments" role="radiogroup" aria-label="Site traffic view">${modes}</div>
    <label>${icon('search')}<input id="stSearch" type="search" maxlength="253" aria-label="Search site traffic" placeholder="Search ${q.group === 'measured' ? 'sites' : stModes[q.group].toLowerCase()}" autocomplete="off" spellcheck="false" autocorrect="off" autocapitalize="none" value="${esc(q.search)}"></label>
    <div class="stDates"><select id="stSpan" aria-label="Traffic period">${period}</select>
    <small>Local</small><div class="stIntervalFields">${dateField('Start', 'Start')}${icon('arrow-right')}${dateField('End', 'End')}</div>${btn('transportSiteApply', 'Apply', '', 'primary', '', 'id="stApply"')}</div>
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
const stReasons = {
  parallel: ['Parallel sockets', 'Several connections to one address and port were active in the same poll.'],
  conflict: ['Competing names', 'The browser reported different names for the same endpoint in one poll.'],
  reused: ['Reused socket', 'Another poll in this period made the session ambiguous.'],
  navigation: [
    'Direct visits',
    'The browser reported a page visit without a matching request from that site.',
  ],
  unknown: ['Missing source', 'The browser supplied no usable initiator.'],
};
function stShared(s) {
  const reasons = Object.entries(s.reasons).sort((a, b) => b[1].traffic - a[1].traffic);
  const leader = s.parallelLeader;
  const context = leader
    ? `<div class="stContext">The browser reported <b>${esc(leader.name)}</b> while ${byte(leader.traffic)} moved across parallel sockets. It couldn't identify which socket served each request. Those bytes stay unassigned.</div>`
    : '';
  return `<div class="stReasons">${reasons
    .map(([key, m]) => {
      const [name, description] = stReasons[key];
      return `<span title="${description} ${byte(m.rx)} received · ${byte(m.tx)} sent">${name} <b>${byte(m.traffic)}</b></span>`;
    })
    .join('')}</div>${context}`;
}
function stReadout(st) {
  const s = st.data.summary,
    selected = stParts.find(([k]) => k === st.measure);
  if (!selected)
    return 'Estimates use a single matching socket in the same browser. Shared and parallel matches stay separate. Reused connections can carry other requests.';
  const [key, label, description] = selected;
  if (key === 'shared' && s.shared.traffic && s.reasons) return stShared(s);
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
    <div class="stTotal"><span>Public traffic</span><strong>${available ? stAmount(total) : '—'}</strong></div>
    ${gauge}<div class="stMeasures" role="group" aria-label="Inspect traffic breakdown">${metrics}</div>
    </div><div class="stNote" id="stNote" role="status">${stReadout(st)}</div>`;
}
function stPager(st, page = 'sites') {
  const d = st.data,
    details = page === 'details',
    hosts = page === 'hosts';
  const [offset, total, more, shown] = hosts
    ? [d.hostOffset, d.hostTotal, d.hostHasMore, d.hosts.length]
    : details
      ? [d.detailOffset, d.detailTotal, d.detailHasMore, d.details.length]
      : [d.offset, d.filtered, d.hasMore, d.rows.length];
  const act = hosts ? 'transportSiteHosts' : details ? 'transportSitePeers' : 'transportSitePage';
  return `<div class="stPager"><span role="status">${shown ? N(offset + 1) + '–' + N(offset + shown) + ' of ' + N(total) : '0 results'}</span>
    ${offset || more ? ['prev', 'next'].map((v, i) => btn(act, '', i ? 'chevron-right' : 'chevron-left', 'ghost', v, `aria-label="${i ? 'Next' : 'Previous'} ${hosts ? 'destination' : details ? (d.group === 'measured' ? 'tab' : 'peer') : 'site'} page" ${(i ? !more : !offset) ? 'disabled' : ''}`)).join('') : ''}</div>`;
}
function stHead(st) {
  const q = st.query;
  const measured = q.group === 'measured';
  const fields = measured
    ? { name: 'Site', rx: 'Received', matches: 'Responses', tabs: 'Tabs', peers: 'Hosts', last: 'Last' }
    : {
        name: q.group === 'source' ? 'Source' : 'Destination',
        traffic: 'Traffic',
        connections: 'Connections',
        tx: 'Sent',
        rx: 'Received',
        matches: 'Matches',
        peers: 'Peers',
        last: 'Last',
      };
  const hints = measured
    ? {
        name: 'Top-level hostname of the measured tab',
        rx: 'Encoded bytes in completed responses',
        matches: 'Completed responses',
        tabs: 'Distinct tab sessions',
        peers: 'Distinct destinations',
        last: 'Last completed response',
      }
    : {
        traffic: 'Estimated received and sent bytes in matching samples',
        connections: 'Distinct active socket sessions attributed to this group',
        tx: 'Estimated bytes sent',
        rx: 'Estimated bytes received',
        matches:
          'Browser response observations, which can combine identical requests. No content is retained.',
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
  return `<button class="stGrid stRow" id="stRow-${i}" data-act="transportSiteRow" data-key="${esc(r.key)}" data-val="${i}" tabindex="${selected || (!st.data.selected && !i) ? 0 : -1}" aria-pressed="${selected}">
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
  if (!r && st.inspected)
    return `<div class="stItem"><small>Selected</small><h2>${esc(st.inspected.name)}</h2>
      <p>No matches in this period. Choose a longer period to see earlier activity.</p></div>`;
  if (!r)
    return '<div class="stItem"><h2>How estimates work</h2><p>Only matching samples with one reported group contribute to its traffic. Shared or unclear activity stays separate.</p></div>';
  const label = stKinds[r.kind] || 'Host';
  const side = d.group === 'source' ? 'Destinations' : 'Sources';
  const active = r.kind === 'site' || r.kind === 'destination';
  const details = d.details
    .map((a, i) => {
      const canPivot = a.kind === 'site' || a.kind === 'destination' || a.kind === 'extension';
      return `<button data-act="transportSitePeer" data-key="${esc(a.key)}" data-val="${i}" class="stPeer" ${canPivot ? '' : 'disabled'} title="${esc(a.name + ' · ' + N(a.matches) + ' matches · ' + byte(a.tx) + ' sent · ' + byte(a.rx) + ' received')}"><span>${esc(a.name)}</span><span>${stAmount(a.traffic)}</span>${canPivot ? icon('chevron-right') : '<i></i>'}</button>`;
    })
    .join('');
  return `<div class="stItem"><small>${esc(label)}</small><h2>${esc(r.name)}</h2>
    <div class="stInterval">${ts(r.first, true)} – ${ts(r.last, new Date(r.first * 1000).toDateString() !== new Date(r.last * 1000).toDateString())}</div>
    <div class="stPair"><div><small>Sent</small><strong>${stAmount(r.tx)}</strong></div>
      <div><small>Received</small><strong>${stAmount(r.rx)}</strong></div></div>
    <p>${N(r.connections)} attributed connection${r.connections === 1 ? '' : 's'} · ${N(r.sharedConnections)} shared or unclear</p>
    ${r.parallel ? `<p class="stContext">${byte(r.parallel)} crossed parallel sockets during these matches. Excluded from this estimate.</p>` : ''}
    ${active ? stAction('Checks', 'Find checks in retained history') : r.kind === 'extension' ? '<p>Look up this ID on the browser’s Extensions page.</p>' : '<p>The browser supplied no initiating host.</p>'}
    </div>
    <div class="stPeers"><div class="stCaption"><h3>${side}</h3><small>Est. traffic</small></div>
    ${details || '<small>No peer detail available.</small>'}
    ${d.detailOffset || d.detailHasMore ? stPager(st, 'details') : ''}
    <small>Peer estimates require both ends to be unambiguous. Their sum may be lower.</small></div>`;
}

// Keep the toolbar, scroll containers and unchanged regions mounted. If the
// selected row was visible, anchor it at its old height as the ranking moves.
function stUpdate(st, parts) {
  const list = el('stList'),
    detail = el('stDetail'),
    focus = document.activeElement;
  const selected = () => list.querySelector('.stRow[aria-pressed="true"]');
  const before = selected()?.getBoundingClientRect();
  const bounds = list.getBoundingClientRect();
  if (before) {
    const visible =
      before.bottom > list.querySelector('.stHead').getBoundingClientRect().bottom &&
      before.top < bounds.bottom;
    st.anchor = visible ? before.top - bounds.top : null;
  }
  const top = list.scrollTop,
    peers = detail.scrollTop;
  for (const [id, html] of Object.entries(parts)) if (st.parts[id] !== html) el(id).innerHTML = html;
  sgRender(st);
  if (!st.draft) {
    el('stStart').value = stLocal(st.data.start);
    el('stEnd').value = stLocal(st.data.end);
  }
  list.scrollTop = top;
  detail.scrollTop = peers;
  const after = selected();
  if (st.anchor != null && after)
    list.scrollTop += after.getBoundingClientRect().top - list.getBoundingClientRect().top - st.anchor;
  if (focus && !focus.isConnected && focus.dataset.act) {
    const { act, key, val } = focus.dataset;
    const attr = key ? 'key' : 'val';
    const target = transportDialog.querySelector(
      `button[data-act="${act}"][data-${attr}="${CSS.escape(key || val || '')}"]`,
    );
    (target || after || el('stSearch')).focus({ preventScroll: true });
  }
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
    measured = d.group === 'measured',
    max = measured ? 0 : Math.max(1, ...d.rows.map((r) => r.traffic));
  const parts = {
    stSummary: measured ? msOverview(d) : stOverview(st),
    stRows: measured
      ? msRows(st)
      : d.rows.length
        ? d.rows.map((r, i) => stRow(r, i, st, max)).join('')
        : stBlank(st),
    stFoot: measured
      ? `<span>${N(s.destinations)} destinations · Completed responses only</span>${stPager(st)}`
      : `${st.back ? stAction('Back', '← Back') : ''}
      <span>${N(s.sites)} sites · ${N(s.destinations)} destinations · ${N(s.extensions)} extensions · ${N(s.matches)} matches</span>
      ${stPager(st)}`,
    stDetail: measured ? msDetail(st) : stDetail(st),
  };
  if (move === 'live' || move === 'session' || (move === 'refresh' && el('stRows') && !st.draft)) {
    stUpdate(st, parts);
    st.parts = parts;
    return;
  }
  st.anchor = null;
  st.parts = parts;
  body.innerHTML = `<div class="stView${measured ? ' msView' : ''}">
    <div>${stToolbar(st)}<div id="stSummary">${parts.stSummary}</div>
      <section id="stGraph" aria-label="Selected traffic over time" hidden></section></div>
    <div class="stSplit"><section class="stMain">
      <div id="stList" role="group" aria-label="${measured ? 'Measured downloads by site' : 'Estimated traffic by ' + (d.group === 'source' ? 'source' : 'destination')}">
      ${stHead(st)}<div id="stRows">${parts.stRows}</div></div>
      <div class="stFoot" id="stFoot">${parts.stFoot}</div></section>
      <section id="stDetail" aria-label="Selected group">${parts.stDetail}</section></div>
    <small class="stAbout">${measured ? 'Precision measures completed downloads in the tabs you choose. Uploads and connection overhead remain with the browser.' : `Connections count active socket sessions. Matches count observed responses. No content is stored. Peers count distinct ${d.group === 'source' ? 'destinations' : 'sources'}. Times are local.`}</small></div>`;
  stSetMode(d.group);
  sgRender(st);
  el('stList').scrollTop = top;
  const target = el('stList').querySelector('.stRow[aria-pressed="true"]');
  if (move === 'select') target?.focus({ preventScroll: true });
  else if (id && el(id)) {
    el(id).focus({ preventScroll: true });
    if (caret) el(id).setSelectionRange(...caret);
  }
  if (target && move !== 'peerPage') target.scrollIntoView({ block: 'nearest' });
}

function stQuery(c, patch, move = 'query') {
  const st = c.traffic;
  st.query = { ...st.query, offset: 0, ...patch };
  if (!patch.select) delete st.query.select;
  if (!patch.tabKey) delete st.query.tabKey;
  if (!Object.hasOwn(patch, 'hostOffset')) delete st.query.hostOffset;
  if (!Object.hasOwn(patch, 'detailOffset')) delete st.query.detailOffset;
  return siteTrafficFetch(c, move);
}

function stPeriod(c, range) {
  const st = c.traffic;
  st.graph = null;
  st.range = range;
  st.draft = st.back = null;
  return stQuery(c, { select: st.query.select, tabKey: st.query.tabKey }, 'range');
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
  return stPeriod(c, { start, end });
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
    case 'transportSiteLive':
      if (!st.range.span || st.draft) return;
      st.paused = !st.paused;
      c.liveTicket = 0;
      stStatus(st);
      if (!st.paused && !c.timer && !el('trRefresh').disabled) return siteTrafficFetch(c);
      return;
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
      // Move the tab stop immediately, even if the report takes a moment.
      stSetMode(v);
      st.back = null;
      st.measure = '';
      return stQuery(c, {
        group: v,
        search: '',
        sort: v === 'measured' ? 'rx' : q.group === 'measured' ? 'traffic' : q.sort,
        desc: v === 'measured' || q.group === 'measured' || q.desc,
      });
    case 'transportSiteSort':
      return stQuery(c, {
        select: q.select,
        tabKey: q.tabKey,
        sort: v,
        desc: q.sort === v ? !q.desc : v !== 'name',
      });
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
    case 'transportSiteSession':
    case 'transportSiteAllSessions':
    case 'transportSiteHosts': {
      if (d.group !== 'measured' || !d.selected) return;
      const tab = d.details[+v];
      const changePage = a === 'transportSiteHosts';
      const key = changePage
        ? q.tabKey
        : a === 'transportSiteSession' && tab?.key !== q.tabKey
          ? tab?.key
          : undefined;
      return stQuery(
        c,
        {
          select: d.selected.key,
          offset: d.offset,
          detailOffset: d.detailOffset,
          tabKey: key,
          hostOffset: changePage
            ? v === 'next'
              ? d.hostOffset + d.hosts.length
              : Math.max(0, d.hostOffset - 60)
            : 0,
        },
        'session',
      );
    }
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
      return trFindChecks(c, d.selected.name);
  }
}

function stDraft(c) {
  c.liveTicket = 0;
  c.traffic.draft = { Start: el('stStart').value, End: el('stEnd').value };
  el('stSpan').value = '0';
  el('stError').hidden = false;
  stStatus(c.traffic);
}

transportDialog.addEventListener('input', (e) => {
  const c = transportState;
  if (c?.tab !== 'traffic' || !c.traffic?.data) return;
  const st = c.traffic;
  if (e.target.id === 'stSearch') {
    st.query.search = e.target.value;
    if (el('sgInvestigate')) el('sgInvestigate').disabled = true;
    ++c.serial;
    clearTimeout(c.timer);
    c.liveTicket = 0;
    c.timer = setTimeout(() => stQuery(c, {}), 200);
  } else if (['stStart', 'stEnd'].includes(e.target.id)) {
    stDraft(c);
  }
});
transportDialog.addEventListener('change', (e) => {
  const c = transportState;
  if (e.target.id !== 'stSpan' || c?.tab !== 'traffic') return;
  if (+e.target.value === 0) {
    stDraft(c);
    el('stStart').select();
    return;
  }
  stPeriod(c, { span: +e.target.value });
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
