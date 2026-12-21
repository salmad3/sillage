// Each row is a measurement the user started in a single tab. Only compare
// completed responses here. Socket estimates belong to Site traffic.
const tmID = (id) => id.slice(0, 8).toUpperCase();
const tmCurrent = (c, id) => c === transportState && c.tab === 'tabs' && c.serial === id;
const tmSame = (a, b) => a?.app === b.app && a.profile === b.profile && a.tab === b.tab;

function tmMatches(d, q) {
  return (
    d?.summary &&
    d.browser === q.browser &&
    d.profile === q.profile &&
    d.tab === q.tab &&
    d.span === q.span &&
    (!q.end || q.end === d.end) &&
    Array.isArray(d.profiles) &&
    Array.isArray(d.rows) &&
    Array.isArray(d.destinations) &&
    d.profiles.every((r) => !q.browser || r.app === q.browser) &&
    d.rows.every((r) => (!q.browser || r.app === q.browser) && (!q.profile || r.profile === q.profile))
  );
}

async function tmFetch(c) {
  const m = c.measurements;
  m.span = Math.min(m.span, S.retention);
  const q = { browser: c.browser, span: m.span, profile: m.profile, tab: '' };
  const id = ++c.serial;
  const body = el('trBody');
  const focus = document.activeElement.id;
  const previous = m.report?.rows[m.selected];
  m.report = null;
  el('trRefresh').disabled = true;
  el('trState').textContent = el('trState').title = '';
  body.setAttribute('aria-busy', 'true');
  body.innerHTML = '<p class="trMessage" role="status">Reading tab measurements…</p>';
  try {
    const d = await request('tabTraffic', q);
    if (!tmCurrent(c, id)) return;
    if (!tmMatches(d, q)) throw Error('The selected tab measurements are unavailable. Refresh to try again.');
    trBrowsers(c, d.browsers, d.browser);
    const state =
      d.live && d.link?.enabled && d.link.listening && !d.link.error
        ? 'Receiver active'
        : trStateText(d, true);
    el('trState').textContent = el('trState').title = state;
    body.innerHTML = tmView(d);
    m.report = d;
    if (focus === 'tmProfile' || focus === 'tmSpan') el(focus).focus();
  } catch (e) {
    if (!tmCurrent(c, id)) return;
    body.innerHTML = `<div class="trMessage" role="alert">${esc(e.message)} ${trAction('Reload', 'Try again')}</div>`;
  } finally {
    if (tmCurrent(c, id)) {
      el('trRefresh').disabled = false;
      body.removeAttribute('aria-busy');
    }
  }
  if (m.report?.rows.length) {
    const index = m.report.rows.findIndex((r) => tmSame(previous, r));
    return tmSelect(c, Math.max(0, index));
  }
}

function tmTools(d) {
  const s = d.summary;
  const options = d.profiles.map((r, i) => {
    const name = d.browser ? '' : (trAppNames[r.app] || r.app) + ' · ';
    return `<option value="${i}" ${d.profile === r.profile ? 'selected' : ''}>${esc(name)}Profile ${esc(tmID(r.profile))} · ${byte(r.rx)}</option>`;
  });
  // A profile can age out of the selected period. Preserve the active
  // filter until the user clears it, even if no rows currently match.
  if (d.profile && !d.profiles.some((p) => p.profile === d.profile))
    options.push(`<option selected disabled>Profile ${esc(tmID(d.profile))}</option>`);
  return `<div class="tmTools">
    <div class="stTotal" title="${N(s.rx)} bytes"><span>Received</span><strong>${s.requests ? stAmount(s.rx) : '—'}</strong></div>
    <div class="stTotal"><span>Responses</span><strong>${N(s.requests)}</strong></div>
    <div class="stTotal"><span>Tab sessions</span><strong>${N(s.tabs)}</strong></div>
    <div class="stTotal"><span>Profiles</span><strong>${N(s.profiles)}</strong></div>
    <select id="tmProfile" aria-label="Filter by profile" ${options.length ? '' : 'disabled'}>
      <option value="">All profiles</option>${options.join('')}</select>
    <select id="tmSpan" aria-label="Measurement period">${trPeriods(d.span)}</select>
  </div>`;
}

function tmView(d) {
  const help = d.limited
    ? '<b role="status">Some responses may be missing.</b> Totals cover saved measurements. Uploads and shared connection overhead stay unassigned.'
    : 'Each session measures one tab. Received bytes cover completed public responses. Uploads and shared connection overhead stay unassigned.';
  const tools = tmTools(d);
  if (!d.rows.length)
    return `<div class="stView">${tools}
      <div class="trEmpty"><h2>No tab measurements in this period</h2>
      <p>Build Site Inspector Precision with <code>make precision</code>. This optional version requires debugger access. Load it in a regular profile, then choose <b>This tab → Start measuring</b> in the popup.</p>
      <p>${d.live && d.link?.listening ? 'Use the tab and refresh this view to see new responses.' : 'Connect Site Inspector and resume monitoring to receive new measurements.'} Each session has an anonymous tab and profile label.</p>
      ${trAction('Setup', 'Extension settings')}</div>
      <small class="stAbout">${help}</small></div>`;
  const head = ['Site', 'Browser', 'Profile', 'Tab', 'Responses', 'Received'];
  const rows = d.rows.map(
    (r, i) => `
    <button class="tmColumns stRow" data-act="transportMeasure" data-val="${i}" aria-controls="tmDetail"
     aria-pressed="false" tabindex="-1">
      <span title="${esc(r.site)}">${esc(r.site)}</span>
      <span title="${esc(r.app)}">${esc(trAppNames[r.app] || r.app)}</span>
      <span title="Profile ${esc(r.profile)}">${esc(tmID(r.profile))}</span>
      <span title="Tab ${esc(r.tab)}">${esc(tmID(r.tab))}</span>
      <span>${N(r.requests)}</span>
      <span class="stVolume" title="${N(r.rx)} bytes">${stAmount(r.rx)}<i style="width:${pct((100 * r.rx) / d.rows[0].rx)}"></i></span>
    </button>`,
  );
  return `<div class="stView">${tools}
    <div class="stSplit tmSplit">
      <section class="stMain" aria-label="Measured tab sessions">
        <div id="tmList" role="group" aria-label="Tab sessions by received bytes">
          <div class="tmColumns stHead trLegend">${head.map((k) => `<span>${k}</span>`).join('')}</div>
          ${rows.join('')}
        </div>
        <div class="stFoot" role="status">${ts(d.start, true)} — ${ts(d.end, true)}${d.truncated ? ' · Lists limited to 200 rows' : ''}</div>
      </section>
      <section id="tmDetail" aria-label="Selected tab" aria-live="polite"></section>
    </div><small class="stAbout">${help}</small>
  </div>`;
}

function tmDetail(r, d) {
  const targets = d.destinations.map(
    (dest) => `<div class="tmDest">
    <span>${esc(dest.host)}</span><span title="${N(dest.rx)} bytes">${byte(dest.rx)}</span>
    <small>${dest.protocol === 'h3' ? 'HTTP/3 · QUIC' : esc(dest.protocol)} · ${N(dest.requests)} ${dest.requests === 1 ? 'response' : 'responses'}</small>
  </div>`,
  );
  return `<div class="stItem">
    <small title="${esc(r.tab)}">Tab ${esc(tmID(r.tab))}</small><h2>${esc(r.site)}</h2>
    <p>${esc(r.app)} · Profile ${esc(tmID(r.profile))}</p>
    <div class="stPair">
      <div><small>Bytes received</small><strong>${N(r.rx)}</strong></div>
      <div><small>Responses</small><strong>${N(r.requests)}</strong></div>
    </div>
    <p class="stInterval">${ts(r.first, true)}${r.first === r.last ? '' : ' — ' + ts(r.last, true)}</p>
  </div>
  <div class="stPeers">
    <div class="stCaption"><h3>Destinations by protocol</h3></div>
    ${targets.join('')}
    ${targets.length === 200 && d.truncated ? '<small>Showing the first 200 groups by received bytes.</small>' : ''}
  </div>`;
}

async function tmSelect(c, index, focus = false) {
  const m = c.measurements;
  const row = m.report?.rows[index];
  if (!row) return;
  m.selected = index;
  for (const item of el('tmList').querySelectorAll('button')) {
    const selected = +item.dataset.val === index;
    item.tabIndex = selected ? 0 : -1;
    item.setAttribute('aria-pressed', selected);
    if (selected) {
      if (focus) item.focus({ preventScroll: true });
      item.scrollIntoView({ block: 'nearest' });
    }
  }
  const detail = el('tmDetail');
  const id = ++c.serial;
  detail.scrollTop = 0;
  detail.textContent = 'Reading destinations…';
  detail.setAttribute('aria-busy', 'true');
  // Compare the full scope and interval. Another browser or profile can
  // report the same tab label.
  const q = { browser: row.app, profile: row.profile, tab: row.tab, span: m.span, end: m.report.end };
  try {
    const d = await request('tabTraffic', q);
    if (!tmCurrent(c, id)) return;
    if (!tmMatches(d, q) || d.summary.rx !== row.rx || d.summary.requests !== row.requests)
      throw Error('These measurements have changed. Refresh to read this tab again.');
    detail.innerHTML = tmDetail(row, d);
  } catch (e) {
    if (!tmCurrent(c, id)) return;
    detail.innerHTML = `<div role="alert">${esc(e.message)} ${trAction('Reload', 'Refresh')}</div>`;
  } finally {
    if (tmCurrent(c, id)) detail.removeAttribute('aria-busy');
  }
}

transportDialog.addEventListener('change', (e) => {
  const c = transportState;
  if (c?.tab !== 'tabs' || !c.measurements.report) return;
  const m = c.measurements;
  if (e.target.id === 'tmSpan') m.span = +e.target.value;
  else if (e.target.id === 'tmProfile') {
    const p = e.target.value && m.report.profiles[+e.target.value];
    if (p && p.app !== c.browser) return trLoad(c, p.app, p.profile);
    m.profile = p ? p.profile : '';
  } else return;
  return tmFetch(c);
});

transportDialog.addEventListener('keydown', (e) => {
  const c = transportState;
  if (c?.tab !== 'tabs' || e.target.dataset.act !== 'transportMeasure') return;
  const i = +e.target.dataset.val,
    n = c.measurements.report.rows.length;
  const index = { Home: 0, End: n - 1, ArrowDown: i + 1, ArrowUp: i - 1 }[e.key];
  if (Number.isInteger(index)) {
    e.preventDefault();
    tmSelect(c, cl(index, 0, n - 1), true);
  }
});
