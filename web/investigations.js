// A finding and its evidence always travel together. The live dashboard
// may advance underneath this dialog, but an open investigation never does.
const ivDialog = document.createElement('dialog');
ivDialog.id = 'ivDialog';
ivDialog.setAttribute('aria-labelledby', 'ivHeading');
document.body.append(ivDialog);
let ivSession = null;

function ivClose() {
  const s = ivSession;
  if (!s) return;
  ivSession = null;
  agentRelease(s);
  aiRelease(s);
  ivDialog.removeAttribute('aria-busy');
  ivDialog.close();
  ivDialog.replaceChildren();
  if (s.transport && s.transport === transportState && s.transport.tab === 'traffic')
    stSchedule(s.transport, 3000);
  const origin = s.button.isConnected ? s.button : caseHost()?.querySelector('[data-act=caseExplain]');
  origin?.focus({ preventScroll: true });
}
function ivSavedValid(d, state) {
  const policy = state?.alertSnapshots;
  const r = d.saved;
  return (
    Number.isSafeInteger(policy?.revision) &&
    policy.revision === r.revision &&
    (policy.mode === 'details' || policy.mode === 'totals') &&
    (r.mode === 'totals' || r.mode === policy.mode) &&
    r.at === d.note.t &&
    r.at <= state.now &&
    r.at - 60 >= state.now - state.retention &&
    Number.isSafeInteger(r.expires) &&
    r.expires <= r.at - 60 + state.retention &&
    state.now <= r.expires
  );
}
function ivCheckSaved(d) {
  // A delayed case reply can cross an erase or arrive while updates are held.
  if (d.saved && (!ivSavedValid(d, S) || (held && !ivSavedValid(d, held)))) delete d.saved;
}
function ivSavedReady(s) {
  return s === ivSession && s.live && S.live && s.data.saved &&
    ivSavedValid(s.data, S) && (!held || ivSavedValid(s.data, held));
}
function ivSavedDisclosure(d) {
  const r = d.saved;
  const fields = ['the alert rule', 'sampling coverage'];
  if (r.good && !r.limited) fields.push('traffic totals');
  if (r.peers.length) fields.push('ranked destinations');
  if (r.trace) fields.push('sender and follow-up byte counts');
  if (r.processes.length) fields.push('CPU and memory readings');
  if (r.listeners.length) fields.push('listener protocols');
  return 'The summary includes ' + checkList(fields) +
    '. Names, addresses, operators, process IDs, ports and exact times stay private.';
}
function ivValidate(action, state) {
  aiValidateSession(action, state);
  const s = ivSession;
  const stale = (d) => d?.saved && !ivSavedValid(d, state);
  const expired = stale(s?.data);
  if (stale(caseState?.detail)) {
    delete caseState.detail.saved;
    drawCase(caseState);
  }
  if (expired) return ivClose();
  if (!s) return;
  if (
    action !== 'snapshot' ||
    s.live !== state.live ||
    s.retention !== state.retention ||
    s.enabled !== state.brave?.enabled ||
    s.sessionStart !== state.start ||
    state.now - state.retention > s.oldest ||
    state.now < s.opened
  )
    return ivClose();
  // The pin can outlive the oldest part of a full-retention chart.
  if (s.chart && s.data && state.now - state.retention > s.chart.start) {
    el('ivTrace').innerHTML = ivTrace(s, s.data.point, state.now);
  }
}

function ivTrace(s, p, now) {
  const cutoff = now - s.retention;
  let graph = s.transport.traffic.graph;
  if (cutoff > s.chart.start) {
    const points = graph.points.filter((r) => r.observedFrom >= cutoff);
    if (!points.length) return '';
    graph = sgModel({ ...s.chart, timeline: { step: graph.step, points } });
  }
  return sgDrawing(graph) + '<b style="left:' + 100 * graph.at(p) + '%"></b>';
}
const ivReturn = `<button id="ivClose">${icon('arrow-left')}Back</button>`;
function ivOpen(button, transport, oldest) {
  const s = (ivSession = {
    nested: !!button.closest('dialog'),
    button,
    transport,
    oldest,
    opened: (held || S).now,
    sessionStart: (held || S).start,
    live: S.live,
    retention: S.retention,
    enabled: S.brave?.enabled,
    history: [],
  });
  ivDialog.innerHTML =
    '<div class="ivStatus"><span id="ivHeading" role="status">Reading local evidence…</span><button id="ivClose">Close</button></div>';
  ivDialog.showModal();
  return s;
}
function ivOldest(d, retention) {
  return Math.max(
    d.asOf - retention,
    Math.min(
      d.before.start,
      d.transfer?.baseline.oldest ?? d.before.start,
      ...d.related.map((r) => r.t),
      ...(d.transport?.rows || []).map((r) => r.t),
    ),
  );
}
function ivAlert(d, button, saved = false) {
  const state = held || S;
  const floor = ivOldest(d, state.retention);
  ivCheckSaved(d);
  if (state.now - state.retention > floor || (saved && !d.saved)) return loadCase(caseState);
  const s = ivOpen(button, null, floor);
  const preferSaved = d.saved && (saved || !d.during.good || caseMoreCoverage(d));
  ivShow(s, d, preferSaved ? 'saved' : d.findings[0]);
  if (aiAutomatic && !preferSaved) aiStart(s);
}
function ivSpike(c, t, button) {
  const d = c.traffic.data;
  if (!d?.revision || el('trBody').getAttribute('aria-busy') === 'true') return;
  c.liveTicket = 0;
  const s = ivOpen(button, c, Math.max(d.start, t));
  s.chart = d;
  const metric = c.traffic.graph.metric;
  s.focus = Object.hasOwn(ivLanes, metric) ? metric : null;
  ivRead(s, t);
}
async function ivRead(s, t) {
  const chart = s.chart;
  const token = (s.pending = {});
  ivDialog.setAttribute('aria-busy', 'true');
  try {
    const result = await request('spikeDetail', { revision: chart.revision, t, focus: s.focus });
    if (s !== ivSession || token !== s.pending) return;
    if (
      result.schema !== 'sillage.investigation/v1' ||
      result.kind !== 'spike' ||
      result.revision !== chart.revision ||
      result.t !== t ||
      result.point.t !== t ||
      result.anchor.key !== chart.selected.key ||
      result.anchor.browser !== chart.browser ||
      result.anchor.group !== chart.group ||
      result.anchor.t !== t ||
      result.anchor.start !== chart.start ||
      result.anchor.end !== chart.end ||
      result.anchor.step !== chart.timeline.step ||
      result.asOf !== chart.asOf ||
      s.transport !== transportState ||
      s.transport.traffic.data !== chart
    )
      throw Error('The selected sample changed. Refresh Site traffic.');
    if (s.data)
      s.history.push({
        data: s.data,
        section: s.data.findings[s.items.indexOf(s.section)],
        scroll: el('ivScroll').scrollTop,
      });
    s.opened = Math.max(s.opened, result.measuredAsOf);
    s.oldest = Math.min(
      s.oldest,
      result.start,
      result.point.observedFrom,
      ...result.comparison.peaks.map((r) => r.observedFrom),
    );
    ivShow(s, result, result.findings.find((f) => f.metric === s.focus) || result.findings[0]);
  } catch (e) {
    if (s !== ivSession || token !== s.pending) return;
    if (s.data) el('ivNote').textContent = e.message;
    else {
      ivDialog.innerHTML =
        '<div class="ivStatus"><span id="ivHeading" role="alert">' +
        esc(e.message) +
        '</span><button id="ivClose">Close</button></div>';
      el('ivClose').focus();
    }
  } finally {
    if (s === ivSession && token === s.pending) {
      s.pending = null;
      ivDialog.removeAttribute('aria-busy');
    }
  }
}
function ivSamples(n, word) {
  return N(n) + ' ' + word + (n === 1 ? '' : 's');
}
const ivStamp = (a, b) =>
  ts(a, true) +
  (a === b ? '' : ' – ' + ts(b, new Date(a * 1000).toDateString() !== new Date(b * 1000).toDateString()));
const ivPart = (value, total) =>
  total ? ((100 * value) / total).toLocaleString('en-US', { maximumFractionDigits: 1 }) + '%' : '—';
const ivItem = (section, title, text, index = null) => ({ section, title, text, index });
const ivSections = {
  saved: 'Saved snapshot',
  peers: 'Destinations',
  comparison: 'Earlier peaks',
  measured: 'Measured tabs',
  windows: 'Intervals',
  processes: 'Processes',
  transfer: 'Upload trace',
  requests: 'Request sources',
  listeners: 'Listeners',
  transport: 'Connection check',
  related: 'Nearby alerts',
};

const ivLanes = { rx: 'download', tx: 'upload', newConnections: 'connection' };
function ivSpikeItem(s, d, f) {
  const { point: p, comparison: c, measured: m } = d;
  const side = s.chart.group === 'source' ? 'destination' : 'source';
  const item = (title, text) => ivItem(f.section, title, text, f.index);
  switch (f.kind) {
    case 'leader': {
      const row = p.peers[f.index],
        key = f.metric;
      const name = key === 'rx' ? 'Download' : 'Upload';
      if (key === 'newConnections')
        return item(
          ivSamples(p[key], 'new connection'),
          row ? row.name + ' led with ' + N(row[key]) + '.' : 'No single ' + side + ' had a clear lead.',
        );
      return item(
        name + ' · ' + sgRate(p[key] / p.elapsed),
        row
          ? row.name +
              ' accounted for ' +
              ivPart(row[key], p[key]) +
              ' of ' +
              byte(p[key]) +
              (p.excluded[key] ? ' assigned.' : '.')
          : 'No single ' + side + ' can be identified as the leader for these bytes.',
      );
    }
    case 'quiet':
      return item(
        'No assigned bytes',
        'Shared or unmatched traffic may still have moved during this sample.',
      );
    case 'comparison': {
      const n = c.peaks.length;
      if (c.shared)
        return item(
          'Shared activity',
          'Other sockets could also belong to this selection. This sample is excluded from comparisons.',
        );
      const earlier = c.peaks[0]?.uploadLeader;
      const title = f.changed
        ? 'A different ' + side + ' led uploads'
        : ivSamples(n, 'earlier ' + ivLanes[c.metric] + ' peak');
      if (!c.complete)
        return item(
          'Incomplete sample',
          'The interval is partial or has a gap. Choose a fully covered sample to compare.',
        );
      if (!c.leader) return item('No comparable peak', 'A comparison needs a clear leading ' + side + '.');
      if (c.medianTxRate == null)
        return item(title, 'A baseline needs three earlier peaks with the same leading ' + side + '.');
      return item(
        title,
        (f.changed
          ? earlier + ' led uploads at all ' + n + ' matching ' + ivLanes[c.metric] + ' peaks. '
          : '') +
          'Upload reached ' +
          sgRate(p.tx / p.elapsed) +
          ' here, compared with a median of ' +
          sgRate(c.medianTxRate) +
          ' at those peaks.',
      );
    }
    case 'measured': {
      const warning =
        (m.settling ? 'Recent responses may still arrive. ' : '') +
        (m.limited ? 'Some measurements may be missing. ' : '');
      if (m.state === 'observed')
        return item(
          ivSamples(m.matches, 'completed response'),
          warning +
            byte(m.rx) +
            ' received across ' +
            ivSamples(m.total, 'measured tab') +
            ' open to this site. Uploads cannot be assigned to a tab.',
        );
      return item(
        'Tab evidence',
        m.state === 'empty'
          ? warning + 'No completed responses are on record for tabs open to this site.'
          : 'Tab measurements are unavailable for this interval.',
      );
    }
  }
}
function ivAlertItem(d, f) {
  const { section, index: i, kind } = f;
  const during = d.during;
  const item = (title, text) => ivItem(section, title, text, f.indices || i);
  switch (kind) {
    case 'window':
      return item(
        'At the flag',
        f.comparable
          ? 'The app sent ' +
              byte(during.tx) +
              ' in the flagged minute and ' +
              byte(d.before.tx) +
              ' in the minute before.'
          : 'Coverage is insufficient to compare the two minutes. Inspect the recorded intervals.',
      );
    case 'recipient': {
      const p = d.peers[i];
      if (!p && caseMoreCoverage(d))
        return item('Destinations', 'The remaining records cannot rank recipients for the whole minute.');
      return item(
        'Largest recipient',
        p
          ? byte(p.tx) +
              ' went to ' +
              p.remote +
              '.' +
              (f.newCount ? ' Newly seen addresses received ' + byte(f.newTx) + ' in total.' : '')
          : 'No unique recipient can be established from the available transfers.',
      );
    }
    case 'transfer':
      return item('Upload trace', ivTransferSummary(d));
    case 'process': {
      const p = d.processes[i];
      if (!p && caseMoreCoverage(d) && ['tx', 'rx'].includes(f.metric))
        return item('Process evidence', 'The connection history has gaps in per-process traffic.');
      if (!p) return item('Process evidence', 'No single process stands out in the available records.');
      const metric = {
        tx: byte(p.tx) + ' sent',
        rx: byte(p.rx) + ' received',
        cpu: 'session peak of ' + pct(p.cpu) + ' CPU',
        rss: 'session peak of ' + byte(p.rss) + ' resident memory',
      };
      return item('Process evidence', p.name + ' · PID ' + p.pid + ' · ' + metric[f.metric] + '.');
    }
    case 'listener': {
      const r = d.listeners[i];
      return item(
        'Listening socket',
        r
          ? r.proto + ' on ' + addr(r.local, r.lport) + '. Reachability is unknown.'
          : 'No single listening socket could be confirmed at the flag.',
      );
    }
    case 'requests': {
      if (!d.browser.enabled)
        return item('Request source', 'Site Inspector is off. Browser evidence is unavailable.');
      const r = d.browser.matches[i];
      return item(
        'Request source',
        r
          ? 'The browser reported ' +
              r.source +
              ' in the same sample. A request match cannot identify the sender.'
          : 'The available browser matches do not establish a single initiator at the flag.',
      );
    }
    case 'transport': {
      const r = d.transport?.rows[i];
      return item(
        'Connection check',
        r
          ? r.host + ' · ' + r.signal + '.'
          : 'The original browser observation is unavailable. Nearby traffic cannot replace it.',
      );
    }
    case 'related': {
      const r = d.related[i];
      if (!r)
        return item(
          'Nearby alerts',
          'Other alerts occurred within ten minutes. Timing alone cannot link their causes.',
        );
      return item('Same app · ' + ts(r.t), r.title + '. Proximity alone cannot link the causes.');
    }
  }
}

function ivMetric(label, value) {
  return '<span>' + label + '<strong>' + esc(value) + '</strong></span>';
}
function ivMinuteStrip(d, saved) {
  const r = saved ? d.saved : d.during;
  const show = r.good && !r.limited;
  const scope = saved
    ? r.scope === 'All' ? 'Measured sockets' : 'Measured public IPs'
    : d.scope === 'All' ? 'All sockets' : 'Public IPs';
  return (
    '<div>' + scope + ' · Minute ending' +
    ' <br>' + ts(d.note.t, true) + '</div>' +
    ivMetric('Received', show ? byte(r.rx) : '—') +
    ivMetric('Sent', show ? byte(r.tx) : '—') +
    ivMetric('Active addresses', show ? N(r.active) : '—') +
    ivMetric(saved ? 'Coverage' : 'Detail', r.limited ? '—' : caseCoverage(r) + '%')
  );
}
function ivShow(s, d, initial, scroll = 0) {
  if (s.data !== d) agentRelease(s);
  const site = d.kind === 'spike',
    chart = s.chart;
  const items = d.findings.map((f) => (site ? ivSpikeItem(s, d, f) : ivAlertItem(d, f)));
  const label = site ? chart.selected.name : d.note.app;
  const title = site
    ? (chart.browser || 'All browsers') + ' · ' + stKinds[chart.selected.kind]
    : d.note.title;
  const when = site ? ivStamp(d.start, d.end) : ts(d.note.t, true);
  const graph = site ? s.transport.traffic.graph : null;
  const p = d.point;
  const trace = site
    ? '<div id="ivTrace" class="ivTrace" role="img" aria-label="Pinned sample on the original graph. Each track has its own scale." title="Download, upload and new connections · Separate scales">' +
      ivTrace(s, p, Math.max((held || S).now, s.opened)) +
      '</div>'
    : '';
  const strip = site
    ? '<div>Estimated rates <br>' + esc(when) + '</div>' + trace +
      ivMetric('Down', graph.sharedOnly ? '—' : sgRate(p.rx / p.elapsed)) +
      ivMetric('Up', graph.sharedOnly ? '—' : sgRate(p.tx / p.elapsed)) +
      ivMetric('New connections', graph.sharedOnly ? '—' : N(p.newConnections)) +
      ivMetric('Sampled', N(+p.elapsed.toFixed(2)) + ' s')
    : ivMinuteStrip(d, false);
  const note = site
    ? 'Graph read at ' + ts(d.asOf) + ' · ' + ivStamp(chart.start, chart.end)
    : 'Read at ' +
      ts(d.asOf) +
      ' · ' +
      (d.truncated ? 'Some evidence lists are truncated.' : 'Retained alert evidence');
  s.data = d;
  s.items = items;
  s.tab = 0;
  s.owners = 'name';
  s.signatures = new Map();
  // Only a separately approved snapshot run can cite the negative index.
  const saved = d.saved && ivItem('saved', ivSections.saved,
    d.saved.mode === 'totals' ? 'Minute totals only' : d.saved.trace ? 'Minute totals and upload trace' : 'Details at the flag');
  const count = items.length + (saved ? 1 : 0);
  const button = (item, i) =>
    `<button data-iv-section="${esc(item.section)}" data-item="${i}" aria-controls="ivEvidence">
      <span><strong>${esc(item.title)}</strong>${esc(item.text)}</span>
      ${count > 1 ? `<span class="ivPosition">${i + (saved ? 2 : 1)} of ${count}</span>` : ''}${icon('chevron-right')}
    </button>`;
  const history = caseMoreCoverage(d) ? '<h3 class="ivHistory">Remaining history</h3>' : '';
  const buttons = (saved ? button(saved, -1) : '') + history + items.map(button).join('');
  ivDialog.innerHTML = `<section class="ivShell">
    <div class="ivHead">
      ${s.history.length ? '<button id="ivBack">' + icon('arrow-left') + 'Back</button>' : s.nested ? ivReturn : ''}
      <div><h1 id="ivHeading" title="${esc(label)}">${esc(label)}</h1><p>${esc(title)}</p>
      </div>
      ${site ? '' : aiHeader(saved, s.live)}
      <button id="ivShare" aria-haspopup="dialog" ${s.live ? '' : 'disabled'}>${icon('share-2')}Share this case</button>
      ${saved ? `<button id="ivShareSaved" aria-haspopup="dialog" ${s.live ? '' : 'disabled'}>${icon('share-2')}Share snapshot</button>` : ''}
      ${s.nested && !s.history.length ? '' : `<button id="ivClose" title="Close investigation" aria-label="Close investigation">${icon('x')}</button>`}
    </div>
    <div class="ivStrip${site ? ' withTrace' : ''}">
      ${strip}
    </div>
    <div class="ivBody">
      <section id="ivFindings" aria-label="Findings">
        ${site ? '' : '<h2>' + esc(d.assessment.title) + '</h2><p>' + esc(d.assessment.reason) + '</p>'}
        ${buttons}
        ${site ? '' : '<p class="ivAdvice">' + esc(d.assessment.action) + '</p>'}
      </section>
      <section id="ivEvidence" aria-label="Linked evidence"></section>
      ${site ? '' : aiPanel()}
    </div>
    <div class="ivFooter">
      <span id="ivNote" role="status">${esc(note)}</span>${site ? '' : aiOption()}
      ${saved ? '<span class="ivSavedExpiry">' + (s.live ? 'Local AI and MCP each need separate approval' : 'Resume monitoring to run AI or share this snapshot') + ' · Snapshot expires by ' + ts(d.saved.expires, true) + '</span>' : ''}
    </div>
  </section>`;
  ivView(s, saved && initial === 'saved' ? -1 : Math.max(0, d.findings.indexOf(initial)));
  if (scroll) el('ivScroll').scrollTop = scroll;
  const heading = el('ivHeading');
  heading.tabIndex = -1;
  heading.setAttribute('aria-label', label + ' · ' + when);
  heading.focus({ preventScroll: true });
}

// Cells are rendered by the section that owns their data and markup.
function ivTable(columns, rows, marked = null, empty = 'No matching records in this interval.') {
  if (!rows.length) return '<p class="ivEmpty">' + esc(empty) + '</p>';
  const labels = columns.map((col) => `<th scope="col">${esc(col)}</th>`).join('');
  const body = rows
    .map((row, i) => {
      const cells = row.map((v) => `<td>${v}</td>`).join('');
      const current = Array.isArray(marked) ? marked.includes(i) : marked === i;
      return `<tr${current ? ' aria-current="true"' : ''}>${cells}</tr>`;
    })
    .join('');
  return `<table><thead><tr>${labels}</tr></thead><tbody>${body}</tbody></table>`;
}

function ivSpikeRows(s, item) {
  const d = s.data,
    p = d.point,
    side = s.chart.group === 'source' ? 'Destination' : 'Source';
  if (item.section === 'peers') {
    const rows = p.peers.slice();
    for (const [k, label] of [
      ['other', 'Other'],
      ['unresolved', 'Unresolved'],
    ])
      if (p[k].rx || p[k].tx || p[k].newConnections) rows.push({ ...p[k], name: label });
    return [
      ivTable(
        [side, 'Received', 'Sent', 'New'],
        rows.map((r) => [esc(r.name), byte(r.rx), byte(r.tx), N(r.newConnections)]),
        item.index,
      ),
      d.comparison.shared
        ? ivExcluded(p.excluded)
        : 'Estimated bytes and new connections in this sample. Ownership uses the original graph range. Shared bytes stay unassigned.',
    ];
  }
  if (item.section === 'comparison') {
    const c = d.comparison;
    return [
      ivTable(
        ['Sample', 'Down', 'Up', c.metric === 'newConnections' ? 'New' : 'Top upload'],
        [...c.peaks]
          .reverse()
          .map((r) => [
            '<button data-iv-time="' +
              r.t +
              '">' +
              ts(Math.max(r.t, s.chart.start), s.chart.span >= 86400) +
              ' ' +
              icon('arrow-up-right') +
              '</button>',
            esc(sgRate(r.rx / r.elapsed)),
            esc(sgRate(r.tx / r.elapsed)),
            c.metric === 'newConnections' ? N(r.newConnections) : esc(r.uploadLeader || 'Unclear'),
          ]),
        null,
        c.shared
          ? ivExcluded(p.excluded)
          : !c.complete || !c.leader
            ? item.text
            : 'No earlier peak on this graph qualified for comparison.',
      ),
      'Each ' +
        ivLanes[c.metric] +
        ' peak exceeds two covered samples on either side. All five precede the pin. Peaks must share the leading ' +
        side.toLowerCase() +
        ' with this sample.',
    ];
  }
  const m = d.measured,
    t = m.tabs[s.tab];
  const rows = ivTable(
    ['Session', 'Browser', 'Responses', 'Received'],
    m.tabs.map((r, i) => [
      '<button data-iv-tab="' +
        i +
        '" aria-pressed="' +
        (i === s.tab) +
        '">Profile ' +
        r.profile +
        ' · Tab ' +
        r.tab +
        '</button>',
      esc(r.app),
      N(r.matches),
      byte(r.rx),
    ]),
    s.tab,
    m.state === 'unavailable'
      ? 'Precision measurements are unavailable.'
      : 'No completed responses are on record for tabs open to this site.',
  );
  const hosts = t
    ? '<h3>Tab ' +
      t.tab +
      ' · ' +
      (t.more ? 'Top destinations' : 'Destinations') +
      '</h3>' +
      ivTable(
        ['Host', 'Responses', 'Received'],
        t.hosts.map((h) => [esc(h.name), N(h.matches), byte(h.rx)]),
      )
    : '';
  return [
    rows + hosts,
    (m.limited ? 'Some measurements may be missing. ' : '') +
      (m.settling ? 'Recent responses may still arrive. ' : '') +
      (m.total > m.tabs.length ? 'Showing the largest ' + m.tabs.length + ' sessions. ' : '') +
      'Precision counts entire responses when they finish. A tab can use a different connection. Labels apply only to this sample. Read at ' +
      ts(d.measuredAsOf) +
      '.',
  ];
}
function ivExcluded(counts) {
  return (
    'Excluded from this estimate · ' +
    byte(counts.rx) +
    ' received, ' +
    byte(counts.tx) +
    ' sent and ' +
    ivSamples(counts.newConnections, 'new connection') +
    ' on ambiguous sockets. Ownership is unknown.'
  );
}
function ivSavedRows(d) {
  const r = d.saved;
  const shown = r.good && !r.limited;
  const partial = r.coverage < 54 || r.good < r.samples;
  const summary = r.limited
    ? 'The scan reached its limit. Minute totals are unavailable.'
    : !r.good
      ? 'No traffic counters covered the flagged minute.'
      : N(r.good) + ' of ' + ivSamples(r.samples, 'poll') + ' with detail' +
        (partial ? ' · Partial coverage' : '');
  const rows = ['<p>' + ivStamp(r.at - 60, r.at) + ' · ' + summary + '</p>'];
  if (shown) rows.push('<p>Coverage measures sampling time. Some sockets may be missing.</p>');
  const process = (p) => esc(p.name) + '<small>PID ' + esc(p.pid) + '</small>';
  const address = (p) => esc(p.remote) + '<small>' + esc(p.operator || 'Unmapped network') + '</small>';
  if (shown && r.scope === 'All')
    rows.push(ivTable(['Socket scope', 'Received', 'Sent'], [
      ['All', byte(r.rx), byte(r.tx)],
      ['Public IPs only', byte(r.publicRx), byte(r.publicTx)],
    ]));
  if (r.mode === 'totals') {
    if (shown && r.scope === 'Internet' && r.rx + r.tx)
      rows.push('<h3>Public traffic</h3>', ivTable(['Direction', 'Volume', 'Share'], [
        ['Received', byte(r.rx), ivPart(r.rx, r.rx + r.tx)],
        ['Sent', byte(r.tx), ivPart(r.tx, r.rx + r.tx)],
      ]));
    return [rows.join(''), 'Totals only. The snapshot excludes process names, IDs and addresses.'];
  }
  const trace = r.trace;
  if (shown && trace) {
    const later = trace.coverage > 0;
    const amounts = (name, tx, extra) => [
      name, byte(tx), later ? byte(extra) : '—', byte(tx + extra),
    ];
    const senders = trace.senders.map((p) => amounts(process(p), p.tx, p.later));
    if (trace.otherTx || trace.otherLater)
      senders.push(amounts('Other or unknown', trace.otherTx, trace.otherLater));
    senders.push(amounts('<strong>Total to this IP</strong>', trace.tx, trace.later));
    rows.push(
      '<h3>Upload trace</h3><strong>' + esc(trace.remote) + '</strong> · ' +
        esc(trace.operator || 'Unmapped network') + ' · Service unconfirmed',
      ivTable(['Sender', 'At flag', 'Later', 'Total'], senders),
      '<p>' + (later
        ? 'Later uploads to this IP · ' + ivStamp(r.at, trace.until) + ' · ' + cfSpan(trace.coverage) + ' sampled'
        : 'No later samples recorded.') + '</p>',
    );
  }
  if (!r.limited && r.peers.length)
    rows.push('<h3>Top public addresses at the flag</h3>',
      ivTable(['Address', 'Received', 'Sent'], r.peers.map((p) =>
        [address(p), shown ? byte(p.rx) : '—', shown ? byte(p.tx) : '—'])));
  if (r.processes.length)
    rows.push('<h3>Leading processes at the flag</h3>',
      ivTable(['Process', 'CPU', 'Memory'], r.processes.map((p) => [process(p), pct(p.cpu), byte(p.rss)])));
  if (r.listeners.length)
    rows.push('<h3>Listeners at the flag</h3>',
      ivTable(['Protocol', 'Port', 'PID'], r.listeners.map((p) => [esc(p.proto), esc(p.port), esc(p.pid)])));
  return [rows.join(''), r.listeners.length
    ? 'A saved listener cannot establish whether another device could reach the port.'
    : 'Process names and IDs can be reused. Saved records cannot verify a live process.'];
}
function ivAlertRows(s, f) {
  const d = s.data;
  const i = f.index;
  switch (f.section) {
    case 'saved':
      return ivSavedRows(d);
    case 'transfer':
      return ivTransferRows(s);
    case 'windows':
      return [
        ivTable(
          ['Minute', 'Received', 'Sent', 'Detail'],
          [d.before, d.during, d.after].map((w, k) => [
            ['Before', 'At flag', 'After'][k] + '<small>' + ts(w.start) + ' – ' + ts(w.end) + '</small>',
            w.good ? byte(w.rx) : '—',
            w.good ? byte(w.tx) : '—',
            caseCoverage(w) + '%',
          ]),
          1,
        ),
        'Each interval excludes its start and includes its end. Comparison requires at least 90% detail in both minutes and a valid sample at the flag.',
      ];
    case 'peers':
      return [
        ivTable(
          ['Address', 'Received', 'Sent', 'New'],
          d.peers.map((p) => [
            esc(p.remote) + '<small>' + esc(p.route?.name || p.scope) + '</small>',
            byte(p.rx),
            byte(p.tx),
            p.new == null ? '—' : p.new ? 'Yes' : 'No',
          ]),
          i,
        ),
        'New means absent from earlier retained observations for this app. An address can serve multiple sites.',
      ];
    case 'processes':
      return [
        ivTable(
          ['Process', 'Received', 'Sent', 'CPU / RAM'],
          d.processes.map((p) => [
            esc(p.name) + '<small>PID ' + p.pid + (p.ambiguous ? ' · Reused' : '') + '</small>',
            byte(p.rx),
            byte(p.tx),
            p.cpu == null ? '—' : pct(p.cpu) + '<small>' + byte(p.rss) + '</small>',
          ]),
          i,
        ),
        'CPU and memory are session peaks. The peak can fall outside this minute. Process totals alone cannot identify the recipient.',
      ];
    case 'requests':
      return [
        ivTable(
          ['Initiator', 'Host', 'Endpoint', 'Last'],
          d.browser.matches.map((m) => [
            esc(m.source || 'Unknown'),
            esc(m.host),
            esc(addr(m.ip, m.port)),
            ts(m.last),
          ]),
          i,
          d.browser.enabled ? 'No browser matches for these endpoints.' : 'Site Inspector is off.',
        ),
        (d.browser.truncated ? 'Only part of the list is shown. ' : '') +
          'Matches use the same browser and sampled endpoint. Frames and workers may initiate requests.',
      ];
    case 'transport':
      return [
        ivTable(
          ['Host', 'Reported source', 'Signal', 'Time'],
          (d.transport?.rows || []).map((r) => [
            esc(addr(r.host, r.port)),
            esc(trSource(r)),
            esc(r.signal),
            ts(r.t),
          ]),
          i,
          'The original browser report is unavailable.',
        ),
        (d.transport?.truncated ? 'Only part of the list is shown. ' : '') +
          'Only a highlighted report is linked to this alert. Nearby observations can have different causes.',
      ];
    case 'listeners':
      return [
        ivTable(
          ['Listener', 'Protocol', 'PID', 'First seen'],
          d.listeners.map((r) => [esc(addr(r.local, r.lport)), esc(r.proto), N(r.pid), ts(r.first)]),
          i,
        ),
        'Opening a port does not establish that a remote device could connect.',
      ];
    case 'related':
      return [
        ivTable(
          ['Alert', 'Time'],
          d.related.map((r) => [esc(r.title), ts(r.t, true)]),
          i,
        ),
        'Other alerts within ten minutes for this app. Timing is context only.',
      ];
  }
}
function ivView(s, index) {
  const saved = index === -1;
  if (saved && !s.data.saved) return;
  if (s.section && saved !== (s.section.section === 'saved')) {
    // A grant or a running job belongs to exactly one evidence source.
    agentRelease(s);
    aiReset(s);
  } else if (s.ai) aiShow(s, false);
  const item = saved ? { section: 'saved' } : s.items[index];
  if (s.data.saved) {
    ivDialog.querySelector('.ivShell').classList.toggle('ivLocal', saved);
    ivDialog.querySelector('.ivStrip').innerHTML = ivMinuteStrip(s.data, saved);
  }
  s.section = item;
  const evidence = el('ivEvidence');
  const [html, caption] = s.chart ? ivSpikeRows(s, item) : ivAlertRows(s, item);
  const check = s.ai?.steps.find(
    (step) => step.finding === index && ['socket_link', 'follow_up', 'connection_pattern'].includes(step.key),
  );
  const label =
    item.section === 'peers' && s.chart?.group === 'destination' ? 'Sources' : ivSections[item.section];
  evidence.innerHTML = `<h2 data-iv-view="${esc(item.section)}" aria-live="polite">${esc(label)}</h2>
    <div id="ivScroll" tabindex="0" role="region" aria-label="${esc(label)}">${html}</div>
    <p>${esc(check?.text || caption)}</p>`;
  el('ivFindings')
    .querySelectorAll('button')
    .forEach((b) => b.setAttribute('aria-pressed', +b.dataset.item === index));
  const row = evidence.querySelector('[aria-current=true]');
  if (row) row.scrollIntoView({ block: 'nearest' });
}
ivDialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  ivClose();
});
ivDialog.addEventListener('click', (e) => {
  const s = ivSession,
    b = e.target.closest('button');
  if (!s) return;
  if (e.target === ivDialog || b?.id === 'ivClose') return ivClose();
  if (!b || s.pending) return;
  if (b.dataset.ivOwners || b.dataset.ivVerify) return ivOwnerAction(s, b);
  if (b.id === 'ivShare' || b.id === 'ivShareSaved') return agentOpen(b, s);
  if (b.id === 'ivBack') {
    const prev = s.history.pop();
    return ivShow(s, prev.data, prev.section, prev.scroll);
  }
  if (b.dataset.ivTime) return ivRead(s, +b.dataset.ivTime);
  if (b.dataset.ivTab) {
    s.tab = +b.dataset.ivTab;
    ivView(s, s.items.indexOf(s.section));
    el('ivEvidence').querySelector('[aria-pressed=true]')?.focus({ preventScroll: true });
  } else if (b.dataset.item) ivView(s, +b.dataset.item);
});
