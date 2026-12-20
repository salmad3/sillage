let report = null,
  exSeq = 0,
  hasCustomExplore = false,
  ex = {},
  exStack = [],
  exTab = 'summary',
  selectedNote = null,
  exError = '',
  config = null;
function resetExplore() {
  report = null;
  exSeq++;
  exStack = [];
  exError = '';
  selectedNote = null;
  exTab = 'summary';
  ex = { end: S.now, start: Math.max(S.now - S.retention, S.now - span) };
}
function launchExplore(fields = {}, note = null) {
  resetExplore();
  hasCustomExplore = true;
  selectedNote = note;
  ex = { ...ex, ...fields };
  ex.start = Math.max(S.now - S.retention, ex.start);
  go('explore');
}
function refine(changes, remember = true) {
  if (remember) exStack.push({ ex: { ...ex }, tab: exTab, note: selectedNote });
  if (exStack.length > 40) exStack.shift();
  ex = { ...ex, ...changes };
  if (
    changes.app !== undefined ||
    changes.remote !== undefined ||
    changes.start ||
    changes.scope !== undefined ||
    changes.search !== undefined
  )
    exTab = ex.remote && ex.app ? 'flows' : ex.app ? 'destinations' : ex.remote ? 'apps' : 'summary';
  if (selectedNote && (ex.app !== selectedNote.app || ex.start > selectedNote.t || ex.end < selectedNote.t))
    selectedNote = null;
  report = null;
  exError = '';
  el('scroll').scrollTop = 0;
  controls();
  render();
  fetchExplore();
}
async function fetchExplore() {
  const seq = ++exSeq;
  try {
    const r = await request('investigate', ex);
    if (view !== 'explore' || seq !== exSeq) return;
    report = r;
    ex.start = r.start;
    ex.end = r.end;
    exError = '';
    controls();
    render();
  } catch (e) {
    if (view === 'explore' && seq === exSeq) {
      exError = e.message;
      render();
    }
  }
}
function localDate(t) {
  const d = new Date(t * 1000);
  return new Date(+d - 60000 * d.getTimezoneOffset()).toISOString().slice(0, 19);
}
function exploreControls() {
  let ranges = Object.fromEntries(Object.entries(rangeLabels).filter(([k]) => +k <= S.retention));
  const back = btn(
    'exBack',
    '',
    'arrow-left',
    '',
    '',
    'title="Previous selection" aria-label="Previous selection" ' + (exStack.length ? '' : 'disabled'),
  );
  const dates = btn(
    'dates',
    ts(ex.start, true) +
      ' – ' +
      ts(
        ex.end,
        ex.end - ex.start >= 86400 || new Date(ex.end * 1000).getDate() !== new Date(ex.start * 1000).getDate(),
      ),
    'calendar-days',
  );
  const focus = ['app', 'remote', 'scope', 'search']
    .filter((k) => ex[k])
    .map((k) => btn('dropFocus', String(ex[k]).slice(0, 50), 'x', 'highlight', k))
    .join('');
  return (
    (reviewBack ? btn('reviewReturn', 'Review', 'arrow-left') : '') +
    back +
    dates +
    segments('exPeriod', ranges, ex.end - ex.start) +
    btn('focusFilters', 'Filter', 'list-filter') +
    btn('exLatest', '', 'refresh-cw', '', '', 'title="Move window to latest sample" aria-label="Move to latest"') +
    btn(
      'exportPage',
      '',
      'download',
      '',
      '',
      'title="Export the displayed rows as CSV" aria-label="Export results" ' + (!report ? 'disabled' : ''),
    ) +
    (focus
      ? `<div class="focusTags row"><span class="hint">Filtered by</span>${focus}${btn('exAll', 'Clear all', '', 'ghost')}</div>`
      : '')
  );
}
function compareBox(r) {
  const p = r.previous,
    seconds = Math.max(1, r.end - r.start + 1);
  const fmt = (k, v) => (['rx', 'tx'].includes(k) ? byte(v) : N(v));
  const ratio = (a, field) => Math.min(100, Math.floor((100 * (a[field] || 0)) / seconds));
  const sameLength = p.available && p.end - p.start === r.end - r.start;
  const basis = r.basis === 'sockets' ? 'detailedCoverage' : 'coverage';
  let partial = false;
  const rows = Object.entries({
    rx: 'Download',
    tx: 'Upload',
    apps: 'Socket apps',
    connections: 'Connections',
    destinations: 'Distinct IPs',
    alerts: 'Alerts',
  })
    .map(([k, label]) => {
      const val = r.totals[k],
        old = p[k];
      const field = ['rx', 'tx'].includes(k) ? basis : 'detailedCoverage',
        a = ratio(r, field),
        b = ratio(p, field);
      const ok = sameLength && a >= 90 && b >= 90;
      if (!ok) partial = true;
      const diff = old ? Math.round((100 * (val - old)) / old) : 0;
      const change = !ok ? '—' : !old && val ? 'New' : (diff > 0 ? '+' : '') + N(diff) + '%';
      const show = (period, n) => (period[field] > 0 || k === 'alerts' ? fmt(k, n) : '—');
      return `<div class="comparison"><span class="${k === 'rx' ? 'down' : k === 'tx' ? 'up' : ''}">${label}</span><strong>${show(r, val)}</strong><span>${p.available ? show(p, old) : '—'}</span><b class="${ok && val !== old ? 'blue' : ''}" title="${a}% selected · ${b}% previous${ok ? '' : ' · Change needs 90% coverage in both windows'}">${change}</b></div>`;
    })
    .join('');
  const status = partial ? 'Change needs 90% coverage' : 'Coverage';
  return `<div class="panel comparisons"><div class="between"><h2>Period comparison</h2>${icon('chart-no-axes-column')}</div><div class="comparison hint"><span>Metric</span><span>Selected</span><span>Previous</span><span>Change</span></div>${rows}<div class="between coverage"><small>${status}</small><small>${ratio(r, basis)}% selected · ${p.available ? ratio(p, basis) + '% previous' : 'No prior samples'}</small></div></div>`;
}

function volBar(r, peak) {
  const line = (k, c) => `<span style="background:${c};width:${(100 * r[k]) / peak}%"></span>`;
  return `<div class="vbar">${line('rx', colors.down)}${line('tx', colors.up)}</div>`;
}
function resultTable(kind, list, small = false) {
  const max = Math.max(...list.map((r) => r.rx + r.tx), 1);
  const sizes = [
    ['rx', 'Received', 17, (r) => `<span class="down">${byte(r.rx)}</span>`, 1],
    ['tx', 'Sent', 17, (r) => `<span class="up">${byte(r.tx)}</span>`, 1],
  ];
  const address = (r) =>
    `<div class="clip">${mono(r.remote)}<small>${esc(r.scope)}${r.ports ? ' · ' + esc(r.ports) : ''}</small></div>`;
  const name = (r) => who({ app: r.app });
  const bars = ['rx', 'Volume', 20, (r) => volBar(r, max)];
  const common = kind === 'apps';
  if (small)
    return table(
      [
        [common ? 'app' : 'remote', common ? 'Application' : 'IP address', 43, common ? name : address],
        ['rx', 'Volume', 32, bars[3]],
        ['rx', 'Total', 25, (r) => byte(r.rx + r.tx), 1],
      ],
      list.slice(0, 8),
      common ? 'exploreApp' : 'destination',
    );
  switch (kind) {
    case 'apps':
      return table(
        [
          ['app', 'Application', 29, name],
          ['connections', 'Peers', 9, null, 1],
          ['minutes', 'Active min', 11, null, 1],
          ['rx', 'Volume', 17, bars[3]],
          ...sizes,
        ],
        list,
        'exploreApp',
      );
    case 'destinations':
      return table(
        [
          ['remote', 'IP and ports', 25, address],
          [
            'app',
            'Top app',
            20,
            (r) =>
              `<div class="clip">${esc(r.app)}<small>${N(r.apps)} app${r.apps === 1 ? '' : 's'} · ${N(r.connections)} peers</small></div>`,
          ],
          ['rx', 'Volume', 21, bars[3]],
          ...sizes,
        ],
        list,
        'destination',
      );
    case 'flows':
      return table(
        [
          ['app', 'App / PID', 21, (r) => who({ app: r.app }, 'PID ' + r.pid)],
          [
            'remote',
            'Endpoint',
            25,
            (r) =>
              `<div class="clip">${mono(r.scope === 'Any' ? local(r) : endpoint(r))}<small>${esc(r.proto)} · ${esc(r.interface)} · ${esc(r.scope)}</small></div>`,
          ],
          ['last', 'Last in window', 20, (r) => ts(r.last, true)],
          ...sizes,
        ],
        list,
        'result',
      );
    case 'processes':
      return table(
        [
          ['app', 'App', 23, name],
          ['name', 'Process', 24],
          ['pid', 'PID', 10],
          ['ppid', 'Parent', 10],
          ['cpu', 'Peak CPU', 15, (r) => pct(r.cpu) + (r.partial ? ' *' : ''), 1],
          ['rss', 'Peak RSS', 18, (r) => byte(r.rss) + (r.partial ? ' *' : ''), 1],
        ],
        list,
        'result',
      );
    case 'signals':
      return list.length ? list.map((n) => note(n)).join('') : unreadable('No alerts in this selection');
  }
}
function explorePage() {
  const r = report;
  if (!r)
    return panel(
      exError
        ? unreadable('Could not read this window', exError)
        : '<div class="blank">Comparing recorded activity…</div>',
    );
  const noteBlock = selectedNote
    ? `<div class="alertContext row">${icon('bell')}<div><h3>${esc(selectedNote.title)} · ${esc(selectedNote.app)} · ${ts(selectedNote.t)}</h3><small>${esc(selectedNote.body)}</small></div></div>`
    : '';
  const observed = r.basis === 'sockets' ? r.detailedCoverage : r.coverage;
  const graph = `<div class="panel plotCard interval"><div class="between"><h2>${r.basis === 'sockets' ? 'Filtered socket traffic' : 'Physical network traffic'}</h2><div class="row"><span class="down">↓ ${observed ? byte(r.totals.rx) : '—'}</span><span class="up">↑ ${observed ? byte(r.totals.tx) : '—'}</span></div></div><div id="chart" class="chart"></div><div class="footline"><div class="row">${icon('mouse-pointer-2')}Drag to narrow this window</div><span class="hint">${r.signals.length ? '○ Alerts · ' : ''}${Math.floor((100 * r.detailedCoverage) / Math.max(1, r.end - r.start + 1))}% socket coverage</span></div></div>`;
  const tabs = segments(
    'extab',
    {
      summary: 'Breakdown',
      map: 'Map',
      changes: 'Changes',
      apps: 'Applications',
      destinations: 'Destinations',
      flows: 'Sockets',
      processes: 'Processes',
      signals: 'Alerts',
    },
    exTab === 'newDestinations' ? 'changes' : exTab,
  );
  const summary = (kind) =>
    panel(
      title(kind === 'apps' ? 'Top applications' : 'Top destinations', '', link('extab', 'View all', kind)) +
        resultTable(kind, r[kind], true),
    );
  const body =
    exTab === 'map'
      ? mapPage(r)
      : ['changes', 'newDestinations'].includes(exTab)
        ? changesPage(r)
        : exTab === 'summary'
          ? `<div class="breakdown">${summary('apps')}${summary('destinations')}</div>`
          : panel(
              (exTab === 'processes' && r.processes.some((p) => p.partial)
                ? '<div class="bindingInfo">* Session peak may fall outside the selected period.</div>'
                : '') + resultTable(exTab, r[exTab]),
            );
  return (
    noteBlock +
    `<div class="analysisGrid">${graph}${compareBox(r)}</div><div class="between analysisTabs actionline">${tabs}<small>${exTab === 'summary' ? 'Select an app or IP to filter' : exTab === 'map' ? 'Select a path to inspect' : N(r[exTab]?.length) + ' results'}</small></div>` +
    body +
    `<div class="sourceNote">${r.truncated ? 'Showing up to 150 records per list. Narrow the interval for more detail. ' : ''}${esc(r.provenance)} ${r.previous.available ? 'Comparison period ' + ts(r.previous.start, true) + ' – ' + ts(r.previous.end, true) + '.' : ''}</div>`
  );
}
function dateEditor() {
  const field = (key, label) =>
    `<label>${label}<input type="datetime-local" step="1" id="date_${key}" value="${localDate(ex[key])}"></label>`;
  showModal(
    `<div class="inset"><h2>Investigation window</h2><small>Local time · within retained history</small><div class="row">${field('start', 'From')}${field('end', 'Through')}</div><div class="row">${btn('useDates', 'Apply window', 'calendar-check', 'highlight')}${btn('cancel', 'Cancel')}</div></div>`,
  );
}
function focusEditor() {
  const fields = [
    ['search', 'Search by app, IP, port or PID'],
    ['app', 'Exact application'],
    ['remote', 'Exact IP address'],
  ];
  showModal(
    `<div class="inset"><h2>Focus this investigation</h2>${fields.map(([key, label]) => `<label>${label}<input type="text" maxlength="150" id="field_${key}" autocomplete="off" value="${esc(ex[key])}"></label>`).join('')}<label>IP scope<select id="field_scope"><option value="">All scopes</option>${['Internet', 'Private', 'Loopback', 'Link-local', 'Multicast', 'Any'].map((s) => `<option ${s === ex.scope ? 'selected' : ''}>${s}</option>`).join('')}</select></label><div class="row">${btn('applyFocus', 'Apply filters', 'list-filter', 'highlight')}${btn('cancel', 'Cancel')}</div></div>`,
  );
}
const descriptions = {
  cpu: ['Sustained CPU use', 'Combined CPU, as a percentage of one core.', '%'],
  ram: ['High memory use', 'Resident memory across processes. Shared pages can overlap.', 'GiB'],
  upload: ['Sustained upload', 'All outgoing socket traffic, including local connections.', 'MiB/s'],
  burst: [
    'Unusual upload for this app',
    'Public IP uploads at least 1 MiB/s, compared with the app’s recent average. Needs 3 minutes of baseline data.',
    '×',
  ],
  spread: ['Many public destinations', 'Number of distinct public IP addresses in one minute.', 'IPs'],
  first: ['New app online', 'First public IP seen for an app in retained history, after the initial sample.'],
  listen: [
    'New listening port',
    'A newly observed listener outside loopback. Firewall rules may still limit access.',
  ],
};
function rulesPage() {
  if (!config) return '<div id="rules" class="panel blank">Loading alert rules…</div>';
  const number = (k, f, v, unit) => {
    const [min, max] = f === 'seconds' ? [1, 3600] : config.limits[k];
    return `<label class="unit"><input type="number" aria-label="${k} ${f}" required min="${min}" max="${max}" step="${k === 'spread' || f === 'seconds' ? 1 : 'any'}" id="${k}_${f}" value="${v}"><span>${unit}</span></label>`;
  };
  return `<div class="panel" id="rules">${title('Alert rules', 'Changes apply to future activity. Review alerts in their app and network context.', btn('resetRules', 'Restore defaults', 'rotate-ccw', 'ghost'))}${Object.entries(
    config.rules,
  )
    .map(([k, r]) => {
      const [name, info, unit] = descriptions[k];
      return `<div class="rule"><input type="checkbox" role="switch" aria-label="${name}" id="${k}_enabled" ${r.enabled ? 'checked' : ''}><label for="${k}_enabled"><h3>${name}</h3><small>${info}</small></label>${r.threshold ? number(k, 'threshold', r.threshold, unit) : ''}${r.seconds ? number(k, 'seconds', r.seconds, 'sec') : ''}</div>`;
    })
    .join(
      '',
    )}<div class="pager"><span>Intervals follow the three-second sampling schedule.</span>${btn('saveRules', 'Save rules', 'check', 'primary')}</div></div>`;
}
async function getRules(args = {}) {
  try {
    config = await request('rules', args);
    if (view === 'settings' && el('rules')) el('rules').outerHTML = rulesPage();
    if (args.rules || args.reset) toast('Alert rules saved.');
  } catch (e) {
    toast(e.message);
  }
}
async function exploreAction(a, v) {
  switch (a) {
    case 'exBack': {
      const item = exStack.pop();
      if (!item) break;
      selectedNote = item.note;
      ex = item.ex;
      exTab = item.tab;
      refine({}, false);
      break;
    }
    case 'map_app':
    case 'map_remote':
      refine({ [a.slice(4)]: v });
      break;
    case 'edge': {
      const l = mapEdges(report)[+v];
      if (l) refine({ app: l.app, remote: l.remote });
      break;
    }
    case 'extab':
      exTab = v;
      render();
      break;
    case 'exPeriod':
    case 'exLatest':
      refine({ start: S.now - (+v || ex.end - ex.start), end: S.now });
      break;
    case 'exAll':
      refine({ app: '', scope: '', search: '', remote: '' });
      break;
    case 'dropFocus':
      refine({ [v]: '' });
      break;
    case 'dates':
      dateEditor();
      break;
    case 'focusFilters':
      focusEditor();
      break;
    case 'applyFocus': {
      let fields = Object.fromEntries(
        ['scope', 'app', 'search', 'remote'].map((k) => [k, el('field_' + k).value.trim()]),
      );
      closeModal();
      refine(fields);
      break;
    }
    case 'useDates': {
      const start = new Date(el('date_start').value).getTime() / 1000,
        end = new Date(el('date_end').value).getTime() / 1000;
      if (!Number.isFinite(end - start) || end <= start || end > S.now + 1 || start < S.now - S.retention - 3) {
        toast('Choose a valid time range within retained history.');
        break;
      }
      closeModal();
      refine({ start, end });
      break;
    }
    case 'saveRules': {
      const rules = {};
      for (const [k, r] of Object.entries(config.rules)) {
        rules[k] = {};
        for (let f in r) {
          const x = el(k + '_' + f);
          if (!x.reportValidity()) return true;
          rules[k][f] = f === 'enabled' ? x.checked : +x.value;
        }
      }
      await getRules({ rules });
      break;
    }
    case 'resetRules':
      if (confirm('Restore all alert thresholds and enable all seven rules?')) await getRules({ reset: true });
      break;
    default:
      return false;
  }
  return true;
}
