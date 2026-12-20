// The engine determines priority. These explanations never change or suppress a rule.
const priorities = {
  urgent: ['Check now', 'triangle-alert'],
  review: ['Investigate', 'flag'],
  info: ['For context', 'info'],
};
const reviewActions = new Set([
  'reviewScope',
  'reviewFirst',
  'reviewMode',
  'reviewLevel',
  'reviewSelect',
  'reviewGroup',
  'reviewApp',
  'reviewTime',
  'reviewPeer',
  'ackGroup',
  'undoGroup',
  'reviewLogic',
  'reviewReset',
  'reviewFocus',
  'reviewReturn',
]);
let reviewMode = 'queue',
  reviewLevel = 'all',
  reviewData = null,
  reviewKey = '',
  reviewError = '',
  reviewHelp = false,
  reviewFirstOpen = false,
  reviewBusy = false,
  undoReview = null,
  reviewParams = '',
  reviewReadAt = 0,
  reviewEvidence = null,
  reviewOverride = null,
  reviewBack = null;
const inQueue = () => view === 'signals' && reviewMode === 'queue';
const reviewGroup = () => reviewData?.groups.find((g) => g.key === reviewKey);
const levelName = (k) => priorities[k][0];
function attention(k, label = levelName(k)) {
  return `<span class="rvRank ${k}">${icon(priorities[k][1])}${esc(label)}</span>`;
}
function reviewBadge() {
  const c = S?.triage?.counts,
    n = c && c.urgent + c.review;
  return n ? `<sup class="${c.urgent ? 'urgent' : ''}" aria-label="${n} groups to check">${N(n)}</sup>` : '';
}
function monitorReview() {
  const t = S?.triage;
  if (!t) return '';
  const c = t.counts;
  const items = ['urgent', 'review']
    .filter((k) => c[k])
    .map(
      (k) =>
        `<button data-act="reviewFocus" data-val="${k}" title="Open pending groups across retained history">${attention(k)}<b>${N(c[k])}</b></button>`,
    )
    .join('');
  const hint = !t.enabled
    ? 'Rules off'
    : !t.live
      ? 'Review history'
      : S.error || !S.sample?.sources?.network
        ? 'Limited visibility'
        : t.total
          ? N(t.total) + ' for context'
          : 'No pending flags';
  return `<div class="rvStrip">${items || btn('nav', hint, '', 'ghost', 'signals')}</div>`;
}
function appPriority(name, full = false) {
  const k = S?.triage?.priorityByApp?.[name];
  if (!['urgent', 'review'].includes(k)) return '';
  const label = esc(levelName(k) + ' · ' + name + ' in retained history');
  return btn(
    'reviewApp',
    full ? levelName(k) + ' in Review' : '',
    priorities[k][1],
    'rvFlag ' + k + (full ? ' rvFull' : ''),
    name,
    `title="${label}" aria-label="${label}"`,
  );
}
function explanation(g) {
  const has = (k) => g.kinds.includes(k);
  if (g.level === 'urgent') {
    const other = [
      has('spread') ? 'contacted many public addresses' : '',
      has('listen') ? 'opened a port for incoming connections' : '',
      has('first') ? 'made its first public connection on record' : '',
    ]
      .filter(Boolean)
      .join(' and ');
    return [
      has('spread') ? 'Upload spike and many destinations' : 'Upload spike and a new listening port',
      'Uploads to public addresses rose well above this app’s usual pace. Within ten minutes, the app also ' +
        other +
        '.',
      'Was a backup, sync or large transfer running? If the timing surprises you, check the destinations and the process behind the app.' +
        (has('listen') ? ' Check whether sharing was enabled.' : ''),
    ];
  }
  if (has('transport'))
    return [
      g.notes.find((n) => n.kind === 'transport')?.title || 'Browser connection warning',
      'The browser reported a connection issue. Open the summary to see what happened.',
      'Review the affected hosts and keep browser warnings in place.',
    ];
  if (has('burst'))
    return [
      'Uploads jumped above normal',
      'The app sent data to public addresses faster than its own recent average. A backup or video call can explain this.',
      'Match the timing to a transfer you started. If it keeps happening while idle, inspect the destinations and process.',
    ];
  if (has('listen'))
    return [
      'Opened a port for connections',
      'This app began listening beyond this Mac’s loopback address. Sharing tools and development servers often do this. The event alone cannot show whether anyone connected.',
      'Check whether you started a server or enabled sharing. If you didn’t, inspect the app and review incoming access in Firewall settings.',
    ];
  if (has('spread'))
    return [
      'Many public addresses in one minute',
      'The public IP count crossed the alert threshold. Browsers and cloud services often use many servers.',
      'Compare the timing with your browsing or sync activity. Open the timeline to see which addresses received the most data.',
    ];
  if (has('upload'))
    return [
      'Sent data at a sustained high rate',
      'This app kept sending data above your threshold. Transfers on this Mac or your local network count too.',
      'Check for a file copy, sync or video call. Open the timeline to distinguish local transfers from public connections.',
    ];
  if (has('cpu') && has('ram'))
    return [
      'Heavy processor and memory use',
      'Both processor use and memory stayed high. Large projects, exports and many open tabs can do this.',
      'If the Mac feels slow, check whether the task has finished and which processes are still busy.',
    ];
  if (has('cpu'))
    return [
      'Kept the processor busy',
      'A sustained workload can increase heat and battery use. Updates, indexing and video exports are common causes.',
      'If the Mac is slow or warm, check which process stays busy after your task finishes.',
    ];
  if (has('ram'))
    return [
      'Used a lot of memory',
      'The app’s processes used more memory than your threshold. Large files or many open tabs can explain it. Shared memory can count more than once.',
      'If the Mac feels slow, check Memory Pressure in Activity Monitor before deciding whether to close anything.',
    ];
  if (has('first'))
    return [
      'First public connection on record',
      'This is the first public address seen for this app in saved history. The app may have been installed long before monitoring began.',
      'If you recognize the app and the timing makes sense, mark it reviewed. Otherwise, check the process name and its location.',
    ];
  return [
    'Activity crossed a rule',
    'A saved rule matched this app.',
    'Read the event details and compare the timing with what you were doing.',
  ];
}
function rvRow(g, compact = false, index = 0) {
  const picked = !compact && reviewKey === g.key;
  return `<button class="rvItem ${index >= 1000 ? 'rvLong ' : ''}${picked ? 'chosen' : ''}" data-act="${compact ? 'reviewGroup' : 'reviewSelect'}" data-val="${encode(g.key)}" ${compact ? '' : `aria-pressed="${picked}"`}>
 ${compact ? '' : `<span aria-hidden="true" class="rvSerial">${String(index).padStart(2, '0')}</span>`}
 <span class="rvTop">${attention(g.level)}<time>${ts(g.last, true, false)}</time></span>
 <strong class="clip" title="${esc(g.app)}">${esc(g.app)}</strong><span class="rvTopic">${esc(explanation(g)[0])}</span></button>`;
}
function compactReview() {
  const t = S?.triage;
  if (!t) return studioAlerts();
  return `<section class="rvCompact"><div class="standardHead">${labelArrow('nav', 'To review · ' + N(t.total), 'signals')}${link('rulesPage', 'Rules')}</div>${t.groups.map((g) => rvRow(g, true)).join('') || `<small>${esc(reviewEmpty()[0])}</small>`}<div class="rvStatus">${coverageLabel(t)}</div></section>`;
}
function coverageLabel(t) {
  if (!t) return '';
  const d = Math.min(900, Math.floor(t.detailCoverage15m));
  const state = !t.live
    ? 'Paused'
    : S.error
      ? 'Delayed'
      : !S.sample
        ? 'Starting'
        : !S.sample.sources?.network || !S.sample.sources?.processes
          ? 'Limited visibility'
          : '';
  const duration = d < 60 ? d + 's' : Math.floor(d / 60) + 'm' + (d % 60 ? ' ' + (d % 60) + 's' : '');
  const rules = !t.enabled ? 'All rules off' : N(t.enabled) + ' of ' + N(t.ruleCount) + ' rules on';
  return esc([state, duration + ' of 15m sampled', rules].filter(Boolean).join(' · '));
}
function coverageMore(t) {
  return esc(
    !t.live
      ? 'New events are paused.'
      : !t.baselineApps
        ? 'Waiting for traffic to learn normal upload rates.'
        : N(t.baselineReady) +
          ' of ' +
          N(t.baselineApps) +
          ' recently observed apps have enough samples for an upload comparison.',
  );
}
function updateCoverage() {
  if (!inQueue() || !S?.triage) return;
  if (el('rvEmptyMessage') && !reviewData?.total) {
    const [head, detail] = reviewEmpty();
    el('rvEmptyMessage').innerHTML = unreadable(head, detail, 'inbox');
  }
  if (el('rvCoverage')) el('rvCoverage').innerHTML = coverageLabel(S.triage);
  if (el('rvLearning')) el('rvLearning').innerHTML = coverageMore(S.triage);
}
function logicPanel() {
  return `<div class="rvLogic" id="rvLogic" ${reviewHelp ? '' : 'hidden'}>
 <div>${attention('urgent')}<p>An upload spike to public addresses coincided with another change. The app contacted many addresses or opened a TCP listening port. A first connection and a spike alone stay under Investigate.</p></div>
 <div>${attention('review')}<p>A browser connection check matched, or a network rule fired for upload volume, a spike, many addresses or a listening port. Heavy CPU and memory use together also qualify.</p></div>
 <div>${attention('info')}<p>A first public connection or a resource spike alone often has a routine explanation.</p></div>
 <p>Events with the same app name are grouped within ten minutes. Different processes can share a name. Priority tells you what to look at first and cannot establish intent. Samples can miss short connections. <span id="rvLearning">${coverageMore(S.triage)}</span> ${link('rulesPage', 'Adjust rules')}</p></div>`;
}
function reviewEmpty() {
  if (q || filterApp || reviewLevel !== 'all' || hSpan < S.retention)
    return ['No groups match these filters', 'Try a different priority, app or time range.'];
  if (!S.triage?.enabled)
    return [
      'Alert rules are off',
      'Enable rules to flag new activity. You can still inspect recorded activity in History.',
    ];
  if (!S.live)
    return [
      'Monitoring is paused',
      'Resume to collect new samples. Past events remain available in All events.',
    ];
  if (S.error || !S.sample || !S.sample.sources?.network || !S.triage?.detailCoverage15m)
    return [
      'Waiting for network detail',
      'There isn’t enough recent data to assess connections. Check the monitoring status.',
    ];
  return [
    'No pending items',
    'No unreviewed events in saved history. Short connections can fall between samples.',
  ];
}
function firstOnly(g) {
  return g.kinds.length === 1 && g.kinds[0] === 'first';
}
function reviewList(groups) {
  // Number rows in the displayed order, including folded entries.
  let position = reviewData.offset || 0;
  const rows = (entries) => entries.map((g) => rvRow(g, false, ++position)).join('');
  const firsts = groups.filter(firstOnly);
  if (firsts.length < 3 || reviewLevel !== 'all' || q || filterApp) return rows(groups);
  const others = groups.filter((g) => !firstOnly(g));
  const open = reviewFirstOpen || firsts.some((g) => g.key === reviewKey);
  if (!others.length) return rows(groups);
  return (
    rows(others) +
    `<button class="rvFold" data-act="reviewFirst" aria-expanded="${open}" aria-controls="rvFirstItems">${icon('chevron-right')}<span><strong>${N(firsts.length)} first public connections</strong><small>Common when history is new</small></span></button><div id="rvFirstItems" ${open ? '' : 'hidden'}>${rows(firsts)}</div>`
  );
}

function reviewPage() {
  const t = reviewData;
  if (reviewError)
    return panel(
      unreadable('Review unavailable', reviewError, 'triangle-alert') +
        btn('refreshHistory', 'Try again', 'refresh-cw'),
    );
  if (!t) return panel('<div class="blank">Reading local events…</div>');
  const levels = ['all', 'urgent', 'review', 'info']
    .map(
      (k) =>
        `<button data-act="reviewLevel" data-empty="${k !== 'all' && !t.counts[k]}" data-val="${k}" aria-pressed="${k === reviewLevel}">${k === 'all' ? 'All' : attention(k)}<b>${N(k === 'all' ? t.total : t.counts[k])}</b></button>`,
    )
    .join('');
  const g = reviewGroup();
  if (!g && !caseDialog.open) caseState = null;
  const [heading, reason] = reviewEmpty();
  return `<section class="rv">
 <div class="rvBar"><div class="rvLevels" role="group" aria-label="Priority">${levels}</div><div class="rvUtils">
 ${undoReview ? btn('undoGroup', 'Undo review', 'undo-2', 'rvUndo') : ''}
 ${btn('transportOpen', 'Browser activity', 'shield-check', '', 'traffic')}
 ${btn('reviewLogic', 'How this works', 'circle-question-mark', '', '', `aria-expanded="${reviewHelp}" aria-controls="rvLogic"`)}</div></div>
 ${logicPanel()}
 ${g ? `<div class="rvSplit"><div class="rvList"><div class="rvListItems" role="group" aria-label="Pending groups">${reviewList(t.groups)}</div>${pager(t.filteredTotal, 40, t.offset)}</div><article id="rvDetail">${reviewDetail(g)}</article></div>` : `<div class="rvEmpty"><div id="rvEmptyMessage">${unreadable(heading, reason, 'inbox')}</div>${q || filterApp || reviewLevel !== 'all' || hSpan < S.retention ? btn('reviewReset', 'Clear filters', 'x', 'primary') : !S.triage?.enabled ? btn('rulesPage', 'Adjust rules', 'sliders-horizontal', 'primary') : btn('reviewMode', 'All events', 'history', 'primary', 'events')}</div>`}
 <div class="rvFoot"><span>${N(t.total)} ${t.total === 1 ? 'group' : 'groups'} · ${N(t.noteCount)} unreviewed ${t.noteCount === 1 ? 'event' : 'events'}</span><span id="rvCoverage" title="Recent time with both process and socket detail, across all apps">${coverageLabel(S.triage)}</span>${link('rulesPage', 'Alert rules')}</div></section>`;
}
function reviewDetail(g) {
  const [headline, why, check] = explanation(g);
  const liveApp = S.apps?.some((a) => a.app === g.app);
  return `<div class="rvHeader"><div><div class="rvTitle">${attention(g.level)}<time>${ts(g.first, true)}${g.first !== g.last ? ' – ' + ts(g.last) : ''}</time></div><h1>${esc(g.app)}</h1></div>
 ${btn('ackGroup', 'Mark reviewed', 'check', 'primary', g.key, `title="Move ${g.notes.length === 1 ? 'this event' : 'all ' + N(g.notes.length) + ' events in the group'} to All events. Future alerts stay enabled."`)}</div>
 <div class="cf" id="caseInline"></div><div id="groupWindow" hidden>
 <h2>${esc(headline)}</h2>
 <p>${esc(why + groupedExplanation(g))}</p>
 <p class="rvCheck"><strong>What to check</strong>${esc(check)}</p>
 <div class="rvLinks">${btn('reviewTime', 'Open timeline', 'chart-no-axes-combined', 'ghost', g.key)}
 ${liveApp ? btn('detailApp', 'Inspect app', 'panel-right-open', 'ghost', g.app, 'title="Inspect the current app by name in Sillage"') : btn('appHistory', 'App history', 'history', 'ghost', g.app)}</div>
 <div id="rvEvidence" role="status"><small>Reading local connections…</small></div>
 <div class="rvProof"><h3>Recorded events</h3>${g.notes.map((n) => `<div class="rvEvent"><time>${ts(n.t)}</time><div>${caseButton('casePick', n.title, n.id)}<p>${esc(n.body)}</p></div></div>`).join('')}</div></div>`;
}
function evidenceScope(g) {
  if (reviewOverride?.key === g.key) return reviewOverride.scope;
  return g.kinds.includes('burst') ||
    g.kinds.includes('spread') ||
    (g.kinds.includes('first') && !g.kinds.includes('upload') && !g.kinds.includes('listen'))
    ? 'Internet'
    : '';
}
const evidenceRange = (g) => ({
  scope: evidenceScope(g),
  app: g.app,
  start: Math.max(S.now - S.retention, g.first - 120),
  end: Math.min(S.now, g.last + 120),
});
// The sparkline uses sampled outgoing rates for this app only. Leave gaps for missing detail.
function reviewTrend(r) {
  const g = reviewGroup();
  if (!g || !g.kinds.some((k) => ['spread', 'upload', 'burst'].includes(k))) return '';
  const points = (r.series || []).filter((p) => p.detailedCoverage > 0);
  const peak = Math.max(...points.map((p) => p.up), 0);
  if (points.length < 3 || !peak) return '';
  const duration = r.end - r.start + 1,
    bin = Math.max(3, Math.ceil(duration / 120));
  const x = (t) => cl(((t - r.start) / duration) * 300, 0, 300),
    y = (p) => 28 - (25 * p.up) / peak;
  let line = '',
    last = -Infinity;
  for (const p of points) {
    line += (p.t - last > bin ? 'M' : 'L') + x(p.t).toFixed(2) + ' ' + y(p).toFixed(2);
    if (p.t - last > bin) line += 'h0.35';
    last = p.t;
  }
  const indicators = [...new Set(g.notes.map((n) => n.t))]
    .map(
      (t) => `<line x1="${x(t)}" x2="${x(t)}" y1="1" y2="30" stroke="var(--hint)" stroke-dasharray="2 2" />`,
    )
    .join('');
  return `<button data-act="reviewTime" data-val="${encode(g.key)}" class="rvTrend" aria-label="Open timeline. Peak upload ${rate(peak)}. Dashed lines mark events." title="Upload rate for this app · Vertical lines mark events"><svg aria-hidden="true" viewBox="0 0 300 32" preserveAspectRatio="none">${indicators}<path d="${line}" vector-effect="non-scaling-stroke" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.4" fill="none"/></svg><small>Peak upload ${rate(peak)}</small></button>`;
}

function evidenceMarkup(r) {
  const coverage = (a) =>
    Math.min(100, Math.floor((100 * a.detailedCoverage) / Math.max(a.end - a.start + 1, 1)));
  const prev = r.previous,
    cov = coverage(r),
    prior = prev?.available && prev.detailedCoverage > 0;
  const internet = evidenceScope(reviewGroup()) === 'Internet';
  const selector = segments(
    'reviewScope',
    { Internet: 'Public IPs', all: 'All sockets' },
    internet ? 'Internet' : 'all',
  );
  const title = `<div class="rvEHead">${selector}${reviewTrend(r)}<time>${ts(r.start)} – ${ts(r.end)}</time></div>`;
  if (!r.detailedCoverage)
    return (
      title + '<p>Socket detail is missing for this period. The recorded event below is still available.</p>'
    );
  const comparison =
    r.comparisonReady !== false &&
    prior &&
    cov >= 90 &&
    coverage(prev) >= 90 &&
    prev.end - prev.start === r.end - r.start;
  const metric = (label, k, format) =>
    `<div><small>${label}</small><strong>${format(r.totals[k])}</strong>${comparison ? `${rateBars(r.totals[k], prev[k])}<small>${format(prev[k])} before</small>` : ''}</div>`;
  const dest = [...r.destinations].sort((a, b) => b.tx - a.tx)[0];
  const peer =
    dest && dest.tx > 0
      ? `<div class="rvPeer"><span>${r.truncated ? 'Largest upload shown' : 'Most sent to'}</span>${btn('reviewPeer', dest.remote, 'arrow-up-right', 'clip', dest.remote, 'title="Investigate this address in the same time window"')}<span>${byte(dest.tx)} · ${esc(dest.scope)}</span></div>`
      : '';
  return (
    title +
    `<div class="rvMetrics">${metric('Sent', 'tx', byte)}${metric('Received', 'rx', byte)}${metric('Addresses', 'destinations', N)}${metric('Connections', 'connections', N)}</div>
 ${peer}<small class="rvHint">${cov}% socket coverage${prior ? ' · ' + coverage(prev) + '% in the preceding window' : ''}${comparison ? '' : ' · Too few samples for comparison'}. ${internet ? 'Public IP traffic only.' : 'Includes local traffic.'}</small>`
  );
}
async function showEvidence() {
  const g = reviewGroup(),
    target = el('rvEvidence');
  if (!g || !target) return;
  beginCase(g);
  const range = evidenceRange(g);
  if (
    reviewEvidence?.key === g.key &&
    reviewEvidence.app === g.app &&
    reviewEvidence.last === g.last &&
    reviewEvidence.scope === range.scope
  ) {
    target.innerHTML = evidenceMarkup(reviewEvidence.report);
    return;
  }
  try {
    const report = await request('investigate', range);
    if (range.scope !== evidenceScope(g)) return;
    if (!target.isConnected || !inQueue() || reviewKey !== g.key) return;
    reviewEvidence = { key: g.key, app: g.app, last: g.last, scope: range.scope, report };
    target.innerHTML = evidenceMarkup(report);
  } catch (e) {
    if (target.isConnected) target.textContent = 'Traffic detail unavailable. ' + e.message;
  }
}
function resetReview(sub = 'all') {
  closeCase();
  reviewMode = 'queue';
  reviewOverride = null;
  reviewLevel = Object.hasOwn(priorities, sub) ? sub : 'all';
  reviewKey = '';
  reviewData = reviewEvidence = null;
  reviewParams = '';
  reviewError = '';
  reviewHelp = false;
  reviewFirstOpen = false;
  reviewReadAt = 0;
  if (view !== 'explore') reviewBack = null;
}
function reviewExpired() {
  if (!inQueue() || !reviewData || reviewBusy) return false;
  const g = reviewGroup();
  return (
    (reviewData.total > 0 && S.now - reviewReadAt >= 30) ||
    (g && reviewEvidence && reviewEvidence.report.end < g.last + 120 && S.now - reviewReadAt >= 12)
  );
}
async function readReview(seq) {
  const options = { span: hSpan, app: filterApp, search: q, level: reviewLevel, offset: page * 40 };
  const stamp = JSON.stringify(options);
  try {
    const result = await request('triage', options);
    if (!inQueue() || hSeq !== seq) return;
    if (result.offset > 0 && !result.groups.length) {
      page = Math.max(0, Math.ceil(result.filteredTotal / 40) - 1);
      return history();
    }
    const same = reviewParams === stamp;
    const listY = same ? document.querySelector('.rvListItems')?.scrollTop : 0;
    const detailY = el('rvDetail')?.scrollTop;
    const prev = reviewKey;
    const focus = document.activeElement?.closest('.rv [data-act]');
    reviewData = result;
    reviewParams = stamp;
    reviewError = '';
    reviewReadAt = S.now;
    if (!reviewGroup())
      reviewKey =
        (reviewLevel === 'all' && !q && !filterApp && result.groups.filter(firstOnly).length >= 3
          ? result.groups.find((g) => !firstOnly(g))?.key
          : null) ||
        result.groups[0]?.key ||
        '';
    if (
      !same ||
      prev !== reviewKey ||
      reviewEvidence?.report.end < Math.min(S.now, (reviewGroup()?.last || 0) + 120)
    )
      reviewEvidence = null;
    render();
    const list = document.querySelector('.rvListItems');
    if (list) list.scrollTop = listY || 0;
    if (prev === reviewKey && el('rvDetail')) el('rvDetail').scrollTop = detailY || 0;
    if (focus && !inspect) {
      const next = [...document.querySelectorAll('.rv [data-act]')].find(
        (n) => n.dataset.act === focus.dataset.act && n.dataset.val === focus.dataset.val,
      );
      (next || document.querySelector('.rvItem.chosen') || document.querySelector('.rvUndo'))?.focus({
        preventScroll: true,
      });
    }
  } catch (e) {
    if (hSeq === seq && inQueue()) {
      reviewError = e.message;
      reviewData = reviewEvidence = null;
      render();
    }
  }
}
function selectReview(key) {
  const g = reviewData?.groups.find((g) => g.key === key);
  if (!g || !el('rvDetail')) return;
  reviewKey = key;
  reviewEvidence = null;
  for (const b of document.querySelectorAll('.rvListItems [data-act=reviewSelect]')) {
    const selected = decode(b.dataset.val) === key;
    b.classList.toggle('chosen', selected);
    b.setAttribute('aria-pressed', String(selected));
  }
  el('rvDetail').innerHTML = reviewDetail(g);
  el('rvDetail').scrollTop = 0;
  showEvidence();
}
function reviewKeys(e) {
  if (!inQueue() || !e.target.matches('[data-act=reviewSelect]') || e.metaKey || e.ctrlKey || e.altKey)
    return false;
  const list = Array.from(document.querySelectorAll('[data-act=reviewSelect]')).filter(
      (b) => !b.closest('[hidden]'),
    ),
    i = list.indexOf(e.target);
  const dest = { ArrowDown: i + 1, ArrowUp: i - 1, Home: 0, End: list.length - 1 }[e.key];
  if (dest === undefined) return false;
  e.preventDefault();
  const b = list[cl(dest, 0, list.length - 1)];
  b.focus({ preventScroll: true });
  b.scrollIntoView({ block: 'nearest' });
  b.click();
  return true;
}
async function reviewAction(a, v, b) {
  const g = reviewGroup();
  switch (a) {
    case 'reviewApp':
      go('signals', 'all', v);
      break;
    case 'reviewFocus':
      go('signals', v);
      break;
    case 'reviewGroup':
      go('signals');
      reviewKey = v;
      break;
    case 'reviewReset':
      go('signals');
      break;
    case 'reviewFirst': {
      const list = el('rvFirstItems');
      if (!list) break;
      reviewFirstOpen = list.hidden;
      if (!reviewFirstOpen && list.querySelector('.chosen')) {
        const other = reviewData.groups.find((g) => !firstOnly(g));
        if (other) selectReview(other.key);
      }
      list.hidden = !reviewFirstOpen;
      b.setAttribute('aria-expanded', String(reviewFirstOpen));
      break;
    }
    case 'reviewLogic':
      reviewHelp = !reviewHelp;
      el('rvLogic').hidden = !reviewHelp;
      b.setAttribute('aria-expanded', String(reviewHelp));
      break;
    case 'reviewMode':
      if (v === reviewMode) break;
      resetReview();
      reviewMode = v;
      activeNote = 'all';
      historyData = null;
      page = 0;
      clearTimeout(histTimer);
      controls();
      render();
      await history();
      break;
    case 'reviewLevel':
      clearTimeout(histTimer);
      reviewLevel = v;
      page = 0;
      reviewKey = '';
      reviewFirstOpen = false;
      await history();
      break;
    case 'reviewScope': {
      if (!g) break;
      const scope = v === 'Internet' ? 'Internet' : '';
      if (evidenceScope(g) === scope) break;
      reviewOverride = { key: g.key, scope };
      reviewEvidence = null;
      const target = el('rvEvidence');
      target.innerHTML = '<small>Reading local connections…</small>';
      await showEvidence();
      if (target.isConnected) target.querySelector('button.selected')?.focus({ preventScroll: true });
      break;
    }
    case 'reviewSelect':
      selectReview(v);
      break;
    case 'reviewTime':
    case 'reviewPeer': {
      if (!g || (a === 'reviewTime' && g.key !== v)) break;
      const r = reviewEvidence?.key === g.key ? reviewEvidence.report : evidenceRange(g);
      reviewBack = {
        key: g.key,
        evidenceScope: evidenceScope(g),
        app: filterApp,
        query: q,
        level: reviewLevel,
        span: hSpan,
        page,
      };
      launchExplore({
        app: g.app,
        scope: evidenceScope(g),
        start: r.start,
        end: r.end,
        ...(a === 'reviewPeer' ? { remote: v } : {}),
      });
      break;
    }
    case 'reviewReturn': {
      const state = reviewBack;
      if (!state) break;
      go('signals', state.level, state.app, state.query);
      reviewKey = state.key;
      reviewOverride = { key: state.key, scope: state.evidenceScope };
      page = state.page;
      hSpan = Math.min(state.span, S.retention);
      controls();
      await history();
      break;
    }
    case 'ackGroup':
    case 'undoGroup': {
      const mark = a === 'ackGroup';
      if (reviewBusy || !inQueue() || (mark ? !g || g.key !== v : !undoReview)) break;
      const group = mark ? { ids: g.notes.map((n) => n.id), key: g.key } : undoReview;
      reviewBusy = true;
      b.disabled = true;
      try {
        const done = await request('ackGroup', { ids: group.ids, value: mark });
        if (done.updated !== group.ids.length) toast('Some events expired or had already changed.');
        if (!inQueue()) {
          await refresh();
          break;
        }
        undoReview = mark && done.updated === group.ids.length ? group : null;
        reviewKey = mark ? '' : group.key;
        reviewEvidence = null;
        await refresh();
        if (inQueue()) await history();
      } finally {
        reviewBusy = false;
        b.disabled = false;
      }
      break;
    }
  }
}
