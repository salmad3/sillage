// Browser activity. Only Site traffic follows a rolling interval.
// Never infer a tab, a successful redirect or a server IP from an error.
const transportDialog = document.createElement('dialog');
transportDialog.id = 'transportDialog';
transportDialog.setAttribute('aria-labelledby', 'trTitle');
document.body.append(transportDialog);
let transportState = null;
const trTabs = {
  events: 'Connection checks',
  traffic: 'Site traffic',
  tabs: 'Tabs',
  sources: 'Request sources',
  controls: 'Controls',
};
const trCategories = { cert: 'Certificate', tls: 'TLS', redirect: 'Redirect', http: 'HTTP' };
const trKinds = { site: 'Site', extension: 'Extension ID', navigation: 'Navigation', unknown: 'Unknown' };
const trPatterns = {
  cluster: [
    'Several hosts',
    'The browser reported certificate errors for several hostnames in one time window. Subdomains count separately.',
  ],
  repeat: [
    'Repeated errors',
    'The browser reported the same kind of failure on this host in multiple distinct seconds.',
  ],
  fallback: [
    'HTTP after error',
    'The browser received an HTTP response from this host after a secure connection failed. Timing cannot establish that the two requests were related.',
  ],
  redirect: [
    'HTTPS → HTTP',
    'An HTTPS response pointed to an HTTP address. The redirect may never have been followed.',
  ],
  revoked: ['Revoked certificate', 'The browser rejected a certificate that its issuer revoked.'],
  interception: [
    'Interception blocked',
    'The browser rejected a certificate it associates with interception. This does not show that anyone read your traffic.',
  ],
  pin: ['Unexpected key', 'The browser could not find the expected public key in the certificate chain.'],
};
const trSignals = {
  ERR_CERT_DATE_INVALID: 'Certificate date error',
  ERR_CERT_AUTHORITY_INVALID: 'Untrusted issuer',
  ERR_CERT_COMMON_NAME_INVALID: 'Host mismatch',
  ERR_CERT_CONTAINS_ERRORS: 'Certificate errors',
  ERR_CERT_NO_REVOCATION_MECHANISM: 'No revocation check',
  ERR_CERT_UNABLE_TO_CHECK_REVOCATION: 'Revocation check failed',
  ERR_CERT_INVALID: 'Invalid certificate',
  ERR_CERT_WEAK_SIGNATURE_ALGORITHM: 'Weak certificate signature',
  ERR_CERT_WEAK_KEY: 'Weak certificate key',
  ERR_CERT_NAME_CONSTRAINT_VIOLATION: 'Invalid certificate name',
  ERR_CERT_VALIDITY_TOO_LONG: 'Excessive validity period',
  ERR_CERT_REVOKED: 'Revoked certificate',
  ERR_CERT_KNOWN_INTERCEPTION_BLOCKED: 'Interception blocked',
  ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN: 'Unexpected key',
  ERR_SSL_PROTOCOL_ERROR: 'TLS protocol error',
  ERR_SSL_VERSION_OR_CIPHER_MISMATCH: 'TLS incompatibility',
  HTTP_REDIRECT: 'HTTPS → HTTP',
  HTTP_RESPONSE: 'HTTP response',
};
const trLabel = (r) => trSignals[r.signal] || (r.category === 'cert' ? 'Certificate error' : 'TLS error');
const trPattern = (r) => trPatterns[r.pattern]?.[0] || '';
const trSource = (r) => r.source || (r.kind === 'navigation' ? 'Page navigation' : 'Unknown initiator');
const trAction = (a, label, v = '') => btn('transport' + a, label, '', 'caseAction', v);
const trActivity = (app) =>
  btn('transportOpen', 'Browser activity', '', 'caseAction', 'events', `data-browser="${esc(app)}"`);

function transportEvidence(d) {
  const x = d.transport;
  const direct = d.note.kind === 'transport';
  if (!x?.rows?.length)
    return direct
      ? `<div class="cfLine"><strong>Browser checks</strong><span>Original browser evidence is no longer available.</span>${trActivity(d.note.app)}</div>`
      : '';
  const latest = x.rows.find((r) => r.note === d.note.id) || x.rows[0];
  const label = trPatterns[x.pattern]?.[0] || trPattern(latest) || trLabel(latest);
  const count = x.total ?? x.rows.length;
  const timing =
    x.pattern === 'cluster'
      ? N(new Set(x.rows.map((r) => r.host)).size) + ' distinct hosts'
      : x.pattern === 'repeat'
        ? N(new Set(x.rows.map((r) => r.t)).size) + ' distinct seconds'
        : '';
  return `<div class="cfLine"><strong>Browser checks</strong><span>${esc(label)} · ${N(count)} ${count === 1 ? 'observation' : 'observations'} in ${cfSpan(x.window).trim()}</span>${trActivity(d.note.app)}</div>
    <details class="trCase" ${direct ? 'open' : ''}><summary>Connection evidence${timing ? ' · ' + timing + ' shown' : ''}</summary>
    <small>${direct ? 'The first row triggered this alert. The reported source may be a frame or background worker.' : 'These reports occurred near the alert. Their timing alone cannot establish what caused it.'}</small>
    <div>${x.rows.map((r) => `<div class="trCaseRow"><time>${ts(r.t)}</time><span><b>${esc(addr(r.host, r.port))}</b><small>${esc(trSource(r))}</small></span><span>${esc(trLabel(r))}<small>${esc(r.signal)}</small></span></div>`).join('')}</div>
    ${x.truncated ? '<small>Only part of this interval is shown.</small>' : ''}</details>`;
}

function closeTransport() {
  clearTimeout(transportState?.timer);
  transportState = null;
  if (transportDialog.open) transportDialog.close();
  transportDialog.replaceChildren();
}
transportDialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  closeTransport();
});
transportDialog.addEventListener('click', (e) => {
  if (e.target === transportDialog) closeTransport();
});

function openTransport(tab = 'events', range = null, browser = '') {
  closeTransport();
  const c = (transportState = {
    tab: Object.hasOwn(trTabs, tab) ? tab : 'events',
    initialRange: range,
    browser,
    measurements: { span: 300, profile: '', report: null },
    report: null,
    serial: 0,
    page: 0,
    selected: 0,
    span: S.retention,
    filter: 'all',
    search: '',
    sourceSearch: '',
    sourceKind: 'all',
    draft: null,
    saving: false,
    status: '',
    error: '',
    timer: 0,
  });
  transportDialog.innerHTML = `<div class="trFrame">
   <div class="trHead">
     <div class="trIdentity"><h1 id="trTitle" tabindex="-1" autofocus>Browser activity</h1><span id="trState"></span></div>
     <div class="trTabs" role="tablist" aria-label="Browser activity views">${Object.entries(trTabs)
       .map(([k, label]) => btn('transportTab', label, '', '', k, `id="trTab-${k}" role="tab" aria-controls="trBody"`))
       .join('')}</div>
     <div class="trCommands">
       <select id="trApp" aria-label="Filter by browser" disabled><option value="${esc(browser)}">${esc(browser || 'All browsers')}</option></select>
       ${btn('transportSetup', 'Extension settings', 'settings-2', '', '', 'title="Extension settings" aria-label="Extension settings"')}
       ${btn('transportSiteLive', '', '', '', '', 'id="stLive" hidden')}
       ${btn('transportReload', '', 'refresh-cw', '', '', 'id="trRefresh" title="Refresh activity" aria-label="Refresh activity"')}
       ${btn('transportClose', '', 'x', '', '', 'title="Close" aria-label="Close Browser activity"')}
     </div>
   </div>
   <div id="trBody" role="tabpanel"><p class="trMessage" role="status">Reading local activity…</p></div>
   </div>`;
  transportDialog.showModal();
  return trFetch(c);
}

function trHeader(c) {
  const picker = el('trApp');
  picker.disabled = c.tab === 'controls' || picker.length < 2;
  picker.value = c.tab === 'controls' ? '' : c.browser;
  el('trBody').setAttribute('aria-labelledby', 'trTab-' + c.tab);
  for (const b of transportDialog.querySelectorAll('[role="tab"]')) {
    const selected = b.dataset.val === c.tab;
    b.setAttribute('aria-selected', selected);
    b.tabIndex = selected ? 0 : -1;
    b.disabled = c.saving;
  }
}

function trBrowsers(c, apps, selected) {
  const picker = el('trApp');
  if (!Array.isArray(apps) || (c.browser && !apps.includes(c.browser)))
    throw Error('Browser selection unavailable. Reopen Sillage and try again.');
  if (selected !== c.browser)
    throw Error('The report does not match the selected browser. Refresh to try again.');
  const names = ['', ...apps];
  if (picker.length !== names.length || names.some((app, i) => picker.options[i].value !== app))
    picker.replaceChildren(
      ...names.map((app) => {
        const label = app === 'Google Chrome for Testing' ? 'Chrome for Testing' : app;
        return new Option(label || 'All browsers', app);
      }),
    );
  trHeader(c);
}

// Retire the previous rows before the next query. Neither the current page nor
// a selected site or its back link belongs to the new browser.
function trLoad(c, browser = c.browser, profile = '') {
  if (browser !== c.browser) {
    c.browser = browser;
    c.page = 0;
    if (c.traffic) stChangeBrowser(c.traffic);
    c.measurements.profile = profile;
    c.measurements.report = null;
  }
  c.selected = 0;
  c.report = null;
  c.error = '';
  el('trState').textContent = el('trState').title = '';
  el('trBody').innerHTML = '<p class="trMessage" role="status">Reading local activity…</p>';
  return trFetch(c);
}

function trFindChecks(c, host, browser) {
  c.tab = 'events';
  el('trTab-events').focus();
  c.filter = 'all';
  c.search = host;
  c.page = 0;
  c.span = S.retention;
  return trLoad(c, browser);
}

async function trFetch(c) {
  if (c !== transportState || c.saving) return;
  clearTimeout(c.timer);
  c.liveTicket = 0;
  el('stLive').hidden = true;
  trHeader(c);
  if (c.tab === 'traffic') return siteTrafficFetch(c);
  if (c.tab === 'tabs') return tmFetch(c);
  const serial = ++c.serial;
  el('trRefresh').disabled = true;
  el('trBody').setAttribute('aria-busy', 'true');
  try {
    const data = await request('transportReport', {
      browser: c.browser,
      span: c.span,
      offset: c.page,
      filter: c.filter,
      search: c.search,
    });
    if (c !== transportState || serial !== c.serial) return;
    if (!data?.settings || !Array.isArray(data.rows))
      throw Error('Connection checks are unavailable. Reopen Sillage and try again.');
    trBrowsers(c, data.browsers, data.selectedBrowser);
    if (c.browser && [...data.rows, ...(data.sources || [])].some((row) => row.app !== c.browser))
      throw Error('The report does not match the selected browser. Refresh to try again.');
    c.error = '';
    c.report = data;
    c.page = data.offset;
    c.span = data.span;
    if (c.page && !data.rows.length) {
      c.page = 0;
      return trFetch(c);
    }
  } catch (e) {
    if (c !== transportState || serial !== c.serial) return;
    c.error = e.message;
  }
  if (c !== transportState || serial !== c.serial) return;
  el('trRefresh').disabled = false;
  el('trBody').removeAttribute('aria-busy');
  c.selected = 0;
  trDraw(c);
}

function trStateText(r, traffic = false) {
  const link = r.link || r.browser || {};
  if (link.error) return link.error;
  if (!link.enabled) return 'Extension off';
  if (!r.live || !link.listening) return 'Receiver paused';
  if (!traffic && (!r.settings.enabled || !Object.keys(trCategories).some((k) => r.settings[k])))
    return 'Checks off';
  // The last received timestamp is for the shared receiver, across all apps.
  if (traffic ? r.browser : r.selectedBrowser) return 'Receiver active';
  return link.last ? 'Last report ' + ts(link.last, true) : 'Waiting for a report';
}

function trDraw(c) {
  const body = el('trBody'),
    r = c.report;
  const focus = document.activeElement;
  const restore = body.contains(focus) && focus.id;
  const caret = restore && focus.type === 'search' ? [focus.selectionStart, focus.selectionEnd] : null;
  trHeader(c);
  if (c.error) {
    body.innerHTML = `<div class="trMessage" role="alert">${esc(c.error)} ${trAction('Reload', 'Try again')}</div>`;
    return;
  }
  if (!r) return;
  el('trState').textContent = trStateText(r);
  el('trState').title = trStateText(r);
  if (c.tab === 'controls') body.innerHTML = trControls(c);
  else body.innerHTML = trBrowser(c, c.tab === 'sources');
  trUpdateControls(c);
  if (restore && el(restore)) {
    el(restore).focus({ preventScroll: true });
    if (caret) el(restore).setSelectionRange(...caret);
  }
}

function trRows(c) {
  if (c.tab !== 'sources') return c.report.rows;
  const needle = c.sourceSearch.trim().toLowerCase();
  return (c.report.sources || []).filter(
    (r) =>
      (c.sourceKind === 'all' || r.kind === c.sourceKind) &&
      (!needle || [r.source, r.host, r.ip, r.kind, r.port].join(' ').toLowerCase().includes(needle)),
  );
}

function trFilters(c, sources) {
  const r = c.report,
    counts = sources ? {} : r.counts;
  const labels = sources
    ? { all: 'All', site: 'Sites', extension: 'Extensions', navigation: 'Navigation', unknown: 'Unknown' }
    : {
        all: 'All',
        flagged: 'Patterns',
        cert: 'Certificate',
        tls: 'TLS',
        redirect: 'Redirect',
        http: 'HTTP',
      };
  const selected = sources ? c.sourceKind : c.filter;
  if (sources) for (const m of r.sources || []) counts[m.kind] = (counts[m.kind] || 0) + 1;
  return `<div class="trFilters" aria-label="Filter observations">${Object.entries(labels)
    .map(([k, label]) => {
      const n = k === 'all' ? (sources ? r.sources?.length : r.total) : counts[k];
      return `<button data-act="transportFilter" data-val="${k}" id="trFilter-${k}" aria-pressed="${k === selected}"><span>${label}</span><b>${N(n)}</b></button>`;
    })
    .join('')}</div>`;
}

function trPeriods(span) {
  return Object.entries({
    300: '5 minutes',
    900: '15 minutes',
    3600: '1 hour',
    86400: '24 hours',
    604800: '7 days',
  })
    .filter(([k]) => +k <= S.retention)
    .map(([k, label]) => `<option value="${k}" ${+k === span ? 'selected' : ''}>Last ${label}</option>`)
    .join('');
}

function trBrowser(c, sources) {
  const r = c.report,
    rows = trRows(c);
  const link = r.link || r.browser || {};
  const placeholder = sources ? 'Search host, source or IP' : 'Search host, source or error';
  const search = `<div class="trTools"><label>${icon('search')}<input id="trSearch" type="search" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="${placeholder}" aria-label="${placeholder}" value="${esc(sources ? c.sourceSearch : c.search)}"></label>
   <select id="trSpan" aria-label="Time range">${trPeriods(c.span)}</select></div>`;
  const activeFilter = sources ? c.sourceKind !== 'all' || c.sourceSearch : c.filter !== 'all' || c.search;
  const heading = sources
    ? ['Time', 'Reported source', 'Destination', 'Port']
    : ['Time', 'Destination', 'Observation', 'Pattern'];
  if (!c.browser) heading.splice(1, 0, 'Browser');
  const explanation = sources
    ? 'Up to 100 recent responses matched by browser, IP, port and sample time. Several requests can share a connection.'
    : 'Counts cover the selected period. The browser can omit requests. A quiet report cannot establish that every connection was secure.';
  const guidance = !link.enabled
    ? 'Connect Site Inspector to see future requests.'
    : !r.live || !link.listening
      ? 'Resume monitoring and check that Site Inspector is connected.'
      : !sources && (!r.settings.enabled || !Object.keys(trCategories).some((k) => r.settings[k]))
        ? 'Choose which observations to record under Controls.'
        : sources
          ? 'Visit a site with Site Inspector enabled, then refresh. Cached or private requests are excluded.'
          : 'Check that Site Inspector is loaded and has access to this site.';
  const blank = `<div class="trEmpty"><h2>${activeFilter ? 'No matches' : sources ? 'No saved request sources' : 'No connection reports'}</h2>
    <p>${activeFilter ? 'Try another search or clear the filters.' : guidance}</p>
    ${activeFilter ? trAction('Clear', 'Clear filters') : !link.enabled ? trAction('Setup', 'Set up Site Inspector') : !sources ? trAction('Tab', 'Review controls', 'controls') : trAction('Setup', 'Check setup')}</div>`;
  const count = sources
    ? N(rows.length) + (rows.length === 1 ? ' match' : ' matches')
    : rows.length
      ? N(r.offset + 1) + '–' + N(r.offset + rows.length) + ' of ' + N(r.filteredTotal)
      : '0 results';
  const pager =
    sources || (!r.offset && !r.hasMore)
      ? ''
      : `<div>${btn('transportPage', '', 'chevron-left', '', 'prev', 'id="trPrev" aria-label="Previous page" ' + (!r.offset ? 'disabled' : ''))}${btn('transportPage', '', 'chevron-right', '', 'next', 'id="trNext" aria-label="Next page" ' + (!r.hasMore ? 'disabled' : ''))}</div>`;
  return `<div class="trBrowser ${sources ? 'trSources' : ''} ${c.browser ? '' : 'trMixed'}">
   <div class="trList">${search}${trFilters(c, sources)}
    <div class="trColumns trLegend" aria-hidden="true">${heading.map((h) => '<span>' + h + '</span>').join('')}</div>
    <div id="trRows" role="group" aria-label="${sources ? 'Matched browser requests' : 'Connection reports'}">${rows.length ? rows.map((m, i) => trRow(m, i, sources, c)).join('') : blank}</div>
    <div class="trFoot"><span role="status">${count} · Read at ${ts(r.now || S.now)}</span>${pager}</div></div>
   <section id="trInspector" aria-label="Selected observation">${trDetail(c, rows[c.selected], sources)}</section>
   <small class="trInfo">${explanation}</small></div>`;
}

const trAppNames = {
  'Google Chrome': 'Chrome',
  'Google Chrome for Testing': 'Chrome Test',
  'Brave Browser': 'Brave',
  'Microsoft Edge': 'Edge',
};
function trRow(r, i, sources, c) {
  const signal = trLabel(r) === trPattern(r) ? trCategories[r.category] : trLabel(r);
  const values = sources ? [trSource(r), r.host, r.port] : [r.host, signal, trPattern(r) || '—'];
  const app = c.browser
    ? ''
    : `<span title="${esc(r.app)}">${esc(trAppNames[r.app] || r.app || 'Unknown')}</span>`;
  return `<button data-act="transportRow" data-val="${i}" tabindex="${i === c.selected ? 0 : -1}" aria-pressed="${i === c.selected}" class="trColumns ${r.pattern ? 'trMarked' : ''}">
    <time title="${ts(r.t, true)}">${ts(r.t)}</time>${app}${values.map((v) => `<span title="${esc(v)}">${esc(v)}</span>`).join('')}</button>`;
}

function trDetail(c, r, sources) {
  const report = c.report,
    s = report.settings;
  const fact = (key, value) => `<div><dt>${esc(key)}</dt><dd>${esc(value)}</dd></div>`;
  if (!r)
    return `<h2>${sources ? 'How matches work' : 'Recording rules'}</h2>${
      sources
        ? '<p>A site or extension can appear when the browser supplies the request initiator. A frame or worker can make a request without a visible tab.</p>'
        : `<p>${s.enabled ? 'These settings apply while Site Inspector is connected and monitoring runs.' : 'Connection checks are off.'}</p>
    <dl>${Object.entries(trCategories)
      .map(([k, v]) => fact(v, s.enabled && s[k] ? 'On' : 'Off'))
      .join('')}${fact('Alerts', s.enabled && s.alerts ? 'On' : 'Off')}</dl>
    ${trAction('Tab', 'Edit controls', 'controls')}`
    }`;
  const facts =
    fact('Browser', r.app || 'Unknown') +
    fact('When', ts(r.t, true)) +
    (sources ? '' : fact('Host', r.host)) +
    fact('Port', r.port) +
    (!sources || r.kind === 'extension' ? fact(trKinds[r.kind] || 'Source', trSource(r)) : '') +
    (sources ? fact('Server IP', r.ip) : fact('Code', r.signal)) +
    (r.window && ['cluster', 'repeat', 'fallback'].includes(r.pattern)
      ? fact('Window', cfSpan(r.window).trim())
      : '');
  if (sources) {
    const hint = {
      site: 'The initiating site may be a frame or background worker. The active tab is unknown.',
      navigation: 'The browser reported a page navigation without an initiating site.',
      extension:
        'Look up this ID on the browser’s Extensions page with Developer mode on. Some extension requests stay hidden.',
      unknown: 'The browser supplied no usable initiator. The destination cannot identify the source.',
    }[r.kind];
    return `<small>Matched response</small>
       <div class="trRoute"><h2>${esc(r.kind === 'extension' ? 'Extension request' : trSource(r))}</h2>
       ${icon('arrow-down')}<h3>${esc(r.host)}</h3></div>
       <p>${esc(hint)}</p>
       <dl>${facts}</dl>${trAction('Host', 'Find checks for this host')}`;
  }
  const pattern = trPatterns[r.pattern];
  const reason =
    pattern?.[1] ||
    {
      cert: 'The browser reported a problem validating the site’s certificate.',
      tls: 'The browser reported a problem establishing a secure connection. A failed request alone cannot identify the cause.',
      http: 'The browser reported a response over HTTP. Sillage does not record the content or identify what was sent.',
      redirect: trPatterns.redirect[1],
    }[r.category];
  const step = ['http', 'redirect'].includes(r.category)
    ? 'Use the HTTPS address before entering sensitive information.'
    : r.category === 'cert' || ['interception', 'pin', 'revoked'].includes(r.pattern)
      ? 'Keep the browser warning in place. Check the address and pause sensitive activity if the error persists.'
      : 'Check the hostname and timing. If errors recur across sites, check the network or contact its administrator.';
  return `<small>${r.pattern ? 'Pattern observed' : 'Browser report'}</small><h2>${esc(pattern?.[0] || trLabel(r))}</h2>
    <p>${esc(reason)}</p><p class="trStep">${step}</p><dl>${facts}</dl>
    ${r.app && r.note && r.noteTime ? btn('transportIncident', 'Open investigation', 'arrow-up-right', 'primary') : r.pattern ? '<small>There is no linked alert. Review limits repeated alerts and may group several reports.</small>' : ''}
    ${trAction('Host', 'Find reports for this host')}`;
}

function trControls(c) {
  const r = c.report,
    settings = c.draft || r.settings;
  const toggle = (
    k,
    title,
    help,
  ) => `<label class="trOption rule"><span>${title}<small>${help}</small></span>
    <input type="checkbox" aria-label="${title}" role="switch" data-tr="${k}" ${settings[k] ? 'checked' : ''}></label>`;
  const field = (k, title, help) => {
    const [min, max] = r.limits[k];
    return `<label class="trOption"><span>${title}<small>${help} · ${min}–${max}</small></span>
      <input type="number" data-tr="${k}" required min="${min}" max="${max}" step="1" aria-label="${title}" value="${esc(settings[k])}"></label>`;
  };
  return `<div class="trControls"><fieldset id="trFields" ${c.saving ? 'disabled' : ''}>
    <div><h2>Record in Sillage</h2>
    ${toggle('enabled', 'Connection checks', 'Apply these settings to all connected browsers.')}
    ${toggle('cert', 'Certificate errors', 'Problems validating the site’s certificate.')}
    ${toggle('tls', 'TLS errors', 'Failures establishing a secure connection.')}
    ${toggle('redirect', 'HTTPS to HTTP redirects', 'A server requested an unencrypted destination.')}
    ${toggle('http', 'HTTP responses', 'Include ordinary public HTTP traffic. This can log many hosts.')}</div>
    <div><h2>Flag patterns</h2>
    ${toggle('alerts', 'Add alerts to Review', 'Raise a new alert for qualifying patterns.')}
    ${field('repeat', 'Repeated failures', 'Distinct seconds with the same type of error on one host')}
    ${field('hosts', 'Affected hosts', 'Hostnames with certificate errors, including subdomains')}
    ${field('window', 'Time window in seconds', 'Compare reports within this interval')}
    <small>Sillage checks patterns separately for each browser. Identical reports in the same second count once. A single revoked certificate or HTTPS to HTTP redirect can also trigger a review.</small></div>
    <small class="trLimits">Requires Site Inspector and active monitoring. Reports can include the browser, hostname, initiator or extension ID, port, time and result. Changes affect future reports. Sillage keeps up to 20,000 checks within your history limit. Turning off the link clears them for all browsers.</small>
    </fieldset>
    <div class="trControlFoot">${btn('transportDefaults', 'Use defaults', '', '', '', 'id="trDefaults"')}<span id="trSaveState" role="status">${esc(c.status)}</span>
    ${btn('transportDiscard', 'Discard', '', '', '', 'id="trDiscard"')}${btn('transportSave', 'Save changes', '', 'primary', '', 'id="trSave"')}</div></div>`;
}
function trUpdateControls(c) {
  if (!el('trSave')) return;
  const dirty = c.draft && Object.keys(c.report.settings).some((k) => c.draft[k] !== c.report.settings[k]);
  el('trDiscard').disabled = el('trSave').disabled = !dirty || c.saving;
  el('trDefaults').disabled = c.saving;
  el('trSaveState').textContent = c.status || (dirty ? 'Unsaved changes' : '');
  el('trFields').disabled = c.saving;
  const current = c.draft || c.report.settings;
  // Keep the individual settings adjustable while the master switch is off.
  for (const option of el('trFields').querySelectorAll('.trOption')) {
    const key = option.querySelector('input').dataset.tr;
    option.classList.toggle('trStandby', key !== 'enabled' && !current.enabled);
  }
}
async function trSave(c) {
  if (!c.draft || c.saving) return;
  for (const field of transportDialog.querySelectorAll('[data-tr]')) {
    if (!field.reportValidity()) return;
  }
  clearTimeout(c.timer);
  ++c.serial;
  c.saving = true;
  c.status = 'Saving…';
  el('trRefresh').disabled = true;
  trUpdateControls(c);
  try {
    const result = await request('transportOptions', { settings: c.draft });
    if (c !== transportState) return;
    c.report.settings = result.settings;
    c.draft = null;
    c.status = 'Changes saved';
  } catch (e) {
    c.status = e.message;
  } finally {
    c.saving = false;
    if (c === transportState) {
      el('trRefresh').disabled = false;
      el('trBody').removeAttribute('aria-busy');
      el('trState').textContent = trStateText(c.report);
      el('trState').title = trStateText(c.report);
      trUpdateControls(c);
    }
  }
}

function trSelect(c, index, focus = false) {
  const rows = trRows(c),
    r = rows[index];
  if (!r) return;
  c.selected = index;
  for (const item of el('trRows').children) {
    const selected = +item.dataset.val === index;
    item.setAttribute('aria-pressed', selected);
    item.tabIndex = selected ? 0 : -1;
    if (selected && focus) item.focus();
  }
  el('trInspector').innerHTML = trDetail(c, r, c.tab === 'sources');
  el('trInspector').scrollTop = 0;
}
transportDialog.addEventListener('keydown', (e) => {
  const c = transportState;
  if (!c) return;
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'f' && el('trSearch')) {
    e.preventDefault();
    el('trSearch').select();
    return;
  }
  const group = e.target.closest('[role="tablist"], [role="radiogroup"]');
  if (group) {
    if (c.saving || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || e.isComposing) return;
    const buttons = [...group.querySelectorAll('button:enabled')];
    const i = buttons.indexOf(e.target);
    if (i < 0) return;
    const keys = { Home: 0, End: buttons.length - 1, ArrowLeft: i - 1, ArrowRight: i + 1 };
    if (group.matches('[role="radiogroup"]')) {
      keys.ArrowUp = i - 1;
      keys.ArrowDown = i + 1;
    }
    if (!Number.isInteger(keys[e.key])) return;
    e.preventDefault();
    const next = buttons[(keys[e.key] + buttons.length) % buttons.length];
    if (next !== e.target) {
      next.focus();
      next.click();
    }
    return;
  }
  if (e.target.dataset.act !== 'transportRow') return;
  const n = trRows(c).length;
  const target = { Home: 0, End: n - 1, ArrowUp: c.selected - 1, ArrowDown: c.selected + 1 }[e.key];
  if (Number.isInteger(target)) {
    e.preventDefault();
    trSelect(c, cl(target, 0, n - 1), true);
  }
});
transportDialog.addEventListener('input', (e) => {
  const c = transportState,
    x = e.target;
  if (!c || !c.report || c.saving) return;
  if (x.dataset.tr) {
    c.draft = {
      ...(c.draft || c.report.settings),
      [x.dataset.tr]: x.type === 'checkbox' ? x.checked : x.value === '' ? '' : x.valueAsNumber,
    };
    c.status = '';
    trUpdateControls(c);
  } else if (x.id === 'trSearch') {
    if (c.tab === 'sources') {
      c.selected = 0;
      c.sourceSearch = x.value;
      trDraw(c);
    } else {
      c.search = x.value;
      c.page = 0;
      ++c.serial;
      clearTimeout(c.timer);
      c.timer = setTimeout(() => trFetch(c), 170);
    }
  }
});
transportDialog.addEventListener('change', (e) => {
  const c = transportState;
  if (!c || c.saving) return;
  if (e.target.id === 'trApp') return trLoad(c, e.target.value);
  if (e.target.id !== 'trSpan') return;
  c.span = +e.target.value;
  c.page = 0;
  trFetch(c);
});
async function transportAction(a, v, b) {
  if (a === 'transportOpen') return openTransport(v, null, b?.dataset.browser);
  if (a === 'transportClose') return closeTransport();
  const c = transportState;
  if (!c || c.saving) return;
  if (a === 'transportSetup') {
    closeTransport();
    return caseAction('caseSetup', '', b);
  }
  if (a === 'transportReload') return trFetch(c);
  if (a === 'transportTab' && Object.hasOwn(trTabs, v)) {
    if (v === c.tab) return;
    const changeTraffic = ['traffic', 'tabs'].includes(c.tab) || ['traffic', 'tabs'].includes(v);
    c.tab = v;
    if (el('trBody').contains(b)) el('trTab-' + v).focus();
    c.selected = 0;
    if (changeTraffic || !c.report) return trLoad(c);
    trDraw(c);
    return;
  }
  if (c.tab === 'traffic') return siteTrafficAction(c, a, v);
  if (c.tab === 'tabs' && a === 'transportMeasure') return tmSelect(c, +v);
  if (!c.report || c.error) return;
  const rows = trRows(c),
    r = rows[c.selected];
  switch (a) {
    case 'transportRow':
      return trSelect(c, +v);
    case 'transportIncident': {
      if (!r?.app || !r.note || !r.noteTime) return;
      closeTransport();
      return detachedCase({ id: r.note, t: r.noteTime, app: r.app, kind: 'transport' });
    }
    case 'transportHost':
      if (!r) return;
      return trFindChecks(c, r.host, r.app);
    case 'transportPage':
      c.page = v === 'next' ? c.page + rows.length : Math.max(0, c.page - 60);
      break;
    case 'transportClear':
    case 'transportFilter':
      if (c.tab === 'sources') {
        c.sourceKind = v || 'all';
        if (!v) c.sourceSearch = '';
        c.selected = 0;
        return trDraw(c);
      }
      c.filter = v || 'all';
      if (!v) c.search = '';
      c.page = 0;
      break;
    case 'transportSave':
      return trSave(c);
    case 'transportDiscard':
    case 'transportDefaults':
      c.draft = a === 'transportDefaults' ? { ...c.report.defaults } : null;
      c.status = '';
      return trDraw(c);
    default:
      return;
  }
  return trFetch(c);
}
