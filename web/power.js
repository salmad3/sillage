let frozen = false,
  held = null,
  crumbs = [],
  identityRecord = null,
  filterOpen = false,
  adv = {},
  choices = [],
  choice = 0;
const pins = () => S?.preferences?.pins || [],
  savedViews = () => S?.preferences?.saved || [];
function pinned(name) {
  return pins().includes(name);
}
function crumbReset() {
  openVitals = '';
  openAlert = 0;
  deskSelection = null;
  crumbs = [];
  identityRecord = null;
  adv = {};
  q = '';
  filterApp = '';
  choices = [];
  closeModal();
}
let savedMenuLabels = null;
function setTools() {
  const b = el('freeze');
  b.innerHTML = icon(frozen ? 'play' : 'scan-line');
  b.title = (frozen ? 'Return to live data' : 'Freeze the view while monitoring continues') +
    (windowsHost ? ' (Ctrl Shift F)' : ' (⇧⌘F)');
  b.setAttribute('aria-label', b.title);
  b.className = frozen ? 'highlight' : '';
  b.disabled = !S.live || !S.sample;
  el('toggle').title = (S.live ? 'Pause collection' : 'Resume collection') +
    (windowsHost ? ' (Ctrl Shift P)' : ' (⇧⌘P)');
  // Replacing a focused or pressed button mid-sample can swallow the click.
  // Actions look up the current view by index, so only the labels affect this menu.
  const labels = savedViews().map((v) => v.label);
  if (savedMenuLabels?.length === labels.length && labels.every((label, i) => label === savedMenuLabels[i]))
    return;
  savedMenuLabels = labels;
  el('savedList').innerHTML = labels.length
    ? '<h3>Saved views</h3>' +
      labels
        .map(
          (label, i) =>
            `<div class="row saved">${btn('openSaved', label, 'bookmark', '', i, 'title="' + esc(label) + '"')}${btn('removeSaved', '', 'x', '', i, 'title="Remove saved view" aria-label="Remove saved view"')}</div>`,
        )
        .join('')
    : '<div class="tipline">Use the bookmark in Applications or Connections to save filters.</div>';
}
function freezeToggle() {
  if (!S?.live || !S.sample) return;
  frozen = !frozen;
  if (!frozen) {
    if (held) {
      S = held;
      held = null;
    }
    refresh();
    if (view === 'signals') history();
  }
  sidebar();
  if (['overview', 'apps', 'flows', 'links'].includes(view)) render();
}
function marked(a, detail) {
  return `<div class="row marked">${who(a, detail)}${appPriority(a.app)}${btn('pin', '', 'pin', 'ghost pushpin ' + (pinned(a.app) ? 'active' : ''), a.app, 'aria-label="Pin app" title="' + (pinned(a.app) ? 'Unpin' : 'Pin to overview') + '"')}</div>`;
}
async function prefs(changes) {
  const result = await request('preferences', changes);
  S.preferences = result;
  if (held) held.preferences = result;
  setTools();
  render();
}
function matchesAdvanced(f) {
  return (
    ['interface', 'scope', 'state'].every((k) => !adv[k] || adv[k] === f[k]) &&
    (!adv.port || +adv.port === +f.rport || +adv.port === +f.lport) &&
    (!adv.rate || f.down + f.up >= adv.rate * 1024) &&
    (!adv.rtt || f.rtt >= adv.rtt) &&
    (!adv.pinned || pinned(f.app))
  );
}
function filterCount() {
  return Object.values(adv).filter(Boolean).length;
}
function filterPanel() {
  if (!filterOpen)
    return filterCount()
      ? `<div class="row filterSummary">${Object.entries(adv)
          .filter(([k, v]) => !!v)
          .map(([k, v]) =>
            tag(
              k === 'pinned'
                ? 'Pinned'
                : { rate: '≥ ' + v + ' KiB/s', rtt: '≥ ' + v + ' ms', port: 'Port ' + v }[k] || v,
              'info',
            ),
          )
          .join('')}${btn('resetFilters', 'Clear filters', 'x', 'ghost')}</div>`
      : '';
  const pick = (k, label) =>
    `<label>${label}<select data-filter="${k}"><option value="">Any</option>${[
      ...new Set([adv[k], ...(S.sample?.flows || []).map((f) => f[k])].filter(Boolean)),
    ]
      .sort()
      .map((v) => `<option ${adv[k] === v ? 'selected' : ''}>${esc(v)}</option>`)
      .join('')}</select></label>`;
  const input = (k, label) =>
    `<label>${label}<input type="number" min="0" step="any" placeholder="Any" data-filter="${k}" value="${esc(adv[k])}"></label>`;
  return `<div class="facets panel">${pick('interface', 'Interface')}${pick('scope', 'IP scope')}${pick('state', 'State')}${input('port', 'Either port')}${input('rate', 'Min KiB/s')}${input('rtt', 'Min RTT · ms')}<label class="row"><input type="checkbox" data-filter="pinned" ${adv.pinned ? 'checked' : ''}>Pinned</label>${btn('resetFilters', 'Reset', 'rotate-ccw', 'ghost')}</div>`;
}
function appButtons(a) {
  const p = S.sample?.processes.find((p) => p.pid === a.pid && p.app === a.app);
  return `<div class="row actionline">${btn('focusApp', 'Investigate', 'scan-search', 'highlight', a.app)}${btn('pin', pinned(a.app) ? 'Unpin' : 'Pin app', 'pin', '', a.app)}${p ? btn('relative', 'Main process', 'fingerprint', '', p.pid) : ''}</div>`;
}
function inspectorID() {
  const id = identityRecord;
  if (!id) return '';
  if (id.error || id.busy)
    return panel(`<div class="tipline">${esc(id.error || 'Checking the executable locally…')}</div>`);
  const facts = [
    ['Signing', id.signing],
    ['Developer', id.developer],
    ['Team ID', id.teamID],
    ['Code identifier', id.identifier],
    ['Hardened runtime', windowsHost ? '' : id.hardened == null ? 'Unknown' : id.hardened ? 'Yes' : 'No'],
    ['Architecture', id.architectures?.join(' · ')],
    ['Bundle', id.bundleName],
    ['Version', id.version],
    ['Bundle ID', id.bundleID],
    ['Executable', id.path],
    ['File size', byte(id.size)],
    ['SHA-256', id.sha256],
  ];
  return panel(
    title(
      'Offline executable integrity',
      'Checks the file on disk. A valid signature alone cannot establish safety.',
      tag(id.signature, id.signature === 'valid' ? 'info' : 'wait'),
    ) +
      kv(facts.filter(([k, v]) => v)) +
      `<div class="row actionline inset">${btn('copy', 'Copy path', 'copy', '', id.path)}${id.sha256 ? btn('copy', 'Copy SHA-256', 'copy', '', id.sha256) : ''}</div>` +
      (id.warnings || []).map((w) => `<small class="tipline">${esc(w)}</small>`).join(''),
  );
}
function inspectionExtras(type, r) {
  const live = type !== 'saved';
  const tasks = S.sample?.processes || [],
    proc =
      live && tasks.find((p) => p.pid === r.pid && p.app === r.app &&
        (windowsHost ? r.lifetime === p.lifetime : !r.started || r.started === p.started));
  const peer = r.remote && r.scope !== 'Any';
  const relation = (p, k) =>
    `<button data-act="relative" data-val="${+p.pid}" class="relative"><small>${k}</small><span class="clip">${esc(p.name)}</span><span class="mono">${p.pid}</span>${icon('chevron-right')}</button>`;
  let family = '';
  if (proc) {
    const parent = tasks.find((x) => x.pid === proc.ppid && x.pid !== proc.pid && x.started <= proc.started);
    const children = tasks.filter((x) => x.ppid === proc.pid && x.pid !== proc.pid && x.started >= proc.started);
    family = panel(
      title(
        'Process family',
        'PID ' + proc.pid + ' · ' + proc.name,
        btn('identity', 'Check signature', 'fingerprint', '', proc.pid, identityRecord?.busy ? 'disabled' : ''),
      ) +
        (parent ? relation(parent, 'Parent') : '') +
        children
          .slice(0, 12)
          .map((p) => relation(p, 'Child'))
          .join('') +
        (children.length > 12
          ? `<small class="tipline">${N(children.length - 12)} more child processes</small>`
          : ''),
    );
  }
  return (
    `<div class="row actionline">${btn('focusApp', 'Investigate app', 'scan-search', 'highlight', r.app)}${peer ? btn('focusIP', 'Trace IP', 'network', '', r.remote) + btn('copy', 'Copy endpoint', 'copy', '', endpoint(r)) : ''}</div>` +
    family +
    inspectorID() +
    (r.partial ? '<small>Peak values may include time outside the selection.</small>' : '')
  );
}
function showModal(html) {
  const m = el('modal');
  m.innerHTML = `<div class="palette" role="dialog" aria-modal="true" aria-label="Sillage actions">${html}</div>`;
  m.hidden = false;
  for (const selector of ['aside', 'main', '#drawer']) document.querySelector(selector).inert = true;
  m.querySelector('input')?.focus();
}
function closeModal() {
  el('modal').hidden = true;
  el('modal').innerHTML = '';
  choices = [];
  for (const selector of ['aside', 'main']) document.querySelector(selector).inert = !!inspect;
  el('drawer').inert = false;
}
function choose(i) {
  let c = choices[i];
  if (!c) return;
  closeModal();
  c.run();
}
function searchCommands() {
  const term = el('query').value.trim().toLowerCase();
  choices = [];
  choice = 0;
  function add(label, desc, ic, run, match = label + ' ' + desc) {
    if (!term || match.toLowerCase().includes(term)) choices.push({ label, desc, ic, run });
  }
  if (term && S?.sample) {
    for (const app of S.apps)
      if (choices.length < 8)
        add(
          app.app,
          app.connections + ' peers',
          'app-window',
          () => openDetail({ type: 'app', item: app }),
          app.app,
        );
    for (const p of S.sample.processes)
      if (choices.length < 12)
        add(p.name, 'PID ' + p.pid, 'cpu', () => openDetail({ type: 'process', item: p }), p.pid + ' ' + p.name);
    const peers = new Set();
    for (const f of S.sample.flows)
      if (f.peer && choices.length < 18 && !peers.has(f.remote)) {
        peers.add(f.remote);
        add(endpoint(f), 'Investigate IP', 'network', () => launchExplore({ remote: f.remote }));
      }
  }
  for (const [k, [label, ic]] of Object.entries(pages))
    add(label, k === 'protection' ? 'Check a file for malware with ClamAV' : pageKey(k).replace('⌘', '⌘ '), ic, () => go(k));
  add('Is something slow?', 'Connection check', 'activity', () => (go('map'), checkAction('checkOpen', '')));
  add('Provider history', 'Slow and down times', 'calendar-days', () => pvAction('pvOpen'));
  add('Site traffic', 'Browser activity', 'panels-top-left', () => openTransport('traffic'));
  savedViews().forEach((s, i) => add(s.label, 'Saved view', 'bookmark', () => openSaved(i)));
  add('Inspect download peak', 'Current timeline', 'chart-no-axes-combined', () => inspectTrack('down'));
  add('Inspect upload peak', 'Current timeline', 'chart-no-axes-combined', () => inspectTrack('up'));
  add('Check now', 'Priority review', 'triangle-alert', () => go('signals', 'urgent'));
  add('Bound UDP sockets', 'Connections', 'radio-tower', () => go('flows', 'bound'));
  add('Listening ports', 'Connections', 'radio-tower', () => go('flows', 'listen'));
  add('Pinned apps', 'Applications', 'pin', () => go('apps', 'pins'));
  if (S.live) add(frozen ? 'Return to live' : 'Freeze view', windowsHost ? 'Ctrl Shift F' : '⇧ ⌘ F', 'snowflake', freezeToggle);
  add(S.live ? 'Pause collection' : 'Resume collection', windowsHost ? 'Ctrl Shift P' : '⇧ ⌘ P', S.live ? 'pause' : 'play', () =>
    refresh(S.live ? 'pause' : 'resume'),
  );
  if (term) {
    choices.push({
      label: 'Search history for “' + term + '”',
      desc: 'Connections',
      ic: 'history',
      run: () => go('history', 'all', '', term),
    });
    choices.push({
      label: 'Search live sockets for “' + term + '”',
      desc: 'Connections',
      ic: 'search',
      run: () => go('flows', 'all', '', term),
    });
  }
  el('choices').innerHTML = choices
    .map(
      (c, i) =>
        `<button data-act="choose" data-val="${i}" class="${i === choice ? 'active' : ''}">${icon(c.ic)}<span class="clip">${esc(c.label)}</span><small>${esc(c.desc)}</small></button>`,
    )
    .join('');
  el('choices').scrollTop = 0;
}
function command() {
  if (!S) return;
  if (!el('modal').hidden) return closeModal();
  showModal(
    `<label class="row">${icon('search')}<input id="query" aria-label="Find anything" placeholder="Search apps, PIDs, IPs, views or actions…" autocomplete="off"><kbd>esc</kbd></label><div id="choices"></div><div class="pager">↑ ↓ to move &nbsp; · &nbsp; Return to open &nbsp; · &nbsp; Esc to close</div>`,
  );
  el('query').oninput = searchCommands;
  searchCommands();
}
function paletteKeys(e) {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault();
    command();
    return true;
  }
  if (el('modal').hidden) return false;
  if (e.key === 'Escape') closeModal();
  else if (e.key === 'Enter' && e.target.id === 'viewName') el('commit').click();
  else if (el('query') && ['ArrowUp', 'ArrowDown', 'Enter'].includes(e.key) && choices.length) {
    e.preventDefault();
    if (e.key === 'Enter') {
      choose(choice);
      return true;
    }
    choice = (choice + (e.key === 'ArrowUp' ? -1 : 1) + choices.length) % choices.length;
    for (const [i, b] of [...el('choices').children].entries()) {
      b.classList.toggle('active', i === choice);
      if (i === choice) b.scrollIntoView({ block: 'nearest' });
    }
  }
  return true;
}
function openSaved(i) {
  let s = savedViews()[+i];
  if (!s) return;
  let d = { q: s.query };
  try {
    const saved = JSON.parse(s.query);
    if (saved && typeof saved === 'object') d = saved;
  } catch {}
  go(s.view, s.scope, '', d.q || '');
  adv = d.adv || {};
  filterOpen = !!filterCount();
  filtersShown = true;
  controls();
  render();
}
function csvCell(v) {
  const value = String(v ?? '');
  return '"' + (/^[\s\u0000-\u001f]*[=+\-@＝＋－＠]/.test(value) ? "'" : '') + value.replaceAll('"', '""') + '"';
}
async function exportPage() {
  const list =
    view === 'explore'
      ? exportSelection()
      : view === 'signals'
        ? historyData?.rows
        : view === 'lab'
          ? lab[labTab].filter((a) => has(a, Object.keys(a))).slice(page * 60, page * 60 + 60)
          : rows.map((o) => o.item);
  if (!list?.length) return toast('No results on this page to export.');
  const keys = [...new Set(list.flatMap((r) => Object.keys(r)))].filter((k) => !['spark', 'id'].includes(k));
  const text =
    [keys, ...list.map((r) => keys.map((k) => (Array.isArray(r[k]) ? r[k].join(' | ') : r[k])))]
      .map((row) => row.map(csvCell).join(','))
      .join('\r\n') + '\r\n';
  if (await request('saveReport', { format: 'csv', text })) toast('Saved ' + N(list.length) + ' rows as CSV.');
}
function installHotkeys() {
  installWorkspace();
  installColumns();
  installStudio();
  window.__command = command;
  window.__go = (n) => {
    if (S) {
      closeModal();
      go(Object.keys(pages)[Number(n) - 1]);
    }
  };
  window.__pause = () => S && refresh(S.live ? 'pause' : 'resume');
  window.__freeze = freezeToggle;
  window.__backgroundRefresh = () => {
    // Other pages need hidden snapshots only to supply menu or tray rates.
    if (S?.live && (inDesk() || S.menuBar)) return refresh();
  };
  el('modal').addEventListener('click', (e) => {
    if (e.target === el('modal')) closeModal();
  });
  document.addEventListener('input', (e) => {
    const x = e.target,
      k = x.dataset.filter;
    if (k) {
      adv[k] = x.type === 'checkbox' ? x.checked : x.value;
      redo();
      let b = document.querySelector('[data-act=moreFilters]');
      b.classList.toggle('highlight', !!filterCount());
      b.innerHTML = icon('sliders-horizontal') + (filterCount() || '');
    }
  });
  document.addEventListener('change', (e) => {
    if (e.target.id === 'metric') {
      metric = e.target.value;
      render();
    }
  });
}
async function saveHostSetting(key, params) {
  // A poll can replace S while the native host saves the preference.
  const value = await request(key, params);
  S[key] = value;
  if (held) held[key] = value;
}
async function extraAction(a, v, b) {
  switch (a) {
    case 'cmd':
      command();
      break;
    case 'cancel':
      closeModal();
      break;
    case 'choose':
      choose(+v);
      break;
    case 'freeze':
      freezeToggle();
      break;
    case 'moreFilters':
      filterOpen = !filterOpen;
      controls();
      break;
    case 'resetFilters':
      adv = {};
      controls();
      redo();
      break;
    case 'saveView':
      showModal(
        `<div class="inset"><h2>Save current view</h2><small>Remember these filters in the sidebar.</small><input id="viewName" aria-label="View name" placeholder="Name this view" maxlength="64" autocomplete="off"><div class="row">${btn('commitView', 'Save view', 'bookmark', 'highlight', '', 'id="commit"')}${btn('cancel', 'Cancel')}</div></div>`,
      );
      break;
    case 'commitView': {
      const label = el('viewName').value.trim();
      if (!label) return toast('Enter a name for this view.');
      if (savedViews().some((p) => p.label === label)) return toast('This name is already in use.');
      await prefs({
        saved: [
          ...savedViews(),
          { label, scope, view: view === 'overview' ? 'apps' : view, query: JSON.stringify({ q, adv }) },
        ],
      });
      closeModal();
      break;
    }
    case 'openSaved':
      showBooks(false);
      openSaved(v);
      break;
    case 'removeSaved':
      await prefs({ saved: savedViews().filter((_, i) => i !== +v) });
      break;
    case 'pin':
      await prefs({ pins: pinned(v) ? pins().filter((x) => x !== v) : [...pins(), v] });
      break;
    case 'exportPage':
      await exportPage();
      break;
    case 'copy':
      if (await request('copy', { text: v })) toast('Copied to the local clipboard.');
      break;
    case 'appearance':
      await saveHostSetting('appearance', { mode: v });
      applyInk();
      b.parentElement.outerHTML = segments(
        'appearance',
        { system: 'System', light: 'Light', dark: 'Dark' },
        S.appearance,
      );
      break;
    case 'onClose':
      await saveHostSetting('onClose', { mode: v });
      b.parentElement.outerHTML = closeChoices(S.onClose);
      break;
    case 'traceIP':
      launchExplore({ remote: v, start: S.now - S.retention });
      break;
    case 'menu':
      await saveHostSetting('menuBar', { enabled: !S.menuBar });
      b.innerHTML = icon(S.menuBar ? 'check' : 'panel-top') + (S.menuBar ? 'Enabled' : 'Off');
      b.classList.toggle('highlight', S.menuBar);
      break;
    case 'backDetail': {
      const c = crumbs.pop();
      if (c) {
        openDetail(c.obj, true);
        drawerTab = c.tab;
        drawerPage = c.dp;
        inspect.time = c.obj.time;
        render();
      }
      break;
    }
    case 'relative': {
      const p = S.sample?.processes.find((p) => p.pid === +v);
      if (p) openDetail({ type: 'process', item: p });
      else toast('Process no longer visible.');
      break;
    }
    case 'identity': {
      const target = inspect,
        p = S.sample?.processes.find((p) => p.pid === +v);
      if (!p || !target || (windowsHost && target.item.lifetime !== p.lifetime)) {
        toast('Process no longer visible.');
        return true;
      }
      identityRecord = { busy: true };
      render();
      try {
        const data = await request('identity', { pid: p.pid, started: p.started, lifetime: p.lifetime });
        if (inspect === target) identityRecord = data;
      } catch (e) {
        if (inspect === target) identityRecord = { error: e.message };
      }
      if (inspect === target) render();
      break;
    }
    case 'peak':
      inspectPeak();
      break;
    case 'focusIP':
    case 'focusApp': {
      const r = inspect?.item,
        period =
          inspect?.type === 'saved'
            ? { start: Math.max(S.now - S.retention, r.first - 30), end: Math.min(S.now, r.last + 30) }
            : {};
      launchExplore({ ...period, ...(a === 'focusIP' ? { remote: v } : { app: v }) });
      break;
    }
    case 'rulesPage':
      go('settings');
      requestAnimationFrame(() => el('rules')?.scrollIntoView());
      break;
    default:
      return exploreAction(a, v);
  }
  return true;
}
