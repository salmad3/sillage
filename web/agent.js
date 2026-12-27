// Only the desktop can approve a request. Pairing codes identify pending
// clients for the user. Neither credentials nor MCP results enter this page.
const agentDialog = document.createElement('dialog');
agentDialog.id = 'agentDialog';
agentDialog.setAttribute('aria-labelledby', 'agTitle');
document.body.append(agentDialog);
let agentSession = null, agentCounts = null;
el('preferences').insertAdjacentHTML('beforebegin',
  '<button id="agentStatus" hidden data-act="agentManage" aria-haspopup="dialog">' +
    icon('cable') + '<span></span></button>');

function agentLabel(access) {
  if (!access?.enabled) return 'Off';
  const parts = [];
  if (access.grants) parts.push(N(access.grants) + ' active');
  if (access.pending) parts.push(N(access.pending) + ' waiting');
  return parts.join(' · ') || 'Listening';
}
function agentPreference() {
  return `<div class="preference"><div><h3>Agent access · <span id="agState">${agentLabel(agentCounts)}</span></h3>
    <p>Choose what Codex or Claude can read through MCP. You can also share a single case from an open investigation.</p></div>
    ${btn('agentManage', 'Manage access', 'cable', '', '', 'aria-haspopup="dialog"')}</div>`;
}
function agentBadge(access) {
  if (agentCounts && access && agentCounts.enabled === access.enabled &&
      agentCounts.pending === access.pending && agentCounts.grants === access.grants) return;
  agentCounts = access;
  const b = el('agentStatus');
  const label = agentLabel(access);
  b.hidden = !access?.enabled;
  b.dataset.active = access?.grants ? 'yes' : 'no';
  b.title = 'Agent access · ' + label;
  b.setAttribute('aria-label', b.title);
  b.querySelector('span').textContent = 'MCP' + (access?.grants ? ' ' + N(access.grants) : '');
  if (el('agState')) el('agState').textContent = label;
}
function agentSnapshot(state) {
  agentBadge(state.agentAccess);
  // A native menu can pause or change the workspace under a modal.
  if (agentSession && state.live !== S.live) agentClose();
}
function agentOpen(button, investigation = null) {
  if (agentSession) return;
  const saved = investigation?.section?.section === 'saved';
  if (saved !== (button.id === 'ivShareSaved') || (saved && !ivSavedReady(investigation))) return;
  if (investigation && !investigation.data?.shareId) {
    toast('Reopen the investigation to share it.');
    return;
  }
  const s = (agentSession = { button, investigation, data: investigation?.data, saved });
  agentDialog.innerHTML = `<div class="agHead">
    <div><h1 id="agTitle" tabindex="-1">${saved ? 'Share snapshot' : investigation ? 'Share this case' : 'Agent access'}</h1>
      <span class="ivKicker">Read-only MCP access</span></div>
    <button data-ag="close" aria-label="Close agent access">${icon('x')}</button>
    </div><div id="agBody" role="region" aria-label="Access controls">
    <div id="agNotice" role="status">Reading access settings…</div>
    <div id="agPanel"></div>
    <details id="agHistory" hidden><summary>Recent activity</summary><ol></ol></details>
    </div>`;
  agentDialog.showModal();
  el('agTitle').focus();
  agentRead(s);
}
function agentClose() {
  const s = agentSession;
  if (!s) return;
  agentSession = null;
  clearTimeout(s.timer);
  agentDialog.close();
  agentDialog.replaceChildren();
  if (s.button.isConnected && !s.button.hidden) s.button.focus({ preventScroll: true });
}
function agentRelease(s) {
  if (agentSession?.investigation === s) agentClose();
  if (!s.sharedRevision) return;
  const revision = s.sharedRevision, report = s.data;
  s.sharedRevision = null;
  request('agentAccess', { op: 'closeCase', revision }).then(({ replacement }) => {
    if (report.shareId === revision) report.shareId = replacement;
  }).catch(() =>
    toast('Could not confirm revocation. Check Agent access in Settings.'),
  );
}

const agentScopes = {
  live: ['Live traffic', 'Device and app rates, top connections and protocols'],
  history: ['History', 'App totals, trends and comparisons'],
  alerts: ['Alerts', 'Rule, relative time and review status'],
  case: ['Single case', ''],
  snapshot: ['Saved snapshot', ''],
};
const agentButton = (action, label, id = '') =>
  `<button data-ag="${action}" data-key="${esc(id)}"${['enable', 'approve'].includes(action) ? ' data-intent="primary"' : ''}>${esc(label)}</button>`;
const agentTime = (secs) =>
  secs < 60 ? N(Math.max(0, Math.ceil(secs))) + ' s' : N(Math.ceil(secs / 60)) + ' min';
const agentCode = (r) => `<code>${esc(r.code)}</code>`;
function agentRow(r) {
  const grant = !!r.scopes;
  const labels = grant ? r.scopes.map((k) => agentScopes[k][0]) : [];
  if (grant && r.scopes.some((k) => k === 'alerts' || k === 'history'))
    labels.push('Past ' + N(r.minutes) + ' min');
  if (r.names) labels.push('App names');
  return `<div class="agRow" data-session="${esc(r.id)}">
    <div><strong>${esc(r.client)}</strong> ${agentCode(r)}
    ${grant ? '<small>' + labels.join(' · ') + '</small>' : ''}<small data-time></small></div>
    ${grant ? agentButton('revoke', 'Revoke', r.id) :
      agentButton('deny', 'Deny', r.id) + agentButton('review', 'Review', r.id)}
    </div>`;
}
function agentHome(s) {
  const { enabled, live, pending, grants } = s.state;
  const step = 'Ask it to call <code>sillage_access</code>, then compare the code it shows with the request here.';
  const status = !live ? 'Monitoring paused' : enabled ? 'Listening for requests' : 'Access is off';
  const hint = !live ? 'Resume monitoring to receive requests.' :
    enabled ? 'Pausing monitoring or turning off access revokes every approval.' :
    'Enable requests for this session. Each client needs your approval before it can read anything.';
  return `<div class="agSwitch"><div><h2>${status}</h2><p>${hint}</p></div>
    ${!live ? '' : enabled ? agentButton('disable', 'Turn off') : agentButton('enable', 'Enable requests')}</div>
    ${grants.length ? '<h3>Active access</h3>' + grants.map(agentRow).join('') : ''}
    ${pending.length ? '<h3>Requests</h3>' + pending.map(agentRow).join('') : ''}
    ${!pending.length && live ? `<div class="agHelp"><h3>${enabled ? 'Connect a client' : 'Before you connect'}</h3>
       <p>Configure the Sillage MCP server in Codex or Claude. ${step}</p>
       <p>${s.saved ? 'Approve one redacted snapshot. Leaving the snapshot ends access.' :
        s.data ? 'Only this investigation is shared. Saved snapshots require separate approval.' :
        'Open an investigation to share one case or its saved snapshot.'} The listener turns off after five idle minutes.</p></div>` : ''}`;
}

function agentReview(s, item) {
  const spike = s.data?.kind === 'spike';
  const field = (id, label, durations) => `<label>${label}
    <select id="${id}">${durations.map((m) => `<option value="${m}">${m} min</option>`).join('')}</select></label>`;
  const scopes = ['live', 'history', 'alerts'].map((key) =>
    `<label class="agChoice"><input type="checkbox" name="scope" value="${key}">
      <span><strong>${agentScopes[key][0]}</strong><small>${agentScopes[key][1]}</small></span></label>`,
  ).join('');
  const subject = spike ? 'Pinned site sample' : 'Selected alert';
  return `<div class="agPair"><div><h2>${esc(item.client)}</h2><span id="agExpires"></span></div>
    ${agentCode(item)}</div>
    <p id="agWarning">Client names are unverified. Deny unexpected requests or mismatched codes.</p>
    <label class="agChoice"><input type="checkbox" id="agMatch" aria-describedby="agWarning">The code matches the one in my client</label>
    ${s.saved ? `<h3><bdi>${esc(s.data.note.app)}</bdi> · ${ts(s.data.note.t, true)}</h3>
      <p>${esc(s.data.note.title)}</p><p>${esc(ivSavedDisclosure(s.data))}</p>
      <p>Leaving this snapshot ends access.</p>` :
      s.data ? `<h3>${subject} only</h3><p>${spike ?
      'Traffic by destination, measured tab downloads and earlier peaks. Tabs and destinations use aliases.' :
      'Findings, related rules, process and traffic totals, browser matches and connection errors. Sources and destinations use aliases. Saved snapshots are excluded.'}
      Changing or closing the investigation ends access.</p>` :
      `<fieldset><legend>Choose what to share</legend>${scopes}</fieldset>`}
    <div class="agLimits">${field('agDuration', 'Access lasts', [5, 15, 30])}
      ${s.data ? '' : field('agMinutes', 'Look back', [5, 15, 60])}</div>
    ${spike || s.saved ? '' : `<label class="agChoice"><input type="checkbox" id="agNames">Include app names</label>`}
    <div class="agPreview"><p id="agPreview" role="status"></p>
      <p>All chats on this connection share access. The client may keep results or send them to its provider.${s.saved ? '' : ' Network addresses, hostnames and packet contents are excluded. App names can contain personal text.'}</p>
    </div><p id="agReason" role="status"></p>
    <div class="agActions">${agentButton('back', 'Back')}${agentButton('deny', 'Deny', item.id)}
      ${agentButton('approve', 'Allow access', item.id)}</div>`;
}
function agentSelection(s) {
  const scopes = s.saved ? ['snapshot'] : s.data ? ['case'] :
    Array.from(agentDialog.querySelectorAll('input[name="scope"]:checked'), (input) => input.value);
  return {
    scopes, names: !s.saved && !!el('agNames')?.checked, minutes: +(el('agMinutes')?.value || 5),
    duration: +el('agDuration').value,
    ...(s.data ? { revision: s.data.shareId } : {}),
  };
}
function agentPreview(s) {
  const { scopes, names, minutes, duration } = agentSelection(s);
  const recent = scopes.includes('history') || scopes.includes('alerts');
  if (el('agMinutes')) el('agMinutes').disabled = !recent;
  const summary = scopes.map((key) => agentScopes[key][0]);
  if (recent) summary.push('Past ' + minutes + ' min');
  summary.push(names ? 'App names visible' : 'Names hidden', 'Up to 60 reads');
  el('agPreview').textContent = scopes.length ? summary.join(' · ') : 'No sources selected';
  const matched = el('agMatch').checked;
  el('agReason').textContent = !matched && !scopes.length ? 'Confirm the code and select a source.' :
    !matched ? 'Confirm the code to allow access.' :
      !scopes.length ? 'Select a source to allow access.' : '';
  const allow = agentDialog.querySelector('[data-ag=approve]');
  allow.setAttribute('aria-describedby', 'agReason');
  allow.textContent = 'Allow for ' + duration + ' min';
  allow.disabled = !scopes.length || !matched;
}

function agentRender(s) {
  const state = s.state;
  // A new request must never inherit someone else’s permissions, even
  // when two clients report the same name. Keep a valid form mounted.
  const item = state.pending.find((r) => r.id === s.review?.id &&
    r.code === s.review.code && r.client === s.review.client);
  if (s.review && !item) {
    s.review = null;
    el('agNotice').textContent = 'The request is no longer available.';
  }
  const identity = (r) => [r.id, r.code, r.client, r.scopes, r.minutes, r.names];
  const key = JSON.stringify(item ? identity(item) :
    [state.enabled, state.live, state.pending.map(identity), state.grants.map(identity)]);
  if (s.key !== key) {
    s.key = key;
    el('agPanel').innerHTML = item ? agentReview(s, item) : agentHome(s);
    if (item) agentPreview(s);
    el('agBody').scrollTop = 0;
    if (item || !agentDialog.contains(document.activeElement)) el('agTitle').focus({ preventScroll: true });
  }
  if (item) el('agExpires').textContent = 'Request expires in ' + agentTime(item.expiresIn);
  for (const row of el('agPanel').querySelectorAll('[data-session]')) {
    const r = [...state.pending, ...state.grants].find((r) => r.id === row.dataset.session);
    row.querySelector('[data-time]').textContent = (r.scopes ? N(r.remaining) + ' reads left · ' : '') +
      'Expires in ' + agentTime(r.expiresIn);
  }
  const log = el('agHistory');
  log.hidden = !!item || !state.log.length;
  if (!log.hidden) log.querySelector('ol').innerHTML = state.log.map((r) =>
    `<li><span>${esc(r.client)} ${r.code ? agentCode(r) : ''}</span><span>${esc(r.event)}</span>
      <span>${r.age < 1 ? 'Now' : agentTime(r.age) + ' ago'}</span></li>`,
  ).join('');
}
async function agentRead(s, op = 'status', fields = {}) {
  if (s !== agentSession || s.busy) return;
  clearTimeout(s.timer);
  const token = (s.ticket = {});
  s.busy = op !== 'status';
  el('agPanel').inert = s.busy;
  try {
    const state = await request('agentAccess', { op, ...fields });
    if (s !== agentSession || s.ticket !== token) return;
    if (!s.state || s.busy || state.enabled !== s.state.enabled ||
        state.grants.length !== s.state.grants.length) el('agNotice').textContent = ({
      approve: 'Access approved. The client can now read the selected records.',
      deny: 'Request denied.', revoke: 'Access revoked.', disable: 'Access is off.',
    })[op] || '';
    s.state = state;
    if (s.busy) s.review = null;
    agentBadge({ enabled: state.enabled, grants: state.grants.length, pending: state.pending.length });
    agentRender(s);
  } catch (err) {
    if (s !== agentSession || s.ticket !== token) return;
    s.key = s.review = s.state = null;
    el('agNotice').textContent = err.message || 'Check access before continuing.';
    el('agPanel').innerHTML = agentButton('status', 'Retry');
    el('agHistory').hidden = true;
  } finally {
    if (s === agentSession && s.ticket === token) {
      s.busy = false;
      el('agPanel').inert = false;
      if (s.state?.enabled) s.timer = setTimeout(() => agentRead(s), 2000);
    }
  }
}
agentDialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  agentClose();
});
agentDialog.addEventListener('change', () => {
  if (agentSession?.review) agentPreview(agentSession);
});
agentDialog.addEventListener('click', (e) => {
  const s = agentSession, button = e.target.closest('[data-ag]');
  if (!s || !button) return;
  const { ag: action, key: accessId } = button.dataset;
  if (action === 'close') return agentClose();
  if (s.busy) return;
  if (['status', 'enable', 'disable'].includes(action)) return agentRead(s, action);
  if (['deny', 'revoke'].includes(action)) return agentRead(s, action, { accessId });
  if (action === 'review' || action === 'back') {
    s.review = s.state.pending.find((r) => r.id === accessId);
    el('agNotice').textContent = '';
    return agentRender(s);
  }
  if (action !== 'approve' || s.review?.id !== accessId || !el('agMatch').checked) return;
  const selection = agentSelection(s);
  if (!selection.scopes.length) return;
  if (s.investigation) {
    if (s.investigation !== ivSession || s.data !== ivSession.data || ivSession.pending) return agentClose();
    if (s.saved !== (ivSession.section?.section === 'saved') || (s.saved && !ivSavedReady(ivSession)))
      return agentClose();
    // A close during the round trip still releases this exact revision.
    s.investigation.sharedRevision = s.data.shareId;
  }
  agentRead(s, 'approve', { accessId, ...selection });
});
