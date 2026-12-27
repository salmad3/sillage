// The browser sends only a case revision and a job handle. All model calls
// and evidence selection belong to the engine. Saved evidence is opt-in per run.
let aiAutomatic = false;
function aiValidateSession(action, state) {
  if (
    action !== 'snapshot' ||
    state.start !== S?.start ||
    state.live !== S?.live ||
    state.retention !== S?.retention ||
    state.brave?.enabled !== S?.brave?.enabled
  ) {
    aiAutomatic = false;
    return;
  }
  const s = ivSession;
  if (s?.section?.section === 'saved') return;
  if (s?.watch && state.now >= s.opened && state.now - state.retention <= s.oldest) aiWatchTick(s, state);
}

function aiHeader(saved, live) {
  return `<section class="aiHeader">
    <span id="aiPrivacy">Local Ollama · Qwen3 8B<small>Names and addresses omitted</small></span>
    <button id="aiOpen" aria-controls="aiPanel" aria-expanded="false" aria-describedby="aiPrivacy">Run local AI</button>
    ${saved ? `<button id="aiSaved" aria-controls="aiPanel" aria-expanded="false" aria-describedby="aiPrivacy" ${live ? '' : 'disabled'}>Run local AI</button>` : ''}
  </section>`;
}
function aiOption() {
  return `<div id="aiWatch" hidden></div><label class="aiOption"><input type="checkbox" id="aiAuto" aria-describedby="aiPrivacy"
    ${aiAutomatic ? 'checked' : ''}>Run AI on alerts I open this session, excluding saved snapshots</label>`;
}
function aiPanel() {
  return `<section id="aiPanel" aria-labelledby="aiTitle" hidden>
    <div class="aiBar">
      <h2 id="aiTitle" aria-live="polite"></h2>
      <span id="aiModel"></span>
      <button id="aiRefresh" hidden>Refresh evidence</button>
      <button id="aiAction"></button>
    </div>
    <div id="aiReadout" tabindex="0" role="region" aria-label="Local AI investigation"></div>
    <small>AI can make mistakes. Check the linked evidence before acting.</small>
  </section>`;
}

const aiTitles = {
  running: 'Investigating…',
  complete: 'AI analysis',
  failed: 'AI unavailable',
  cancelled: 'Investigation stopped',
};
const aiSavedChecks = {
  saved_minute: 'Flagged minute',
  saved_trace: 'Saved senders',
  saved_follow: 'Later uploads',
  saved_resource: 'Resource use',
  saved_listener: 'Listening sockets',
  saved_peers: 'Saved destinations',
};
function aiSavedFacts(steps) {
  const facts = steps.filter((r) => r.key !== 'saved_minute' || steps.length === 1);
  return facts.map((r) => '<h3>' + aiSavedChecks[r.key] + '</h3><p>' + esc(r.text) + '</p>').join('');
}
function aiShow(s, visible) {
  const button = el(s.ai.saved ? 'aiSaved' : 'aiOpen');
  button.setAttribute('aria-expanded', visible);
  button.textContent = visible ? 'View evidence' : 'Back to AI';
  el('ivEvidence').hidden = visible;
  el('aiPanel').hidden = !visible;
  el('ivFindings')
    .querySelectorAll('[data-item]')
    .forEach((b) => {
      b.setAttribute('aria-pressed', !visible && (s.ai.saved ? b.dataset.item === '-1' : s.items[+b.dataset.item] === s.section));
    });
}

function aiRender(s) {
  const { status, steps, result, error, model, saved } = s.ai;
  const running = status === 'running';
  el('aiTitle').textContent = saved && result ? 'Snapshot analysis' : aiTitles[status];
  el('aiModel').textContent = model;
  el('aiAction').textContent = running ? 'Stop' : result ? 'Run again' : 'Retry';
  el('aiPanel').dataset.status = status;
  el('aiRefresh').hidden = !result || saved;
  if (!saved && result && !s.watch) aiWatchView(s);
  const details = el('aiReadout');
  const transfer = steps.find((step) => step.key === 'transfer');
  const links = [...new Set([...(result?.citations || []), ...(transfer ? [transfer.finding] : [])])]
    .map(
      (i) =>
        `<button data-ai-find="${i}" aria-controls="ivEvidence">${esc(saved ? ivSections.saved : s.items[i].title)}${icon('arrow-up-right')}</button>`,
    )
    .join('');
  // Only validated indices refer to actions. Labels, model prose and
  // diagnostic messages are untrusted text, never markup or commands.
  const match = steps.find((step) => step.key === 'socket_link');
  const body = result
    ? `<p class="aiSummary">${esc(result.summary)}</p>
       ${saved ? aiSavedFacts(steps) : ''}
       ${match ? '<h3>Socket check</h3><p>' + esc(match.text) + '</p>' : ''}
       ${transfer ? '<h3>Earlier uploads</h3><p>' + esc(transfer.text) + '</p>' : ''}
       <h3>What remains unclear</h3><p>${esc(result.uncertainty)}</p>
       <div class="aiSources" role="group" aria-label="Cited evidence">${links}</div>
       ${saved ? '' : `<h3 class="aiRule">Sillage priority ${attention(s.data.assessment.level)}</h3>
       <p>${esc(s.data.assessment.action)}</p>`}`
    : error
      ? `<p role="alert">${esc(error)}</p>`
      : running
        ? `<p role="status">${steps.length ? ivSamples(steps.length, 'check') + ' complete.' : 'Reading the alert. Ollama may take a moment to load the model.'}</p>`
        : '<p>The original findings are still available.</p>';
  const trail = steps
    .map(
      ({ label, text, finding }, i) =>
        `<li><button data-ai-find="${finding}" aria-controls="ivEvidence">
      <span class="aiIndex">${String(i + 1).padStart(2, '0')}</span>
      <span><strong>${esc(label)}</strong><br>${esc(text)}</span>
      ${icon('arrow-up-right')}
    </button></li>`,
    )
    .join('');
  const focus = [...details.querySelectorAll('li button')].indexOf(document.activeElement);
  const checks = result
    ? `<details ${focus >= 0 ? 'open' : ''}>
    <summary>${ivSamples(steps.length, 'evidence check')}</summary><ol>${trail}</ol>
  </details>`
    : trail
      ? '<h3>Evidence checked</h3><ol>' + trail + '</ol>'
      : '';
  details.innerHTML = body + checks;
  if (focus >= 0) details.querySelectorAll('li button')[focus]?.focus();
  else if (!running) details.scrollTop = 0;
}

function aiValid(s, run, data) {
  const validIndex = (i) => run.saved ? i === -1 : Number.isInteger(i) && i >= 0 && i < s.items.length;
  const text = (v) => typeof v === 'string' && v.trim().length > 0;
  if (
    !data ||
    data.revision !== run.revision ||
    !text(data.job) ||
    (run.job && data.job !== run.job) ||
    !Object.hasOwn(aiTitles, data.status) ||
    !Array.isArray(data.steps) ||
    !data.steps.every((r) => r && text(r.label) && text(r.text) && validIndex(r.finding)
      && (!run.saved || Object.hasOwn(aiSavedChecks, r.key)))
  )
    return false;
  if (data.status !== 'complete') return true;
  const r = data.result;
  return (
    r &&
    [r.summary, r.uncertainty].every(text) &&
    Array.isArray(r.citations) &&
    r.citations.length > 0 &&
    r.citations.every((i) => validIndex(i) && data.steps.some((step) => step.finding === i))
  );
}

function aiCancel(revision, job) {
  // The engine can already have retired the job on clear or expiry.
  if (job) request('investigator', { op: 'cancel', revision, job }).catch(() => {});
}
function aiRelease(s) {
  const run = s.ai;
  if (run?.status !== 'running') return;
  clearTimeout(run.timer);
  run.status = 'cancelled';
  aiCancel(run.revision, run.job);
}
function aiReset(s) {
  aiRelease(s);
  s.ai = s.watch = null;
  el('aiWatch').hidden = true;
  el('aiWatch').replaceChildren();
  el('aiPanel').outerHTML = aiPanel();
  el('ivEvidence').hidden = false;
  for (const button of ivDialog.querySelectorAll('.aiHeader button')) {
    button.setAttribute('aria-expanded', 'false');
    button.textContent = 'Run local AI';
  }
}
async function aiRead(s, run) {
  const { revision, job } = run;
  const active = () => ivSession === s && s.ai === run && run.status === 'running';
  try {
    const data = await request(
      'investigator',
      job ? { op: 'poll', revision, job }
        : run.saved ? { op: 'startSnapshot', revision, approved: true } : { op: 'start', revision },
    );
    if (!active()) {
      // Closing or stopping can win the race with the initial reply.
      if (!job && data?.revision === revision && data.status === 'running' && typeof data.job === 'string')
        aiCancel(revision, data.job);
      return;
    }
    if (!aiValid(s, run, data)) throw Error('The reply did not match this alert. Refresh the investigation.');
    const changed =
      !job || data.status !== 'running' || run.steps.length !== data.steps.length || run.model !== data.model;
    run.job = data.job;
    run.status = data.status;
    run.steps = data.steps;
    run.model = data.model || '';
    if (data.status === 'complete') run.result = data.result;
    if (data.status === 'failed')
      run.error = data.error || 'Check that Ollama is running with Qwen3 8B installed.';
    if (changed) aiRender(s);
    if (data.status === 'running') run.timer = setTimeout(() => aiRead(s, run), 650);
  } catch (e) {
    if (!active()) return;
    aiRelease(s);
    run.status = 'failed';
    run.error = e.message;
    aiRender(s);
  }
}
function aiStart(s) {
  const saved = s.section.section === 'saved';
  if (saved) {
    const d = s.data;
    const prompt = 'Run local AI once on this saved snapshot?\n\n' +
      d.note.title + ' · ' + ts(d.note.t, true) + ' · Alert #' + d.note.id + '\n\n' +
      'Ollama will run on this computer. ' + ivSavedDisclosure(d);
    if (!ivSavedReady(s) || !confirm(prompt) || !ivSavedReady(s) || s.data !== d) return;
  }
  const run = (s.ai = { revision: s.data.revision, saved, status: 'running', steps: [], model: '' });
  aiShow(s, true);
  aiRender(s);
  aiRead(s, run);
}

ivDialog.addEventListener('change', (e) => {
  if (e.target.id === 'aiAuto') aiAutomatic = e.target.checked;
});
ivDialog.addEventListener('click', (e) => {
  const s = ivSession,
    b = e.target.closest('button');
  if (!b || s?.data?.kind !== 'alert') return;
  const saved = s.section.section === 'saved';
  if (b.id === (saved ? 'aiSaved' : 'aiOpen')) {
    if (!s.ai) return aiStart(s);
    aiShow(s, el('aiPanel').hidden);
  } else if (!saved && b.id === 'aiRefresh') {
    aiRefresh(s);
  } else if (!saved && b.dataset.watch) {
    aiWatchAction(s, b.dataset.watch);
  } else if (b.id === 'aiAction') {
    if (s.ai.status !== 'running') return aiStart(s);
    aiRelease(s);
    aiRender(s);
  } else if (b.dataset.aiFind) {
    const i = +b.dataset.aiFind;
    ivView(s, i);
    el('ivFindings')
      .querySelector('[data-item="' + i + '"]')
      .focus();
  }
});

// Refresh replaces the revision, including all link indices and model text.
// Re-enter by finding kind, never by position in the previous report.
function aiChanges(a, b) {
  const changed = [];
  for (const [key, label] of [
    ['before', 'Prior minute'],
    ['during', 'Flagged minute'],
    ['after', 'Following minute'],
  ]) {
    const x = a[key],
      y = b[key];
    if (x.coverage !== y.coverage)
      changed.push(label + ' detail ' + caseCoverage(x) + '% → ' + caseCoverage(y) + '%');
    else if (x.rx !== y.rx || x.tx !== y.tx) changed.push(label + ' traffic changed');
  }
  if (a.assessment.level !== b.assessment.level) changed.push('Priority changed');
  if (a.related.map((r) => r.id).join() !== b.related.map((r) => r.id).join())
    changed.push('Nearby alerts changed');
  return changed.join(' · ') || 'Same traffic totals, coverage, priority and nearby alerts';
}

async function aiRefresh(s) {
  const old = s.data,
    run = s.ai,
    n = old.note;
  s.watch = null;
  el('aiWatch').hidden = true;
  el('aiAction').disabled = el('aiRefresh').disabled = true;
  el('ivNote').textContent = 'Refreshing evidence…';
  try {
    const d = await request('eventDetail', { note: n.id, app: n.app, time: n.t });
    if (s !== ivSession || s.ai !== run) return;
    if (
      !caseSame(n, d?.note) ||
      d.kind !== 'alert' ||
      d.schema !== old.schema ||
      typeof d.revision !== 'string' ||
      d.revision.length !== 32 ||
      d.revision === old.revision ||
      d.note.kind !== n.kind ||
      d.anchor?.note !== n.id ||
      d.anchor.app !== n.app ||
      d.anchor.t !== n.t ||
      !Number.isInteger(d.asOf) ||
      d.asOf < old.asOf ||
      !d.findings?.length
    )
      throw Error('The refreshed evidence did not match this alert.');
    const state = held || S;
    const floor = ivOldest(d, state.retention);
    if (state.now - state.retention > floor) return ivClose();
    ivCheckSaved(d);
    const original = old.findings[s.items.indexOf(s.section)];
    const initial = d.findings.find(
      (f) =>
        f.kind === original?.kind &&
        (f.kind !== 'related' || d.related[f.index]?.id === old.related[original.index]?.id),
    );
    s.oldest = floor;
    s.ai = null;
    ivShow(s, d, s.section.section === 'saved' ? 'saved' : initial || d.findings[0]);
    el('ivNote').textContent = 'Refreshed at ' + ts(d.asOf) + ' · ' + aiChanges(old, d);
    if (caseState?.detail === old && !caseState.pending) {
      caseState.detail = d;
      drawCase(caseState);
    }
  } catch (e) {
    if (s !== ivSession || s.ai !== run) return;
    el('ivNote').textContent = e.message;
    el('aiAction').disabled = el('aiRefresh').disabled = false;
    aiWatchView(s);
  }
}

// The snapshot clock drives one lightweight lookup at a time. Pausing
// discards in-flight replies and skips that interval on resume.
function aiWatchView(s) {
  if (!s.live) return;
  const host = el('aiWatch'),
    w = s.watch;
  host.hidden = false;
  host.classList.toggle('expanded', !!w);
  const button = (op, title) => `<button data-watch="${op}">${title}</button>`;
  if (!w) {
    host.innerHTML = button('preview', 'Watch for a repeat');
    return;
  }
  const text = w.preview
    ? 'Watch this app and rule until one more alert or 30 minutes. Refreshing or closing ends the watch. No AI calls.'
    : w.end || (w.paused ? 'Paused' : 'Watching this app and rule') + ' · Ends at ' + ts(w.until);
  const gap = w.gap ? ' · Coverage gap' : '';
  const controls = w.preview
    ? button('start', 'Start watch') + button('stop', 'Cancel')
    : w.end
      ? button('stop', 'Dismiss')
      : (w.paused ? button('resume', 'Resume') : button('pause', 'Pause')) + button('stop', 'Stop watch');
  host.innerHTML = '<span role="status">' + esc(text + gap) + '</span>' + controls;
}
function aiWatchAction(s, op) {
  const state = held || S;
  const since = Math.max(state.now, s.data.asOf);
  if (op === 'preview') s.watch = { preview: true };
  if (op === 'start') s.watch = { since, until: since + 1800, last: since };
  if (op === 'stop') s.watch = null;
  if (op === 'pause') s.watch = { ...s.watch, paused: true, gap: true };
  if (op === 'resume') s.watch = { since, until: s.watch.until, last: since, gap: true };
  aiWatchView(s);
  if (op === 'start' || op === 'resume') aiWatchTick(s, { ...state, now: since }, true);
  el('aiWatch').querySelector('button').focus({ preventScroll: true });
}
async function aiWatchTick(s, state, force = false) {
  const w = s.watch,
    now = state.now;
  if (w.preview || w.end) return;
  if (now >= w.until || now < w.since) {
    w.end = 'Watch ended · Last checked at ' + ts(w.last);
    w.gap ||= now - w.last > 12 || now < w.since;
    return aiWatchView(s);
  }
  if (w.paused || w.busy || (!force && now - w.last < 6)) return;
  w.busy = true;
  const revision = s.data.revision;
  try {
    const d = await request('investigator', { op: 'watch', revision, since: w.since });
    if (ivSession !== s || s.watch !== w || w.end) return;
    const m = d.match;
    if (
      d.revision !== revision ||
      !Number.isInteger(d.now) ||
      d.now < w.last ||
      (m !== null &&
        (!Number.isInteger(m?.t) || m.t <= w.since || m.t > d.now || m.kind !== s.data.note.kind))
    )
      throw Error('The reply did not match this watch.');
    const delayed = d.now - w.last > 12 || !!state.error;
    if (d.now >= w.until) w.end = 'Watch ended';
    if (m && m.t <= w.until) w.end = 'Another alert at ' + ts(m.t) + ' · See Review';
    w.last = d.now;
    if (w.end || (delayed && !w.gap)) {
      w.gap ||= delayed;
      aiWatchView(s);
    }
  } catch {
    if (ivSession !== s || s.watch !== w || w.end) return;
    w.end = 'Watch interrupted · Start a new watch to continue';
    w.gap = true;
    aiWatchView(s);
  } finally {
    w.busy = false;
  }
}
