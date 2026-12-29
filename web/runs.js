// Commands recorded with "sillage run". The page only reads saved records.
// It never starts a command.
const runActions = new Set(['runSelect', 'runRow', 'runRemove', 'runReload']);
let runList = null,
  runReport = null,
  runID = '',
  runAgainst = '',
  runShown = '',
  runError = '',
  runOpen = new Set(),
  runTicket = 0;
const plural = (n, one, many = one + 's') => N(n) + ' ' + (n === 1 ? one : many);

function dropRunData() {
  runTicket++;
  runList = runReport = null;
  runShown = runError = '';
  runOpen.clear();
}
function resetRuns() {
  dropRunData();
  runID = runAgainst = '';
}

function runLength(seconds) {
  if (seconds < 60) return seconds.toFixed(seconds < 10 ? 1 : 0) + ' s';
  const minutes = Math.floor(seconds / 60);
  return minutes < 60
    ? minutes + ' min ' + Math.round(seconds % 60) + ' s'
    : Math.floor(minutes / 60) + ' h ' + (minutes % 60) + ' min';
}
function runState(run) {
  if (run.status === 'running') return `<span class="rnState live">Running</span>`;
  if (run.status === 'interrupted') return `<span class="rnState warn">Interrupted</span>`;
  return run.exit ? `<span class="rnState warn">Exit ${esc(run.exit)}</span>` : '';
}

async function fetchRuns(force = false) {
  const id = ++runTicket;
  const current = () => id === runTicket && view === 'runs';
  try {
    const data = await request('runs');
    if (!current()) return;
    if (!Array.isArray(data?.runs)) throw Error('Saved runs are unavailable.');
    const before = JSON.stringify(runList);
    runList = data;
    const byID = new Map(data.runs.map((run) => [run.id, run]));
    if (!byID.has(runAgainst)) runAgainst = '';
    if (!byID.has(runID)) {
      runID = data.runs[0]?.id || '';
      runAgainst = '';
      runOpen.clear();
    }
    const now = byID.get(runID);
    // Forget deleted records before waiting for the replacement report.
    if (runReport && (runReport.run.id !== runID || runReport.earlier.some((run) => !byID.has(run.id)))) {
      runReport = null;
      runShown = '';
      drawRuns();
    }
    // Compare with what is on the page. A later poll can replace a slow request.
    const wanted = now && JSON.stringify([now, runAgainst, runAgainst ? byID.get(runAgainst) : runBaseline(runPast(now))]);
    if (now && (force || wanted !== runShown)) {
      const report = await request('run', { run: runID, against: runAgainst });
      if (!current()) return;
      runReport = report;
      runShown = wanted;
    } else if (!runError && before === JSON.stringify(data)) return;
    runError = '';
  } catch (e) {
    if (!current()) return;
    dropRunData();
    runError = e.message;
  }
  drawRuns();
}

// Replace the page without losing the reader's place.
function drawRuns() {
  if (view !== 'runs') return;
  const focus = document.activeElement?.closest?.('.rn button, .rn select');
  const key = focus && [focus.dataset.act, focus.dataset.val, focus.id];
  const places = ['rnItems', 'rnDetail'].map((id) => [id, el(id)?.scrollTop || 0]);
  el('content').innerHTML = runsPage();
  for (const [id, top] of places) if (el(id)) el(id).scrollTop = top;
  if (key)
    Array.from(document.querySelectorAll('.rn button, .rn select'))
      .find((n) => [n.dataset.act, n.dataset.val, n.id].every((v, i) => v === key[i]))
      ?.focus({ preventScroll: true });
}

function runsPage() {
  if (runError)
    return panel(
      unreadable('Runs unavailable', runError, 'triangle-alert') + btn('runReload', 'Try again', 'refresh-cw'),
    );
  if (!runList) return panel('<div class="blank">Reading saved runs…</div>');
  if (!runList.runs.length) return runsEmpty();
  const items = runList.runs.map(
    (run) => `<button class="rvItem rnItem ${run.id === runID ? 'chosen' : ''}" data-act="runSelect"
      data-val="${encode(run.id)}" aria-pressed="${run.id === runID}">
      <span class="rvTop">${runState(run)}<time>${ts(run.started, true, false)}</time></span>
      <strong class="clip" title="${esc(run.name)}">${esc(run.name)}</strong>
      <span class="rnBytes"><span>↓ ${byte(run.totals.rx)}</span><span>↑ ${byte(run.totals.tx)}</span></span></button>`,
  );
  const report = runReport?.run.id === runID ? runReport : null;
  return `<section class="rv rn"><div class="rvSplit">
    <div class="rvList"><div class="rvListItems" id="rnItems" role="group" aria-label="Recorded runs">${items.join('')}</div></div>
    <article id="rnDetail" aria-label="Selected run">${report ? runDetail(report) : '<div class="blank">Reading this run…</div>'}</article>
  </div></section>`;
}

function runsEmpty() {
  const quoted = /\s/.test(runList.command) ? `"${runList.command}"` : runList.command;
  const example = (quoted || 'sillage') + ' run -- npm install';
  return `<section class="rn rnEmpty"><div>${icon('square-terminal')}
    <h2>See what a command connects to</h2>
    <p>Run it once to record its connections. Run it again to see what changed.</p>
    <div class="rnCommand"><code>${esc(example)}</code>${btn('copy', 'Copy', 'copy', 'primary', example)}</div>
    ${windowsHost ? '<p class="rnNote">Use a terminal opened as administrator.</p>' : ''}
  </div></section>`;
}

function runVerdict(d) {
  if (!d.rows.length)
    return d.run.status === 'running' ? ['No connections yet', ''] : ['No connections recorded', ''];
  const programs = d.rows.filter((r) => !r.new && r.newPrograms.length).length;
  if (d.new) return [plural(d.new, 'new destination'), 'hot'];
  if (programs) return [plural(programs, 'known destination') + ' reached by a new program', 'hot'];
  if (d.earlier.length) return ['No new destinations', ''];
  return [runPast(d.run).length ? 'No complete run to compare with' : 'First recorded run', ''];
}
const runPast = (current) => runList.runs.filter((run) => run.key === current.key && run.started < current.started);
const runBaseline = (past) =>
  past.filter((run) => run.status === 'finished' && !run.coverage.lost && !run.coverage.truncated).slice(0, 10);
function runChoices(d) {
  const past = runPast(d.run);
  if (!past.length) return '';
  const count = runBaseline(past).length;
  const all = !count ? 'complete runs' : count === 1 ? 'the earlier run' : 'the last ' + N(count) + ' runs';
  return `<label class="rnAgainst"><span>Compared with</span><select id="runAgainst">
    <option value="">${all}</option>${past
      .slice(0, 50)
      .map(
        (run) =>
          `<option value="${esc(run.id)}" ${run.id === runAgainst ? 'selected' : ''}>${ts(run.started, true)}</option>`,
      )
      .join('')}</select></label>`;
}
// State anything the record could have missed next to the result it affects.
function runGaps(run) {
  const { lost, truncated, unknown, unaddressed, surviving, protocols } = run.coverage;
  return [
    run.status === 'interrupted' && 'Sillage stopped before the command finished.',
    lost && 'Some connection reports were lost.',
    truncated && 'Only part of the connection list was saved.',
    surviving && plural(surviving, 'program') + ' it started kept running. Later connections are not included.',
    unaddressed && plural(unaddressed, 'UDP socket') + ' sent data without a fixed destination.',
    unknown &&
      plural(unknown, 'connection') +
        ' on this computer came from a process that exited before Sillage could tell whether this command started it.',
    !protocols.includes('UDP') && 'UDP traffic, including HTTP/3, is not recorded on Windows.',
  ].filter(Boolean);
}

function runDetail(d) {
  const { run } = d;
  const length = Math.max((run.ended || run.updated) - run.started, 0.001);
  const [verdict, tone] = runVerdict(d);
  const gaps = runGaps(run);
  const shown = d.rows.slice(0, 200);
  return `<header class="rvHeader"><div><div class="rvTitle">${runState(run)}<time>${ts(run.started, true)}</time><time>${runLength(length)}</time></div>
    <h1 class="clip" title="${esc(run.name)}">${esc(run.name)}</h1></div>
    ${btn('runRemove', '', 'trash-2', 'ghost', run.id, 'aria-label="Delete this run" title="Delete this run"')}</header>
  <div class="rnVerdict"><h2 class="${tone}">${esc(verdict)}</h2>${runChoices(d)}</div>
  ${gaps.length ? `<ul class="rnGaps">${gaps.map((text) => `<li>${icon('info')}${esc(text)}</li>`).join('')}</ul>` : ''}
  ${shown.length ? runTable(shown, d, length) : ''}
  ${d.rows.length > shown.length ? `<p class="rnNote">Showing ${N(shown.length)} of ${N(d.rows.length)} destinations.</p>` : ''}
  ${
    d.absent.length
      ? `<div class="rnAbsent"><h3>Usually reached, absent this time</h3>${d.absent
          .slice(0, 50)
          .map(
            (r) =>
              `<div><span>${esc(r.name)}</span><span class="mono">${runPort(r)}</span><span class="mono">${N(r.seen)} of ${N(d.earlier.length)}</span></div>`,
          )
          .join('')}</div>`
      : ''
  }
  ${run.trace ? `<div class="rnTrace"><span>Trace</span><code>${esc(run.trace.trace)}</code>${btn('copy', '', 'copy', 'ghost', run.trace.trace, 'aria-label="Copy trace ID" title="Copy trace ID"')}</div>` : ''}`;
}
const runPort = (r) => esc((r.port || 'high') + '/' + r.proto.toLowerCase());

// One lane per destination on the run's own clock. A short connection keeps a
// visible width, so the mark shows when it happened rather than how long.
function runLane(row, length) {
  const at = (t) => cl((t / length) * 100, 0, 100);
  const marks = row.spans.map(([from, to]) => {
    const x = at(from);
    return `<rect x="${Math.min(x, 99.2).toFixed(2)}" width="${Math.max(at(to ?? length) - x, 0.8).toFixed(2)}" y="0" height="10"/>`;
  });
  return `<svg viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">${marks.join('')}</svg>`;
}
function runHistory(row, earlier) {
  if (!earlier) return '';
  if (row.new) return '<b class="rnNew">New</b>';
  if (row.newPrograms.length) return '<b class="rnNew">New program</b>';
  return `${N(row.seen)} of ${N(earlier)}`;
}
function runTable(list, d, length) {
  const earlier = d.earlier.length;
  const body = list.map((row, i) => {
    const key = [row.scope, row.asn || row.name, row.proto, row.port].join(' ');
    const open = runOpen.has(key);
    const counted = row.unmeasured < row.connections;
    const program = row.programs.length > 2 ? plural(row.programs.length, 'program') : row.programs.join(', ');
    return `<tr class="${open ? 'open' : ''}" data-act="runRow" data-val="${encode(key)}"><th scope="row"><button data-act="runRow" data-val="${encode(key)}" aria-expanded="${open}" aria-controls="rnMore${i}">
        ${icon('chevron-right')}<span><span class="rnName">${esc(row.name)}</span><small>${esc(program)}<span class="rnPort"> · ${runPort(row)}</span></small></span></button></th>
      <td class="mono">${runPort(row)}</td><td class="rnLane">${runLane(row, length)}</td>
      <td class="rnDown">${counted ? byte(row.rx, false, true) : '—'}</td><td class="rnUp">${counted ? byte(row.tx, false, true) : '—'}</td>
      ${earlier ? `<td class="mono">${runHistory(row, earlier)}</td>` : ''}</tr>
      <tr id="rnMore${i}" class="rnMore" ${open ? '' : 'hidden'}><td colspan="${earlier ? 6 : 5}">${runMore(row, earlier)}</td></tr>`;
  });
  return `<div class="rnTable"><table><thead><tr><th scope="col">Destination</th><th scope="col">Port</th>
    <th scope="col" class="rnLane"><span>0 s</span><span>${runLength(length)}</span></th>
    <th scope="col">Received</th><th scope="col">Sent</th>${earlier ? '<th scope="col">Earlier</th>' : ''}</tr></thead>
    <tbody>${body.join('')}</tbody></table></div>`;
}
function runMore(row, earlier) {
  const more = (list) =>
    esc(list.slice(0, 12).join('\n')) + (list.length > 12 ? '\n' + esc(N(list.length - 12) + ' more') : '');
  const usual =
    row.seen && row.usualRx !== null ? `↓ ${byte(row.usualRx)}  ↑ ${byte(row.usualTx)}` : '';
  return `<dl>${[
    ['Started by', more(row.processes)],
    [plural(row.addresses.length, 'address', 'addresses'), more(row.addresses)],
    ['Connections', N(row.connections) + (row.unanswered ? ` · ${N(row.unanswered)} moved no data` : '')],
    row.unmeasured && ['Still open', plural(row.unmeasured, 'connection') + ' without byte counts'],
    earlier && usual && ['Typical', usual],
  ]
    .filter(Boolean)
    .map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`)
    .join('')}</dl>`;
}

async function runAction(a, v) {
  if (a === 'runRow') {
    runOpen = new Set(runOpen.has(v) ? [...runOpen].filter((k) => k !== v) : [...runOpen, v]);
    return drawRuns();
  }
  if (a === 'runSelect') {
    if (v === runID) return;
    runID = v;
    runAgainst = '';
    runOpen = new Set();
    drawRuns();
    el('rnDetail').scrollTop = 0;
  }
  if (a === 'runRemove') {
    const index = runList.runs.findIndex((run) => run.id === v);
    if (!confirm('Delete this run? This cannot be undone.')) return;
    const next = (runList.runs[index + 1] || runList.runs[index - 1])?.id || '';
    await request('removeRun', { run: v });
    if (runID === v) {
      resetRuns();
      runID = next;
      drawRuns();
    }
    if (view !== 'runs') return;
  }
  return fetchRuns(true);
}
document.addEventListener('change', (e) => {
  if (e.target.id !== 'runAgainst') return;
  runAgainst = e.target.value;
  fetchRuns(true);
});
