// The selected group's rates and contributors come from the same report.
// Only the cursor is local. Moving it never issues another history query.
const sgLanes = [
  ['rx', 'Download', 'stDown', 'arrow-down'],
  ['tx', 'Upload', 'stUp', 'arrow-up'],
  ['newConnections', 'New connections', 'stNew', 'plus'],
];
const sgValue = (p, key) =>
  key === 'newConnections' ? p[key] : (key === 'total' ? p.rx + p.tx : p[key]) / p.elapsed;
const sgRate = (n) => (n > 0 && n < 1 ? '<1 B/s' : rate(n));
const sgPeak = (points, key) => points.reduce((a, b) => (sgValue(a, key) > sgValue(b, key) ? a : b));
const sgStep = (step) => (step < 60 ? step + 's' : step < 3600 ? step / 60 + 'm' : step / 3600 + 'h');

function sgMount(graph) {
  graph.innerHTML = `<div class="sgTrace">
    <div class="sgHead">
      <h2 id="sgSite"></h2><span id="sgTime"></span>
      <div class="sgControls">
        <button id="stPeak" data-peak="total" title="Inspect peak combined download and upload rate">${icon('chart-no-axes-combined')}Peak<span id="sgMaximum"></span></button>
        <button id="stLatest" title="Follow the latest sample">Latest</button>
        <button id="sgInvestigate" aria-haspopup="dialog" aria-label="Investigate sample">${icon('scan-search')}<span>Investigate</span></button>
      </div>
    </div>
    <div class="sgBody">
      <div class="sgLabels">${sgLanes
        .map(
          ([key, label, id, ic]) =>
            `<button data-peak="${key}" class="sg-${key}"><span>${icon(ic)}${label}</span><strong id="${id}"></strong></button>`,
        )
        .join('')}</div>
      <div id="stPlot" role="slider" tabindex="0" aria-valuemin="0"
        title="Click to pin the nearest sample. Each track uses its own scale. Stripes mark gaps in sampling.">
        <div id="sgDrawing" aria-hidden="true"></div><div id="sgCursor"></div>
      </div>
      <span id="sgStep"></span><div id="sgAxis" aria-hidden="true"></div>
    </div>
   </div>
   <div class="sgAside">
    <div class="sgHead"><h3 id="sgSide"></h3><button id="sgLast" title="Inspect the last active sample"></button></div>
    <div id="stContributors" tabindex="0" role="group"></div>
   </div>`;
}

// An individual reading belongs to its poll time. Wider bins cover the
// intersection with the displayed window, including a partial first bin.
function sgModel(d, prior) {
  const { points, step } = d.timeline;
  const span = Math.max(1, d.end - d.start);
  const x = (t) => cl((t - d.start) / span, 0, 1);
  const at = (p) => (step === 3 ? x(p.t) : (x(p.t) + x(p.t + step)) / 2);
  const peaks = Object.fromEntries([...sgLanes.map((l) => l[0]), 'total'].map((k) => [k, sgPeak(points, k)]));
  const pin =
    prior?.key === d.selected.key && prior.step === step ? points.find((p) => p.t === prior.pin?.t) : null;
  return {
    key: d.selected.key,
    points,
    step,
    start: d.start,
    end: d.end,
    span,
    x,
    at,
    peaks,
    pin,
    metric: pin ? prior.metric : null,
    sharedOnly: !d.selected.traffic && !!d.selected.sharedConnections,
    side: d.group === 'source' ? 'Destinations' : 'Sources',
  };
}

function sgStamp(g, p) {
  const start = Math.max(p.t, g.start);
  const day = g.span >= 86400;
  const label = ts(start, day, g.step < 60);
  if (g.step === 3) return label;
  return label + '–' + ts(Math.min(g.end, p.t + g.step - 1), false, g.step < 60);
}

// Split paths at gaps in coverage. Stripes also distinguish missing polls
// from periods with no new connections in the bar chart.
function sgDrawing(g) {
  const { points, span, step } = g;
  const px = (p) => +(g.at(p) * 1000).toFixed(2);
  const groups = [];
  let last;
  for (const p of points) {
    if (!last || p.t - last.t > (step === 3 ? Math.max(4, p.elapsed + 1) : step)) groups.push([]);
    groups.at(-1).push(p);
    last = p;
  }
  const width = cl((660 * step) / span, 1.5, 13);
  let svg = '';
  for (const [i, [key]] of sgLanes.entries()) {
    const base = 40 * i + 39;
    const max = Math.max(1, sgValue(g.peaks[key], key));
    const height = (p) => +((sgValue(p, key) / max) * 34).toFixed(2);
    svg += `<g class="sg-${key}">`;
    if (key === 'newConnections') {
      for (const p of points)
        if (p.newConnections) {
          const h = Math.max(1, height(p));
          svg += `<rect x="${cl(px(p) - width / 2, 0, 1000 - width)}" y="${base - h}" height="${h}" width="${width}"/>`;
        }
    } else {
      for (const group of groups) {
        const line = group.map((p) => px(p) + ',' + (base - height(p)).toFixed(2)).join(' ');
        svg += `<polygon points="${px(group[0])},${base} ${line} ${px(group.at(-1))},${base}"/>
          <polyline vector-effect="non-scaling-stroke" points="${line}"/>`;
        if (group.length === 1)
          svg += `<path vector-effect="non-scaling-stroke" d="M${px(group[0])} ${base}v-${Math.max(1, height(group[0]))}"/>`;
      }
    }
    svg += '</g>';
  }
  const gaps = [];
  let previous = g.start;
  for (const group of groups) {
    const t = group[0].t;
    const from = step === 3 ? t - group[0].elapsed : t;
    if (from - previous > 1) gaps.push([previous, from]);
    previous = group.at(-1).t + (step === 3 ? 0 : step);
  }
  if (g.end - previous > (step === 3 ? 4 : 0)) gaps.push([previous, g.end]);
  const stripes = gaps
    .map(([a, b]) => `<i style="left:${g.x(a) * 100}%;right:${(1 - g.x(b)) * 100}%"></i>`)
    .join('');
  return stripes + `<svg viewBox="0 0 1000 120" preserveAspectRatio="none">${svg}</svg>`;
}

function sgScales(g) {
  const { span, step } = g;
  el('sgDrawing').innerHTML = sgDrawing(g);
  el('sgAxis').innerHTML = [0, 1, 2, 3, 4]
    .map((i) => {
      const t = Math.round(g.start + (span * i) / 4);
      return `<span style="left:${25 * i}%">${ts(t, span >= 86400, span < 3600)}</span>`;
    })
    .join('');
  for (const [key, label] of sgLanes) {
    const p = g.peaks[key],
      value = sgValue(p, key);
    const b = el('stGraph').querySelector(`[data-peak="${key}"]`);
    b.disabled = !value;
    const peak = key === 'newConnections' ? N(value) : sgRate(value);
    b.title = `Inspect peak ${label.toLowerCase()} · ${peak} · ${sgStamp(g, p)}`;
    b.setAttribute('aria-label', b.title);
  }
  const max = sgValue(g.peaks.total, 'total');
  el('stPeak').disabled = !max;
  el('sgMaximum').textContent = g.sharedOnly ? '—' : sgRate(max);
  el('sgStep').textContent = step === 3 ? 'Per poll' : sgStep(step) + ' intervals';
  el('sgStep').title =
    'Rates use measured seconds. Each track has its own scale. New connections count sessions first seen in that sample.';
}

function sgContributors(g, point, follow) {
  // When the current sample is quiet, keep the last burst legible. Label it
  // separately so its hosts and rates cannot be mistaken for current ones.
  const p = follow && !(point.rx + point.tx) ? g.points.findLast((a) => a.rx + a.tx) || point : point;
  const last = el('sgLast');
  last.hidden = p === point;
  if (!last.hidden) {
    last.textContent = 'Last active · ' + ts(Math.max(g.start, p.t), g.span >= 86400, g.step < 60);
    last.title = 'Inspect the last active sample · ' + sgStamp(g, p);
    last.dataset.time = p.t;
  }
  const panel = el('stContributors');
  panel.setAttribute('aria-label', g.side + ' · ' + sgStamp(g, p));
  const rows = [...p.peers];
  if (g.pin && g.metric && g.metric !== 'total') rows.sort((a, b) => b[g.metric] - a[g.metric]);
  for (const [field, name] of [
    ['other', 'Other'],
    ['unresolved', 'Unresolved'],
  ]) {
    const entry = p[field];
    if (entry && (entry.rx || entry.tx || entry.newConnections)) rows.push({ ...entry, name });
  }
  const label = `<div class="sgEntry sgKeys"><span>Estimated</span><span>↓ Down</span><span>↑ Up</span><span>New</span></div>`;
  const empty = g.sharedOnly
    ? 'Only shared activity. No rates can be assigned to this selection.'
    : 'No traffic attributed to this sample.';
  const html = rows.length
    ? label +
      rows
        .map((r) => {
          const title = `${r.name} · ${byte(r.rx)} received · ${byte(r.tx)} sent · ${N(r.newConnections)} new`;
          return `<div class="sgEntry" title="${esc(title)}"><span>${esc(r.name)}</span><span>${esc(sgRate(r.rx / p.elapsed))}</span><span>${esc(sgRate(r.tx / p.elapsed))}</span><span>${N(r.newConnections)}</span></div>`;
        })
        .join('')
    : `<p>${empty}</p>`;
  if (g.detail !== html) {
    panel.innerHTML = html;
    if (panel.dataset.time !== String(p.t)) panel.scrollTop = 0;
    g.detail = html;
  }
  panel.dataset.time = p.t;
}

function sgRead(g, preview) {
  const graph = el('stGraph');
  const p = g.pin || preview || g.points.at(-1);
  const follow = !g.pin && !preview;
  const stamp = sgStamp(g, p);
  graph.dataset.time = p.t;
  graph.dataset.pinned = !!g.pin;
  el('sgInvestigate').title =
    'Investigate ' + (g.pin ? 'pinned' : 'latest') + ' sample · ' + sgStamp(g, g.pin || g.points.at(-1));
  el('stLatest').setAttribute('aria-pressed', follow);
  el('stPeak').setAttribute('aria-pressed', g.pin === g.peaks.total);
  const stale = follow && g.end - p.t > Math.max(7, g.step * 2);
  el('sgTime').textContent = (g.pin ? 'Pinned · ' : stale ? 'Last sample · ' : '') + stamp;
  el('sgTime').title = `${stLocal(Math.max(g.start, p.t))} · ${p.elapsed.toFixed(2)} seconds measured`;
  for (const [key, , id] of sgLanes)
    el(id).textContent = g.sharedOnly ? '—' : key === 'newConnections' ? N(p[key]) : sgRate(sgValue(p, key));
  const plot = el('stPlot');
  plot.style.setProperty('--cursor', 100 * g.at(p) + '%');
  plot.setAttribute('aria-valuenow', g.points.indexOf(p));
  plot.setAttribute(
    'aria-valuetext',
    `${stamp}, download ${el('stDown').textContent}, upload ${el('stUp').textContent}, ${N(p.newConnections)} new connections`,
  );
  sgContributors(g, p, follow);
}

function sgRender(st) {
  const graph = el('stGraph'),
    d = st.data;
  graph.hidden = !d.selected || !d.timeline?.points.length;
  graph.closest('.stView').classList.toggle('sgOpen', !graph.hidden);
  if (graph.hidden) {
    graph.replaceChildren();
    st.graph = null;
    return;
  }
  if (!graph.firstElementChild) sgMount(graph);
  el('sgInvestigate').hidden = !d.revision;
  el('sgInvestigate').disabled = false;
  const g = sgModel(d, st.graph);
  st.graph = g;
  el('sgSite').textContent = el('sgSite').title = d.selected.name;
  el('sgSide').textContent = g.side;
  el('stPlot').setAttribute(
    'aria-label',
    d.selected.name + '. Use arrow keys to select a sample, End for the latest.',
  );
  el('stPlot').setAttribute('aria-valuemax', g.points.length - 1);
  sgScales(g);
  sgRead(g);
}

function sgPoint(g, x) {
  const rect = el('stPlot').getBoundingClientRect();
  const f = cl((x - rect.left) / rect.width, 0, 1);
  return g.points.reduce((a, b) => (Math.abs(g.at(a) - f) < Math.abs(g.at(b) - f) ? a : b));
}

transportDialog.addEventListener('pointermove', (e) => {
  const g = transportState?.traffic?.graph;
  if (!g || g.pin || !e.target.closest('#stPlot')) return;
  const p = sgPoint(g, e.clientX);
  if (el('stGraph').dataset.time !== String(p.t)) sgRead(g, p);
});
transportDialog.addEventListener(
  'pointerleave',
  (e) => {
    if (e.target.id !== 'stPlot') return;
    const g = transportState?.traffic?.graph;
    if (g && !g.pin && el('stPlot')) sgRead(g);
  },
  true,
);

transportDialog.addEventListener('click', (e) => {
  const g = transportState?.traffic?.graph;
  if (!g || !e.target.closest('#stGraph')) return;
  const b = e.target.closest('button');
  if (b?.dataset.peak) g.pin = g.peaks[b.dataset.peak];
  else if (b?.id === 'sgInvestigate') {
    if (transportState.timer || el('trBody').getAttribute('aria-busy') === 'true') return;
    g.pin ??= g.points.at(-1);
    sgRead(g);
    ivSpike(transportState, g.pin.t, b);
    return;
  } else if (b?.id === 'stLatest') g.pin = null;
  else if (b?.id === 'sgLast') g.pin = g.points.find((p) => p.t === +b.dataset.time);
  else if (e.target.closest('#stPlot')) g.pin = sgPoint(g, e.clientX);
  else return;
  g.metric = b?.dataset.peak;
  sgRead(g);
});
transportDialog.addEventListener('keydown', (e) => {
  if (e.target.id !== 'stPlot') return;
  const g = transportState.traffic.graph;
  const i = g.pin ? g.points.indexOf(g.pin) : g.points.length - 1;
  const delta = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: 1, ArrowDown: -1, PageUp: 10, PageDown: -10 }[e.key];
  if (Number.isInteger(delta)) g.pin = g.points[cl(i + delta, 0, g.points.length - 1)];
  else if (e.key === 'Home') g.pin = g.points[0];
  else if (e.key === 'End') g.pin = null;
  else if (e.key === 'Enter' || e.key === ' ')
    g.pin = g.pin ? null : g.points.find((p) => p.t === +el('stGraph').dataset.time);
  else return;
  e.preventDefault();
  g.metric = null;
  sgRead(g);
});
