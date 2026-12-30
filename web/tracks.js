// Keep the unsaved tail out of snapshots, exports and investigations. A late
// snapshot may cover only part of it, even within the same time bucket.
let liveGraph = null, graphReading = false, graphQueued = false;
function graphTail() {
  if (!liveGraph || !S?.live || !S.sample || liveGraph.epoch !== S.epoch) return [];
  if (liveGraph.points.at(-1)?.t > Date.now() / 1000 + 1) return [];
  const saved = Math.floor(S.sample.ts);
  return liveGraph.points.filter((p) => p.t > saved);
}
function graphStatus() {
  if (frozen || !inDesk()) return false;
  const point = graphTail().at(-1);
  if (!point) return false;
  const status = el('status');
  const age = Date.now() / 1000 - point.t;
  status.textContent = !solo && age >= -1 && age <= 12 ? 'Graph only' : 'Delayed';
  status.className = 'paused';
  status.title = (solo ? '' : 'Graph through ' + ts(point.t) + '. ') + 'Details through ' + ts(S.sample.ts) + '.';
  return true;
}
function graphReady() {
  return S?.live && S.sample && Number.isInteger(S.epoch) && inDesk() && !solo && !mutating &&
    !lateTransition && !holdingView() && (document.hidden || !el('values')?.classList.contains('scrub'));
}
async function refreshGraph(allowFollowUp = true) {
  if (!graphReady()) return;
  if (graphReading) {
    // Keep one wake-up if the next timer fires while a point is on its way.
    if (document.hidden) graphQueued = true;
    return;
  }
  if (liveGraph && !graphTail().length) {
    // A clock correction can land between the saved and live readings.
    liveGraph = null;
    sidebar();
    mountTape();
    drawTracks();
  }
  graphReading = true;
  const epoch = S.epoch, hidden = document.hidden;
  let followUp = false;
  try {
    const after = graphTail().at(-1)?.t ?? Math.floor(S.sample.ts);
    const graph = await request('liveGraph', hidden ? { epoch, after } : {});
    if (!graphReady() || graph.epoch !== epoch || S.epoch !== epoch) return;
    const last = graph.points.at(-1)?.t;
    if (last <= Date.now() / 1000 + 1 && last > after) {
      // The native timer can consistently trail collection by almost a poll.
      // Wait for the next point even if the full snapshot drew this one first.
      followUp = hidden && allowFollowUp;
      if (last > (graphTail().at(-1)?.t ?? Math.floor(S.sample.ts))) {
        liveGraph = graph;
        drawTracks();
      }
    }
    graphStatus();
  } catch {
    // The full request reports engine failures. A stopped graph ages out too.
    graphStatus();
  } finally {
    graphReading = false;
    // Only another native tick can renew the wait after the window closes.
    const queued = graphQueued;
    graphQueued = false;
    if ((queued || followUp) && document.hidden && S?.epoch === epoch) refreshGraph(queued);
  }
}
function graphBuckets(tail, step) {
  const start = tail.at(-1).t - S.span;
  const points = S.series.filter((p) => p.t + step > start);
  function rates(p, last) {
    // Keep the engine's single reading when adding or trimming a bucket.
    // Combine raw counters before rounding a multi-poll average.
    if (p.polls === 1) {
      p.down = last.down;
      p.up = last.up;
    } else {
      p.down = p.coverage ? Math.round(p.rx / p.coverage) : null;
      p.up = p.coverage ? Math.round(p.tx / p.coverage) : null;
    }
    p.cpu = p.cpuTotal == null ? null : Math.round(10 * p.cpuTotal / p.polls) / 10;
    p.peers = p.peerTotal == null ? null : Math.round(p.peerTotal / p.polls);
    return p;
  }
  // The first bucket can straddle the cutoff. Do not change the saved
  // series or show a stale peak if a long stall exhausted the edge polls.
  const left = points[0];
  if (left && (left.at ?? left.t) < start) {
    points.shift();
    if (left.edge?.at(-1)?.t >= start) {
      const p = { ...left };
      for (const old of left.edge) {
        if (old.t >= start) break;
        p.polls--;
        // Subtracting fractional seconds can leave a residue even when
        // every measured poll has expired. A gap must still read as a gap.
        if (old.coverage) p.coverage = --p.measured ? p.coverage - old.coverage : 0;
        if (old.detailedCoverage) p.detailedCoverage = --p.detailed ? p.detailedCoverage - old.detailedCoverage : 0;
        p.rx -= old.rx;
        p.tx -= old.tx;
        p.cpuTotal -= old.cpu;
        p.peerTotal -= old.peers;
      }
      points.unshift(rates(p, left.edge.at(-1)));
    }
  }
  for (const p of tail) {
    if (p.t < start) continue;
    const t = Math.floor(p.t / step) * step;
    const prev = points.at(-1)?.t === t ? points.pop() : null;
    const total = (key, field) => p[key] == null || (prev && prev[key] == null)
      ? null : (prev?.[field] ?? 0) + p[key];
    points.push(rates({ t, polls: (prev?.polls || 0) + 1,
      coverage: (prev?.coverage || 0) + p.coverage,
      rx: (prev?.rx || 0) + p.rx, tx: (prev?.tx || 0) + p.tx,
      cpuTotal: total('cpu', 'cpuTotal'), peerTotal: total('peers', 'peerTotal') }, p));
  }
  return points;
}
function activePoints() {
  if (!solo) return S.series;
  const app = S.apps.find((a) => a.app === solo);
  const times = S.sample?.health?.clock || S.series.slice(-30).map((p) => p.t);
  return (
    app?.spark
      ?.map((v, i) => ({
        ...v,
        t: times[i],
        detailedCoverage: S.sample?.health?.rateValidity?.[i] === false ? 0 : 1,
      }))
      .filter((p) => p.t) || []
  );
}
function inspectTrack(k) {
  const list = activePoints().filter((p) => metricAvailable(p, k, !!solo));
  if (!list.length) return toast('No recorded activity for this track.');
  const p = list.reduce((a, b) => (a[k] > b[k] ? a : b));
  launchExplore({ ...boundsForPoint(p.t, solo ? 3 : Math.max(3, S.span / 120)), app: solo });
}
const trackVal = (k, v) =>
  v == null ? '—' : k === 'cpu' ? pct(v) : k === 'peers' ? N(v) : byte(v, true, true);
function mountTape() {
  graphStatus();
  const t = el('tape');
  const ranges = segments(
    'span',
    Object.fromEntries(Object.entries(rangeLabels).filter(([k]) => k <= S.retention)),
    S.span,
  );
  const data = solo
    ? `<div class="row soloName">${btn('solo', solo, 'x', 'highlight', solo)}<small>Recent samples</small></div>`
    : `<span>Physical traffic</span>${monitorReview()}`;
  const tracks = solo ? ['down', 'up'] : layout.tracks;
  const values = solo ? S.apps.find((a) => a.app === solo) : { ...S.sample, cpu: S.sample.system.cpu };
  t.innerHTML = `<div class="trackTools">${data}<div class="row">${solo ? '' : ranges}${glyph('arrange', 'sliders-horizontal', 'Configure tracks and layout')}</div></div><div id="chart" tabindex="0" aria-label="Synchronized timeline. Use arrows to read values, Shift to select, Enter to investigate."><div id="trackLabels">${tracks.map((k) => trackLabel(k, activePoints())).join('')}</div><div id="sharedPlot"></div><div id="values">${tracks.map((k) => `<strong>${trackVal(k, ((k === 'up' || k === 'down') && !sourceAvailable(solo ? 'rates' : 'physical')) || (k === 'peers' && !sourceAvailable('network')) ? null : values?.[k])}</strong>`).join('')}</div></div>`;
}
function drawTracks() {
  const host = el('sharedPlot');
  if (!host || !inDesk() || !S?.sample) return;
  const step = solo ? 3 : Math.max(3, Math.floor(S.span / 120)),
    tail = solo ? [] : graphTail(),
    pts = tail.length ? graphBuckets(tail, step) : activePoints(),
    keys = solo ? ['down', 'up'] : layout.tracks;
  if (tail.length) {
    const values = tail.at(-1);
    el('values').innerHTML = keys.map((k) => `<strong>${trackVal(k, values[k])}</strong>`).join('');
    el('values').classList.remove('scrub');
    // The newest rate can exceed every peak the user can investigate.
    for (const label of el('trackLabels').querySelectorAll('button:enabled small'))
      label.textContent = 'Saved peak';
  }
  const w = host.clientWidth,
    h = host.clientHeight;
  if (!pts.length || w < 60) {
    host.innerHTML = '<div class="blank">Waiting for transfer samples</div>';
    return;
  }
  const t0 = pts[0].t,
    t1 = pts.at(-1).t,
    first = Math.min(t0, t1 - 15);
  const mesh = projection === 'mesh',
    offset = mesh ? Math.min(w * 0.052, 60) : 0,
    x0 = 5,
    x1 = w - offset - 6,
    rh = (h - 26) / keys.length;
  const x = (t) => x0 + cl((t - first) / (t1 - first), 0, 1) * (x1 - x0),
    at = (xx) => Math.round(first + cl((xx - x0) / (x1 - x0), 0, 1) * (t1 - first));
  let g = `<svg role="img" aria-label="Synchronized activity history through ${ts(t1)}" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}">`;
  let scales = [];
  const axis = h - 25;
  const days = t1 - t0 >= 86400;
  const count = Math.max(2, Math.min(13, Math.floor((x1 - x0) / (days ? 132 : 108)) + 1));
  for (let i = 0; i < count; i++) {
    const xx = x0 + ((x1 - x0) * i) / (count - 1),
      t = at(xx);
    const label = days && x1 - x0 < 170
      ? new Date(t * 1000).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })
      : timeLabel(t, t1 - t0);
    if (i < count - 1) {
      const stride = (x1 - x0) / (count - 1) / 10;
      for (let j = 1; j < 10; j++)
        g += `<path d="M${xx + j * stride} ${axis}v${j === 5 ? 5 : 2.5}" stroke="var(--cal)" />`;
    }
    if (i > 0 && i < count - 1)
      g += `<path d="M${xx} 1V${axis - 6}" stroke="var(--grid)" stroke-dasharray="2 5"/>`;
    g += `<path d="M${xx} ${axis - 2}v5" stroke="var(--stroke)"/><text x="${xx}" y="${h - 5}" text-anchor="${i === 0 ? 'start' : i === count - 1 ? 'end' : 'middle'}">${label}</text>`;
  }
  for (const [i, k] of keys.entries()) {
    const parts = sampleSegments(pts, step, (p) => metricAvailable(p, k, !!solo));
    const floor = (i + 1) * rh - 4,
      depth = mesh ? rh * 0.23 : 0,
      scale = k === 'cpu' ? 100 : Math.max(1, ...pts.map((p) => p[k] || 0));
    const y = (n) => floor - ((n || 0) / scale) * (rh - depth - 12);
    scales.push(y);
    if (rh >= 52) {
      for (let j = 1; j <= 4; j++) {
        const yy = y((scale * j) / 4);
        g += `<path d="M${x0 - 4} ${yy}h${j % 2 ? 3 : 6}" stroke="var(--stroke)"/>`;
      }
    }
    g += `<path d="M${x0} ${floor}H${x1}" stroke="var(--line)"/>`;
    for (const group of parts) {
      const xx = group.map((p) => x(p.t)),
        yy = group.map((p) => y(p[k]));
      if (mesh) g += wire(xx, yy, offset, depth, Math.max(6, Math.min(15, Math.round(rh / 6))));
      g += `<path class="edge" d="${curve(xx, yy)}" fill="none" stroke="var(--accent)" stroke-width="1.55" stroke-linecap="round" stroke-linejoin="round"/>`;
      if (group.length === 1 || group.at(-1) === pts.at(-1))
        g += `<circle cx="${xx.at(-1)}" cy="${yy.at(-1)}" r="2.8" fill="var(--accent)"/>`;
    }
  }
  const alerts = S.signals.filter((n) => (!solo || n.app === solo) && n.t >= first && n.t <= t1);
  for (const n of alerts)
    g += `<circle cx="${x(n.t)}" cy="${axis - 5}" r="2.8" stroke="var(--accent)" fill="var(--bg)"/>`;
  host.innerHTML =
    g + '</svg><div class="brush" hidden></div><div id="hair" hidden></div><span id="stamp" hidden></span>';
  const vals = el('values'),
    orig = vals.innerHTML,
    hair = el('hair'),
    stamp = el('stamp'),
    range = host.querySelector('.brush'),
    base = el('chart');
  let anchor = null,
    ix = pts.length - 1;
  const position = (e) => cl(e.clientX - host.getBoundingClientRect().left, x0, x1);
  function inspectAt(n, left = null) {
    const p = pts[n],
      xx = x(p.t);
    ix = n;
    const hit = alerts.find((a) => Math.abs(x(a.t) - xx) < 6);
    vals.innerHTML = keys
      .map((k) => `<strong>${trackVal(k, metricAvailable(p, k, !!solo) ? p[k] : null)}</strong>`)
      .join('');
    vals.classList.add('scrub');
    hair.hidden = false;
    hair.style.left = xx + 'px';
    hair.innerHTML = keys
      .map((k, i) => (metricAvailable(p, k, !!solo) ? `<i style="top:${scales[i](p[k])}px"></i>` : ''))
      .join('');
    range.hidden = left == null;
    if (left != null) {
      range.style.left = Math.min(left, xx) + 'px';
      range.style.width = Math.abs(left - xx) + 'px';
    }
    stamp.hidden = false;
    stamp.textContent =
      left != null
        ? ts(at(Math.min(left, xx))) + ' – ' + ts(at(Math.max(left, xx)))
        : ts(p.t, t1 - t0 >= 86400) + (hit ? '   ' + hit.app + ' · ' + hit.title : '');
    stamp.style.left = cl(xx - stamp.offsetWidth / 2, 0, w - stamp.offsetWidth) + 'px';
  }
  function leave() {
    vals.classList.remove('scrub');
    vals.innerHTML = orig;
    stamp.hidden = hair.hidden = range.hidden = true;
    anchor = null;
    studioScrub = brushing = false;
  }
  function zoom(r) {
    const l = anchor ?? r;
    const note = alerts.find((n) => Math.abs(x(n.t) - r) < 5);
    const selection =
      Math.abs(l - r) < 5
        ? boundsForPoint(at(r), step)
        : { start: at(Math.min(r, l)), end: at(Math.max(r, l)) };
    leave();
    if (note && Math.abs(l - r) < 5) detachedCase(note);
    else if (tail.length && at(Math.max(l, r)) >= Math.floor(tail[0].t / step) * step)
      toast('Wait for history to catch up before investigating this interval.');
    else launchExplore({ ...selection, app: solo });
  }
  host.onpointerdown = (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    anchor = position(e);
    brushing = true;
    host.setPointerCapture(e.pointerId);
  };
  host.onpointermove = (e) => {
    const xx = position(e);
    const n = pts.reduce((a, b, i) => (Math.abs(x(pts[a].t) - xx) < Math.abs(x(b.t) - xx) ? a : i), 0);
    if (
      anchor == null &&
      Math.abs(x(pts[n].t) - xx) > Math.max(10, (1.15 * step * (x1 - x0)) / (t1 - first))
    ) {
      leave();
      return;
    }
    inspectAt(n, anchor);
  };
  host.onpointerup = (e) => {
    if (anchor != null) zoom(position(e));
  };
  host.onpointercancel = leave;
  host.onpointerleave = () => {
    if (anchor == null && !studioScrub) leave();
  };
  base.onblur = leave;
  base.onkeydown = (e) => {
    if (e.target !== base || !['ArrowLeft', 'ArrowRight', 'Escape', 'Enter', 'Home', 'End'].includes(e.key))
      return;
    e.preventDefault();
    if (e.key === 'Escape') return leave();
    if (e.key === 'Enter') return zoom(x(pts[ix].t));
    studioScrub = true;
    if (e.shiftKey) anchor ??= x(pts[ix].t);
    else anchor = null;
    ix =
      e.key === 'Home'
        ? 0
        : e.key === 'End'
          ? pts.length - 1
          : cl(ix + (e.key === 'ArrowLeft' ? -1 : 1), 0, pts.length - 1);
    inspectAt(ix, anchor);
  };
}
