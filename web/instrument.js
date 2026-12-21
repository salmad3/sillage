// The leading edge is a monotone cubic interpolant through the actual bins.
// Behind it are centered, progressively wider weighted averages of the same series.
let direction = 'down',
  projection = 'mesh',
  studioScrub = false;
const colors = { down: 'var(--accent)', up: 'var(--ink2)' };
const rnd = (n) => Math.round(n * 10) / 10;
function curve(xs, ys) {
  if (!xs.length) return '';
  const s = xs.slice(1).map((x, i) => (ys[i + 1] - ys[i]) / (x - xs[i] || 1));
  const d = xs.map((_, i) =>
    i === 0
      ? s[0]
      : i === xs.length - 1
        ? s[i - 1]
        : s[i - 1] * s[i] <= 0
          ? 0
          : (2 * s[i - 1] * s[i]) / (s[i - 1] + s[i]),
  );
  let path = 'M' + rnd(xs[0]) + ' ' + rnd(ys[0]);
  for (let i = 1; i < xs.length; i++) {
    const gap = (xs[i] - xs[i - 1]) / 3;
    path +=
      'C' +
      [xs[i - 1] + gap, ys[i - 1] + d[i - 1] * gap, xs[i] - gap, ys[i] - d[i] * gap, xs[i], ys[i]]
        .map(rnd)
        .join(' ');
  }
  return path;
}
function smoothData(vals, amount) {
  if (!amount) return vals;
  const radius = Math.ceil(2.6 * amount);
  return vals.map((v, i) => {
    let sum = 0,
      wt = 0;
    for (let j = Math.max(i - radius, 0); j <= Math.min(i + radius, vals.length - 1); j++) {
      const w = Math.exp(-0.5 * ((j - i) / amount) ** 2);
      sum += w * vals[j];
      wt += w;
    }
    return sum / wt;
  });
}
function wire(xs, ys, dx, dy, n = 14) {
  if (ys.length < 3) return '';
  const lines = [],
    cross = xs.map(() => []);
  for (let z = 0; z <= n; z++) {
    const a = z / n,
      v = smoothData(ys, a * 4.5);
    const xx = xs.map((x) => x + dx * a),
      yy = v.map((y) => y - dy * a);
    for (let j = 0; j < xs.length; j++) cross[j].push(rnd(xx[j]) + ' ' + rnd(yy[j]));
    if (z) lines.push(`<path d="${curve(xx, yy)}" opacity="${(0.58 - 0.39 * a).toFixed(2)}"/>`);
  }
  return `<g fill="none" stroke="var(--ink2)" stroke-width=".74">${lines.join('')}<path d="${cross
    .filter((p, i) => i % Math.ceil(xs.length / 64) === 0)
    .map((l) => 'M' + l.join('L'))
    .join('')}" opacity=".20" stroke-width=".62"/></g>`;
}
function spark(list = [], w = 135, h = 26) {
  if (!list?.length) return '<span class="hint">—</span>';
  const pk = Math.max(1, ...list.flatMap((p) => [p.down, p.up]));
  const xs = list.map((_, i) => 3 + (w - 7) * (1 - (list.length - 1 - i) / Math.max(list.length - 1, 1)));
  let path = `<path d="M2 ${h - 4}H${w - 3}" stroke="var(--line)"/>`;
  for (const k of ['up', 'down']) {
    if (!list.some((p) => p[k])) continue;
    const validity = S?.sample?.health?.rateValidity || [];
    const points = list.map((v, i) => ({ ...v, t: i }));
    const groups = sampleSegments(points, 1, (p) => validity[p.t] !== false);
    for (const group of groups) {
      const ys = group.map((p) => h - 4 - ((h - 8) * p[k]) / pk),
        end = ys.at(-1);
      const gx = group.map((p) => xs[p.t]);
      if (group.length > 1)
        path += `<path d="${curve(gx, ys)}" stroke="${k === 'up' ? 'var(--hint)' : 'var(--ink2)'}" opacity="${k === 'up' ? '.66' : '1'}" stroke-width="1.1" vector-effect="non-scaling-stroke" fill="none"/>`;
      if (group.length === 1 || group.at(-1) === points.at(-1))
        path += `<circle cx="${gx.at(-1)}" cy="${end}" r="2" stroke="${k === 'up' ? 'var(--hint)' : 'var(--accent)'}" fill="${k === 'up' ? 'var(--bg)' : 'var(--accent)'}"/>`;
    }
  }
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-label="Recent socket traffic. Each row uses its own scale.">${path}</svg>`;
}
function chart() {
  if (inDesk()) return drawTracks();
  const host = el('chart');
  if (!host || !S) return;
  const investigation = view === 'explore',
    src = investigation ? report : S,
    pts = src?.series || [],
    w = host.clientWidth,
    h = host.clientHeight;
  if (!pts.length || w < 80) {
    host.innerHTML = '<div class="blank">No readings in this interval</div>';
    return;
  }
  const mode = investigation ? 'traffic' : metric,
    active = mode === 'traffic' ? (investigation ? 'down' : direction) : mode;
  const mesh = !investigation && projection === 'mesh';
  const keys = mode !== 'traffic' ? [mode] : mesh ? [active] : [active === 'up' ? 'down' : 'up', active];
  const start = investigation ? src.start : pts[0].t,
    end = investigation ? src.end : pts.at(-1).t;
  const step = Math.max(3, investigation ? Math.ceil((end - start + 1) / 120) : Math.floor(span / 120));
  const first = Math.min(start, end - (investigation ? 1 : 30)),
    last = end;
  const x0 = 4,
    dx = mesh ? Math.min(66, w * 0.077) : 0,
    dy = mesh ? Math.min(40, h * 0.18) : 0,
    x1 = w - (investigation ? 84 : 63) - dx,
    y0 = 14 + dy,
    y1 = h - 35;
  const max0 = Math.max(...pts.flatMap((p) => keys.map((k) => Number(p[k]) || 0)), mode === 'traffic' ? 1024 : 1);
  const unit = mode === 'traffic' ? Math.max(1, Math.pow(1024, Math.floor(Math.log(max0) / Math.log(1024)))) : 1;
  const max = mode === 'cpu' ? 100 : (Math.ceil((max0 / unit) * 2) * unit) / 2;
  const x = (t) => x0 + cl((t - first) / (last - first), 0, 1) * (x1 - x0),
    y = (v) => y1 - ((v || 0) / max) * (y1 - y0);
  let g = `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${mode} history"><g fill="none" stroke="var(--line)" stroke-width="1"><path d="M${x0} ${y1}H${x1}"/>`;
  for (let i = 0; i <= 4; i++) g += `<path d="M${x1} ${y((max * i) / 4)}h6"/>`;
  g += '</g>';
  const ticks = Math.max(3, Math.min(11, Math.floor((x1 - x0) / (last - first >= 86400 ? 135 : 102)) + 1));
  for (let i = 0; i < ticks; i++) {
    const t = first + (i / (ticks - 1)) * (last - first);
    const label = timeLabel(t, last - first);
    if (investigation && i < ticks - 1) {
      const stride = (x1 - x0) / (ticks - 1) / 10;
      for (let j = 1; j < 10; j++)
        g += `<path d="M${x(t) + j * stride} ${y1}v${j === 5 ? 5 : 2.5}" stroke="var(--cal)"/>`;
    }
    g += `<path d="M${x(t)} ${y1}v5" stroke="var(--stroke)"/><text x="${x(t)}" y="${h - 9}" text-anchor="${i === 0 ? 'start' : i === ticks - 1 ? 'end' : 'middle'}">${label}</text>`;
  }
  for (let i = 0; i <= 2; i++) {
    let v = (max * i) / 2;
    const label =
      mode === 'traffic'
        ? rate(v).replace(/\.?0+ /, (v) => (v.includes('.') ? ' ' : v))
        : mode === 'cpu'
          ? Math.round(v) + '%'
          : N(rnd(v));
    g += `<text x="${w - 1}" y="${y(v) + 4}" text-anchor="end">${label}</text>`;
  }
  const notes = (src.signals || []).filter((a) => a.t >= first && a.t <= last).slice(0, 50);
  const parts = sampleSegments(pts, step, (p) => metricAvailable(p, 'down', src.basis === 'sockets'));
  for (const k of keys)
    for (const group of parts) {
      const xs = group.map((p) => x(p.t)),
        ys = group.map((p) => y(p[k])),
        fg = k === active ? 'var(--accent)' : 'var(--ink2)';
      if (mesh) g += wire(xs, ys, dx, dy);
      g += `<path d="${curve(xs, ys)}" fill="none" stroke="${fg}" stroke-width="${active === k ? 1.75 : 1.3}" stroke-linejoin="round" stroke-linecap="round"/>`;
      if (group.length === 1 || group.at(-1) === pts.at(-1))
        g += `<circle cx="${xs.at(-1)}" cy="${ys.at(-1)}" r="3.25" stroke="var(--bg)" fill="${fg}"/>`;
    }
  for (const n of notes) {
    let xx = x(n.t);
    g += `<g stroke="var(--accent)" fill="var(--bg)"><path d="M${xx} ${y1 - 8}v8"/><circle cx="${xx}" cy="${y1}" r="2.9"/></g>`;
  }
  host.setAttribute('tabindex', '0');
  host.setAttribute(
    'aria-label',
    'Timeline. Arrow keys move through readings, Shift extends a selection, Return investigates.',
  );
  host.innerHTML = g + '</svg><div class="brush" hidden></div><div class="cursor" hidden><i></i></div>';
  let anchor = null,
    index = pts.length - 1,
    keyAnchor = null;
  const pos = (e) => cl(e.clientX - host.getBoundingClientRect().left, x0, x1);
  const at = (i) => Math.round(first + ((i - x0) / (x1 - x0)) * (last - first));
  const mark = host.querySelector('.brush'),
    cursor = host.querySelector('.cursor'),
    tip = el('tip');
  function hide() {
    tip.hidden = true;
    cursor.hidden = true;
    mark.hidden = true;
    studioScrub = false;
    brushing = false;
    keyAnchor = null;
    anchor = null;
  }
  function focus(i, left) {
    const p = pts[i],
      xx = x(p.t),
      yy = y(p[active]),
      box = host.getBoundingClientRect();
    index = i;
    const hit = notes.find((a) => Math.abs(x(a.t) - xx) < 5);
    const measured = metricAvailable(p, 'down', src.basis === 'sockets');
    cursor.hidden = false;
    cursor.querySelector('i').hidden = !measured;
    cursor.style.left = xx + 'px';
    cursor.querySelector('i').style.top = yy - 10 + 'px';
    if (left != null) {
      mark.hidden = false;
      mark.style.left = Math.min(left, xx) + 'px';
      mark.style.width = Math.abs(xx - left) + 'px';
      tip.innerHTML = `<b>${ts(at(Math.min(left, xx)), true)} – ${ts(at(Math.max(left, xx)))}</b><small>Investigate selection</small>`;
    } else {
      tip.innerHTML = `<small>${ts(p.t, true)}</small><div>${measured ? `↓ ${rate(p.down)} &nbsp; ↑ ${rate(p.up)}` : 'No transfer sample'}</div><small>System CPU ${pct(p.cpu)} · ${p.detailedCoverage ? N(p.peers) : '—'} peers</small>${hit ? '<div class="amber">' + esc(hit.app) + ' · ' + esc(hit.title) + '</div>' : ''}`;
    }
    tip.hidden = false;
    tip.style.left =
      cl(box.x + xx + (xx > w * 0.59 ? -tip.offsetWidth - 14 : 14), 4, innerWidth - tip.offsetWidth - 8) + 'px';
    tip.style.top = cl(box.y + yy - tip.offsetHeight / 2, 4, innerHeight - tip.offsetHeight - 10) + 'px';
  }
  function pick(l, r) {
    const range =
      Math.abs(r - l) < 5 ? boundsForPoint(at(r), step) : { start: at(Math.min(l, r)), end: at(Math.max(l, r)) };
    hide();
    const note = notes.find(n => Math.abs(x(n.t)-r)<5);
    if (note && Math.abs(r-l)<5) detachedCase(note);
    else if (investigation) refine(range);
    else launchExplore(range);
  }
  host.onpointerdown = (e) => {
    if (e.button !== 0) return;
    e.preventDefault();
    brushing = true;
    host.setPointerCapture(e.pointerId);
    anchor = pos(e);
  };
  host.onpointermove = (e) => {
    let i = pos(e),
      nearest = pts.reduce((a, b) => (Math.abs(x(a.t) - i) < Math.abs(x(b.t) - i) ? a : b));
    if (Math.abs(x(nearest.t) - i) > Math.max(10, (step * 1.2 * (x1 - x0)) / (end - first)) && anchor == null) {
      hide();
      return;
    }
    focus(pts.indexOf(nearest), anchor);
  };
  host.onpointerleave = () => {
    if (anchor == null && !studioScrub) hide();
  };
  host.onpointercancel = hide;
  host.onblur = hide;
  host.onpointerup = (e) => {
    if (anchor != null) pick(anchor, pos(e));
  };
  host.onkeydown = (e) => {
    if (!['ArrowLeft', 'ArrowRight', 'Escape', 'Enter', 'Home', 'End'].includes(e.key)) return;
    e.preventDefault();
    studioScrub = true;
    if (e.key === 'Escape') return hide();
    if (e.key === 'Enter') return pick(keyAnchor ?? x(pts[index].t), x(pts[index].t));
    if (e.shiftKey) keyAnchor ??= x(pts[index].t);
    else {
      keyAnchor = null;
      mark.hidden = true;
    }
    index =
      e.key === 'Home'
        ? 0
        : e.key === 'End'
          ? pts.length - 1
          : cl(index + (e.key === 'ArrowLeft' ? -1 : 1), 0, pts.length - 1);
    focus(index, keyAnchor);
  };
}
