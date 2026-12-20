// Render a bounded view of the busiest recorded app-to-address pairs.
// Only selected socket records are used. No DNS or geolocation calls.
function mapEdges(data) {
  const pairs = new Map();
  for (const r of data.flows) {
    if (!r.remote || r.scope === 'Any' || !(r.rx + r.tx)) continue;
    const key = JSON.stringify([r.app, r.remote]);
    const edge = pairs.get(key) || {
      app: r.app,
      remote: r.remote,
      scope: r.scope,
      rx: 0,
      tx: 0,
      ports: [],
      sockets: 0,
    };
    edge.rx += r.rx;
    edge.tx += r.tx;
    edge.sockets++;
    if (r.rport && !edge.ports.includes(r.rport)) edge.ports.push(r.rport);
    pairs.set(key, edge);
  }
  const sets = { app: new Set(), remote: new Set() };
  return [...pairs.values()]
    .sort((a, b) => b.rx + b.tx - a.rx - a.tx)
    .filter((e) => {
      for (const k of ['app', 'remote']) if (!sets[k].has(e[k]) && sets[k].size >= 9) return false;
      for (const k of ['app', 'remote']) sets[k].add(e[k]);
      return true;
    })
    .slice(0, 18);
}
function mapPage(data) {
  const links = mapEdges(data);
  if (!links.length)
    return panel(
      unreadable(
        'No measured peer traffic',
        'Choose a window containing recorded transfers to a known IP.',
        'network',
      ),
    );
  const hue = [
    'var(--accent)',
    'var(--ink2)',
    'var(--dim)',
    'var(--hint)',
    'var(--ink2)',
    'var(--hint)',
    'var(--dim)',
    'var(--hint)',
    'var(--dim)',
  ];
  const measure = (r) => r.rx + r.tx;
  function group(k) {
    const names = [...new Set(links.map((l) => l[k]))];
    return names.map((name) => {
      let group = links.filter((l) => l[k] === name);
      return { name, group, total: group.reduce((s, x) => s + measure(x), 0) };
    });
  }
  const apps = group('app').sort((a, b) => b.total - a.total);
  const owner = (n) => apps.findIndex((a) => a.name === n.group[0].app);
  const dest = group('remote').sort((a, b) => owner(a) - owner(b) || b.total - a.total);
  const h = Math.max(3, apps.length, dest.length) * 52;
  const max = measure(links[0]);
  const wt = (n) => 1 + 21 * Math.sqrt(measure(n) / max);
  function layout(list, k) {
    list.forEach((node, i) => {
      const y = ((i + 0.5) * h) / list.length;
      node.y = y;
      const mass = node.group.reduce((sum, l) => sum + wt(l) + 2, 0);
      let offset = 0;
      for (let l of node.group) {
        const width = wt(l) + 2;
        l[k] = y + (offset + width * 0.5 - mass * 0.5) * Math.min(1, 40 / mass);
        l[k + 'Width'] = (width - 2) * Math.min(1, 40 / mass);
        offset += width;
      }
    });
  }
  layout(apps, 'a');
  layout(dest, 'b');
  function ribbon(l, i) {
    const a = l.a,
      b = l.b,
      wa = l.aWidth / 2,
      wb = l.bWidth / 2,
      c = hue[apps.findIndex((a) => a.name === l.app)];
    const path = `M0 ${a - wa} C47 ${a - wa} 53 ${b - wb} 100 ${b - wb} V${b + wb} C53 ${b + wb} 47 ${a + wa} 0 ${a + wa} Z`;
    const label = l.app + ' ↔ ' + l.remote + ' · ↓ ' + byte(l.rx) + ' · ↑ ' + byte(l.tx);
    return `<g class="ribbon" data-edge="${i}" data-act="edge" data-val="${i}" tabindex="0" role="button" aria-label="${esc(label)}"><title>${esc(label)}</title><path d="${path}" fill="${c}"/><path d="M0 ${a} C47 ${a} 53 ${b} 100 ${b}" fill="none" stroke="transparent" stroke-width="6"/></g>`;
  }
  function column(list, k) {
    return `<div class="mapcol ${k}">${list
      .map((n, i) => {
        const color = hue[k === 'app' ? i : owner(n)];
        const detail = k === 'app' ? n.group.length + ' IP' + (n.group.length === 1 ? '' : 's') : n.group[0].scope;
        const desc = n.name + ' · ' + detail + ' · ' + byte(n.total);
        return `<button data-edges="${n.group.map((l) => links.indexOf(l)).join(',')}" data-act="map_${k}" data-val="${encode(n.name)}" style="top:${n.y}px;--node:${color}" title="${esc(desc)}"><span class="clip">${esc(n.name)}<small>${esc(detail)}</small></span><span>${byte(n.total)}</span></button>`;
      })
      .join('')}</div>`;
  }
  return panel(
    title(
      'Application paths',
      'Busiest pairs from the displayed sockets. Select a path to see its sockets, or a name to filter.',
      tag(links.length + ' pairs', 'info'),
    ) +
      `<div class="map" style="height:${h}px">${column(apps, 'app')}<svg class="bands" viewBox="0 0 100 ${h}" preserveAspectRatio="none" aria-label="App and IP relationships">${links.map(ribbon).join('')}</svg>${column(dest, 'remote')}</div><div class="pager">Band width follows the square root of total bytes. Values cover the pairs shown. Up to nine apps and nine IPs.</div>`,
  );
}
function highlightPaths(e) {
  const map = e.target.closest?.('.map');
  if (!map) return;
  const target = e.target.closest('[data-edges],[data-edge]');
  const ids = target ? (target.dataset.edges || target.dataset.edge).split(',') : [];
  for (const el of map.querySelectorAll('[data-edges],[data-edge]')) {
    const match = (el.dataset.edges || el.dataset.edge).split(',').some((id) => ids.includes(id));
    el.classList.toggle('dimmed', !!target && !match);
    el.classList.toggle('lit', match);
  }
}
for (const k of ['mouseover', 'focusin']) document.addEventListener(k, highlightPaths);
for (const k of ['mouseout', 'focusout'])
  document.addEventListener(k, (e) => {
    const map = e.target.closest?.('.map');
    if (map && !map.contains(e.relatedTarget)) highlightPaths({ target: map });
  });
document.addEventListener('keydown', (e) => {
  if (e.target.matches('.ribbon') && ['Enter', ' '].includes(e.key)) {
    e.preventDefault();
    dispatch(e.target).catch((err) => toast(err.message));
  }
});
function changesPage(r) {
  if (r.newCount == null)
    return panel(
      unreadable(
        'Two well-sampled periods needed',
        'Choose a shorter interval or wait for more history. Both periods need at least 90% socket coverage.',
        'chart-no-axes-combined',
      ),
    );
  const newIPs = exTab === 'newDestinations';
  const tabs = segments('extab', { changes: 'App changes', newDestinations: 'New IPs · ' + N(r.newCount) }, exTab);
  const coverage = (a) => Math.round((100 * a.detailedCoverage) / (r.end - r.start + 1));
  const summary = `Selected and previous intervals have ${coverage(r)}% and ${coverage(r.previous)}% socket coverage. Changes include shifts in direction or peer count.${Math.min(coverage(r), coverage(r.previous)) < 95 ? ' Missing samples can affect comparisons.' : ''}`;
  if (newIPs)
    return panel(
      title('Absent from the preceding window', summary, tabs) +
        (r.newCount
          ? resultTable('destinations', r.newDestinations)
          : unreadable('No newly observed IPs', 'All destinations appeared in the preceding window.')),
    );
  const peak = Math.max(1, ...r.changes.map((row) => Math.abs(row.delta)));
  function delta(r) {
    const sign = r.delta < 0 ? '−' : r.delta > 0 ? '+' : '';
    return `<span class="${r.delta < 0 ? 'up' : 'down'}">${sign}${byte(Math.abs(r.delta))}</span>`;
  }
  const bar = (r) =>
    `<div class="diverge"><span style="${r.delta < 0 ? 'right:50%;background:var(--purple)' : 'left:50%;background:var(--mint)'};width:${(50 * Math.abs(r.delta)) / peak}%"></span></div>`;
  return panel(
    title('Change in socket traffic', summary, tabs) +
      table(
        [
          ['app', 'Application', 24, (r) => who({ app: r.app })],
          ['prevRx', 'Previous', 13, (r) => byte(r.prevRx + r.prevTx), 1],
          ['rx', 'Selected', 13, (r) => byte(r.rx + r.tx), 1],
          ['delta', 'Decrease / increase', 22, bar],
          ['delta', 'Net change', 14, delta, 1],
          ['peers', 'Distinct IPs', 14, (r) => N(r.prevPeers) + ' → ' + N(r.peers), 1],
        ],
        r.changes,
        'exploreApp',
        'No app changes recorded.',
      ),
  );
}
function exportSelection() {
  if (!report) return [];
  if (exTab === 'map') return mapEdges(report);
  if (exTab === 'summary')
    return [
      ...report.apps.slice(0, 8).map((r) => ({ ...r, kind: 'app' })),
      ...report.destinations.slice(0, 8).map((r) => ({ ...r, kind: 'destination' })),
    ];
  return report[exTab] || [];
}
