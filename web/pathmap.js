// The live map. Traffic comes from the record. The networks between are known
// only after the user asks Sillage to trace them.
const mapActions = new Set(['mapSpan', 'mapPick', 'mapNone', 'mapMore', 'mapTrace', 'mapRouters', 'mapReload', 'mapRecords']);
const MAP_APPS = 11, MAP_COMPANIES = 13;
const MAP_UNLISTED = 'unlisted';
const MAP_SLOW = 15000; // Milliseconds between readings of a whole hour
let mapData = null,
  mapError = '',
  mapSpan = 300,
  mapPicked = null, // { kind: 'app' | 'company' | 'net', key }
  mapOpen = new Set(),
  mapOrder = { apps: [], companies: [] },
  mapRouters = false,
  mapRead = 0,
  mapTicket = 0,
  mapHtml = '',
  mapTimer = 0;

async function fetchMap(force = false, trace = '') {
  if (checkData) return; // The check covers the map.
  if (pvPage) return fetchProvider();
  if (!force && mapSpan > 300 && Date.now() - mapRead < MAP_SLOW) return;
  const id = ++mapTicket;
  clearTimeout(mapTimer);
  mapRead = Date.now();
  const about = mapPicked && mapPicked.kind !== 'net' ? { [mapPicked.kind]: mapPicked.key } : {};
  try {
    const data = await request('map', { span: mapSpan, ...about, ...(trace ? { trace } : {}) });
    if (id !== mapTicket || view !== 'map') return;
    if (!Array.isArray(data?.links)) throw Error('The map is unavailable.');
    // Finished routes appear together, so the rows move once.
    const before = new Map((mapData?.companies || []).map((c) => [c.key, c.route]));
    const drawn = data.job.running ? { ...data, companies: data.companies.map((c) => ({ ...c, route: before.get(c.key) || null })) } : data;
    mapData = drawn;
    mapError = '';
    if (data.job.running) mapTimer = setTimeout(() => view === 'map' && fetchMap(true), 500);
  } catch (e) {
    if (id !== mapTicket || view !== 'map') return;
    mapError = e.message;
  }
  drawMap(!force);
}

const mapReading = () => {
  const range = getSelection();
  return !range.isCollapsed && !!range.anchorNode?.parentElement?.closest('.mpDetail, .pvList');
};
// A reading must not disturb someone who is copying an address or scrolling.
function drawMap(polled = false) {
  if (view !== 'map' || (polled && mapReading())) return;
  const html = pathMap();
  if (html === mapHtml) return;
  const focus = document.activeElement?.closest?.('.mp [data-act], .mpBusy');
  const key = focus && [focus.dataset.act || 'mapTrace', focus.dataset.val];
  const [top, inner] = [el('content').scrollTop, document.querySelector('.mpDetail')?.scrollTop || 0];
  mapHtml = html;
  el('content').innerHTML = html;
  el('content').scrollTop = top;
  const detail = document.querySelector('.mpDetail');
  if (detail) detail.scrollTop = inner;
  mapMotion();
  if (key) mapFocus(...key);
}
// The button that was used can be gone. Continue at what took its place.
function mapFocus(act, val) {
  const buttons = Array.from(document.querySelectorAll('.mp button[data-act]')).filter((n) => n.dataset.act === act);
  (buttons.find((n) => n.dataset.val === val) || (act === 'mapTrace' && (buttons[0] || document.querySelector('.mpBusy'))) || (act.startsWith('check') && (document.querySelector('.ck .mpTools button:last-child') || document.querySelector('.ckChoices [aria-pressed="true"], .mpTools [data-act="checkOpen"]'))) || (act.startsWith('pv') && document.querySelector('.pvFoot button, .pv .primary, .mpTools [data-act="pvOpen"]')) || null)
    ?.focus({ preventScroll: true });
}
// A redraw must not restart the motion.
function mapMotion() {
  const now = performance.now() / 1000;
  for (const line of document.querySelectorAll('.mpMove')) line.style.animationDelay = `${-(now % parseFloat(line.style.animationDuration))}s`;
}

function pathMap() {
  if (checkData) return checkPage();
  if (pvPage) return providerPage();
  if (mapError && !mapData)
    return panel(unreadable('Map unavailable', mapError, 'triangle-alert') + btn('mapReload', 'Try again', 'refresh-cw'));
  if (!mapData) return panel('<div class="blank">Reading recent traffic…</div>');
  const d = mapData;
  return `<section class="mp">${mapHead(d)}${mapError ? `<p class="mpNote" role="alert">${esc(mapError)}</p>` : ''}
    ${d.links.length ? mapCanvas(d) + mapFoot(d) : `<div class="mpEmpty">${icon('route')}<p>Apps appear here as they use the internet.</p></div>`}
    ${mapPicked ? mapDetail(d) : ''}</section>`;
}

const mapWhen = (d) => (d.span === 300 ? 'in the last 5 minutes' : 'in the last hour');
const mapTraced = (d) => d.companies.filter((c) => c.route);
function mapHead(d) {
  const traced = mapTraced(d);
  const title = d.provider ? `You reach the internet through ${mapShort(d.provider.name)}`
    : traced.length && traced.every((c) => c.route.tunnel) ? 'You reach the internet through a VPN or tunnel'
      : !d.links.length ? 'No internet traffic' : `${plural(d.apps.length, 'app')} in touch with ${plural(d.companies.length, 'company', 'companies')}`;
  const about = !d.links.length ? `Nothing recorded ${mapWhen(d)}.` : d.provider || traced.length ? `${plural(d.apps.length, 'app')} and ${plural(d.companies.length, 'company', 'companies')} ${mapWhen(d)}.` : `Internet traffic ${mapWhen(d)}.`;
  return `<div class="mpHead"><div><h1>${esc(title)}</h1><p>${esc(about)}</p></div>
    <div class="mpTools">${d.links.length ? btn('checkOpen', 'Is something slow?', 'activity') : ''}${btn('pvOpen', 'Provider history', 'calendar-days')}${segments('mapSpan', { 300: '5 min', 3600: '1 hour' }, d.span)}${traced.length || d.job.running ? mapButton(d) : ''}</div></div>`;
}
function mapButton(d) {
  if (d.job.running)
    return `<span class="mpBusy" role="status" tabindex="-1"><i style="width:${(100 * d.job.done / d.job.total).toFixed()}%"></i><span>Tracing ${N(d.job.done)} of ${N(d.job.total)}</span></span>`;
  const { waiting } = d;
  return btn('mapTrace', waiting ? `Trace ${N(waiting)} more` : 'Trace again', 'route', '', waiting ? 'new' : 'again', 'title="Sends a few small test messages to each company"');
}

function mapCanvas(d) {
  const stops = new Map(d.companies.filter((c) => c.route).map((c) => [c.key, mapStops(c.route, d.provider)]));
  const apps = mapSettled(d.apps, 'name', mapOrder.apps);
  const companies = mapOrderCompanies(mapSettled(d.companies, 'key', mapOrder.companies), stops);
  mapOrder = { apps: apps.map((a) => a.name), companies: companies.map((c) => c.key) };
  const left = mapFold(apps, 'name', MAP_APPS, mapOpen.has('apps'));
  const right = mapFold(companies, 'key', MAP_COMPANIES, mapOpen.has('companies'));
  const rest = (part, id) => (part.rest ? [{ ...part.rest, [id]: '', more: true }] : []);
  // The folded row passes the provider only if every company in it does.
  const door = (key) => stops.get(key)?.find((s) => s.kind === 'provider');
  if (right.rest && [...right.rest.ids].every(door)) stops.set('', [{ ...door([...right.rest.ids][0]), gap: false }, { kind: 'company', gap: true }]);
  const width = cl(el('content').clientWidth - 2 * parseFloat(getComputedStyle(el('content')).paddingLeft || 0), 700, 1400);
  const plan = mapLayout({
    apps: [...left.shown, ...rest(left, 'name')], companies: [...right.shown, ...rest(right, 'key')],
    stops, width, total: d.apps.reduce((n, a) => n + a.rx + a.tx, 0),
  });
  const lit = mapLit(d, plan);
  return `<div class="mpMap ${mapPicked ? 'picked' : ''}" style="height:${plan.height}px;width:${width}px;--mpSide:${plan.side}px;--mpName:${plan.label}px">
    <svg width="${width}" height="${plan.height}" aria-hidden="true">${[...plan.apps, ...plan.lines].map((line) => mapLine(line, lit, plan)).join('')}</svg>
    ${mapNodes(d, plan, lit)}
    <ul class="mpApps" aria-label="Apps">${plan.apps.map((p) => mapRow(p, 'app', 'name', lit, left.rest)).join('')}</ul>
    <ul class="mpCompanies" aria-label="Companies">${plan.lines.map((p) => mapRow(p, 'company', 'key', lit, right.rest)).join('')}</ul>
    ${plan.known || d.job.running || !d.waiting ? '' : mapInvite(d)}</div>`;
}

// Work out which rows belong to the choice, and how much of each.
function mapLit(d, plan) {
  if (!mapPicked) return null;
  const { kind, key } = mapPicked;
  const through = (c) => c.route?.stretches.some((s) => s.key === key || (key === 'tunnel' && s.kind === 'tunnel'));
  const reached = kind === 'net' ? new Set(d.companies.filter(through).map((c) => c.key)) : null;
  const chosen = d.links.filter((l) => (kind === 'app' ? l.app === key : kind === 'company' ? l.company === key : reached.has(l.company)));
  const sums = (id, part) => {
    const found = new Map();
    for (const l of chosen) {
      const row = part?.has(l[id]) ? '' : l[id];
      const old = found.get(row) || { rx: 0, tx: 0 };
      found.set(row, { rx: old.rx + l.rx, tx: old.tx + l.tx });
    }
    return found;
  };
  const folded = (rows) => rows.find((p) => p.row.more)?.row.ids;
  return { app: sums('app', folded(plan.apps)), company: sums('company', folded(plan.lines)) };
}

function mapLine(line, lit, plan) {
  const { row, points, width } = line;
  const app = 'name' in row && !('key' in row);
  const part = lit && lit[app ? 'app' : 'company'].get(app ? row.name : row.key);
  const { known, unknown } = mapParts(points);
  const act = row.more ? '' : `data-act="mapPick" data-val="${encode((app ? 'app:' : 'company:') + (app ? row.name : row.key))}"`;
  const strokes = (cls, size) =>
    (known ? `<path class="${cls}" d="${known}" stroke-width="${size.toFixed(1)}"/>` : '') +
    (unknown ? `<path class="${cls} faint" d="${unknown}" stroke-width="${size.toFixed(1)}"/><path class="${cls} gap" d="${unknown}"/>` : '');
  const moving = row.down + row.up > 0 && (!lit || part);
  const speed = row.down + row.up > 1048576 ? 0.8 : row.down + row.up > 32768 ? 1.6 : 2.8;
  // All lines step together ten times a second, which keeps the page light.
  return `<g class="${lit && !part ? 'off' : ''}" ${act}><path class="mpHit" d="${mapWhole(points)}"/>
    ${strokes('mpLine', width)}${part ? strokes('mpLit', plan.thick(part)) : ''}
    ${moving ? `<path class="mpMove ${row.up > row.down ? 'out' : ''}" d="${mapWhole(points)}" style="stroke-width:${cl(width / 9, 1.8, 3.2).toFixed(1)};animation-duration:${speed}s;animation-timing-function:steps(${Math.round(speed * 10)})"/>` : ''}</g>`;
}

function mapNodes(d, plan, lit) {
  const traced = mapTraced(d);
  const router = traced.some((c) => c.route.stretches[0].kind === 'router') && !traced.some((c) => c.route.tunnel);
  const first = router ? 'Your router' : windowsHost ? 'This PC' : 'This Mac';
  const door = { provider: 'Your ISP', tunnel: 'Hides your ISP', network: '' };
  const bar = (size) => `<i style="height:${(size + 6).toFixed()}px"></i>`;
  const up = (size) => `--mpHalf:${((size + 6) / 2).toFixed()}px`;
  return `<div class="mpNode fixed" style="left:${plan.start}px;top:${plan.height / 2}px;${up(plan.trunk)}"><span>${first}</span>${bar(plan.trunk)}</div>` +
    plan.nodes.map((node) => {
      const chosen = mapPicked?.kind === 'net' && mapPicked.key === node.key;
      const off = lit && !chosen && !node.rows.some((i) => lit.company.has(plan.lines[i].row.key));
      return `<button class="mpNode ${node.kind} ${off ? 'off' : ''}" style="left:${node.x.toFixed()}px;top:${node.y.toFixed()}px;${up(node.size)}" data-act="mapPick" data-val="${encode('net:' + node.key)}"
        aria-pressed="${chosen}" title="${esc(node.name)}"><span>${door[node.kind] ? `<small>${door[node.kind]}</small>` : ''}<b>${esc(mapShort(node.name))}</b></span>${bar(node.size)}</button>`;
    }).join('');
}

function mapRow(place, kind, id, lit, rest) {
  const { row, y } = place;
  const list = kind === 'app' ? 'apps' : 'companies';
  const at = `style="top:${y.toFixed(1)}px"`;
  if (row.more) return `<li ${at}>${btn('mapMore', `${N(rest.count)} more`, '', 'mpMore', list, `aria-label="Show ${N(rest.count)} more ${list}"`)}</li>`;
  const chosen = mapPicked?.kind === kind && mapPicked.key === row[id];
  const part = lit && lit[kind].get(row[id]);
  const amount = part || row;
  const name = kind === 'app' ? row.name : mapShort(row.name);
  const total = mapAmount(amount, row);
  return `<li ${at}><button class="mpRow ${lit && !part && !chosen ? 'off' : ''}" data-act="mapPick" data-val="${encode(kind + ':' + row[id])}" aria-pressed="${chosen}"
    aria-label="${esc(`${row.name}, ${total}`)}" title="${esc(row.name)}"><span class="clip">${esc(name)}</span><small>${mapUncounted(row) ? '—' : total}</small></button></li>`;
}

// Windows can list a connection without its byte counts.
const mapUncounted = (row) => row.unmeasured > 0 && !row.rx && !row.tx;
const mapAmount = (amount, row) => (mapUncounted(row) ? 'Not measured' : byte(amount.rx + amount.tx));

function mapInvite(d) {
  return `<div class="mpInvite"><h2>What lies in between?</h2>
    <p>Sillage can find your internet provider and the networks on the way. It sends a few small test messages to ${d.waiting === 1 ? 'the company' : `up to ${N(d.waiting)} companies`} shown here.</p>
    ${btn('mapTrace', 'Trace the routes', 'route', 'primary', 'new')}</div>`;
}

function mapFoot(d) {
  const traced = mapTraced(d);
  const silent = traced.length > 0 && traced.every((c) => !c.route.hops.length);
  const problem = d.job.running ? '' : silent ? 'No router answered. A firewall or this network can block test messages.'
    : d.job.failed ? `${plural(d.job.failed, 'route')} could not be traced. Check that this computer is online.` : '';
  const folds = [['apps', d.apps.length > MAP_APPS + 1], ['companies', d.companies.length > MAP_COMPANIES + 1]].filter(([key, long]) => long && mapOpen.has(key));
  const uncounted = d.links.some(mapUncounted) && windowsHost ? 'Open Sillage as administrator to measure every connection.' : '';
  return `<div class="mpFoot">${[problem, uncounted].filter(Boolean).map((text) => `<p role="status">${text}</p>`).join('')}<p class="mpKey"><span><i class="solid"></i>Known</span><span><i class="gap"></i>${traced.length ? 'No answer, or not traced' : 'Not traced'}</span><span><i class="move"></i>Moving now</span></p>
    ${folds.map(([key]) => btn('mapMore', `Show fewer ${key}`, '', '', key)).join('')}</div>`;
}

function mapDetail(d) {
  const { kind, key } = mapPicked;
  const row = kind === 'app' ? d.apps.find((a) => a.name === key) : kind === 'company' ? d.companies.find((c) => c.key === key) : null;
  const name = kind === 'app' ? key : row?.name || mapPicked.name;
  const facts = row && mapUncounted(row) ? `${plural(row.open, 'open connection')}, amounts not measured` : row ? `Received ${byte(row.rx)}, sent ${byte(row.tx)}${row.open ? `, ${plural(row.open, 'open connection')}` : ''}` : kind === 'net' ? mapNetFacts(d, key) : `No traffic ${mapWhen(d)}`;
  return `<aside class="mpDetail" aria-label="Details"><div class="mpTop"><div><h2 class="clip" title="${esc(name)}">${esc(name)}</h2><p>${esc(facts)}</p></div>
      ${kind === 'app' && row ? btn('mapRecords', 'All connections', 'arrow-up-right', '', key) : ''}${kind === 'company' && row && key !== MAP_UNLISTED ? btn('checkOpen', 'Is it slow?', 'activity', '', key) : ''}${btn('mapNone', '', 'x', '', '', 'aria-label="Close details" title="Close"')}</div>
    ${row?.route ? mapRoute(row.route) : ''}${kind === 'net' ? '' : mapConnections(d, kind)}</aside>`;
}
function mapNetFacts(d, key) {
  const names = d.companies.filter((c) => c.route?.stretches.some((s) => s.key === key || (key === 'tunnel' && s.kind === 'tunnel'))).map((c) => mapShort(c.name));
  return names.length ? `On the way to ${names.join(', ')}` : 'No longer on a route';
}

function mapStop(s, tunnel) {
  const label = { router: 'First stop', provider: 'Your ISP', network: 'Network between', company: 'Destination', tunnel: 'First stop', private: tunnel ? 'Inside the tunnel' : 'Yours or your ISP’s', unknown: 'Unknown' }[s.kind];
  const count = s.hops === null ? 'Nothing further answered' : s.hops ? plural(s.hops, 'router') + (s.silent && s.kind !== 'unknown' ? `, ${N(s.silent)} silent` : '') : 'Not reached';
  return `<li class="${s.kind}"><small>${label}</small><b class="clip" title="${esc(s.name)}">${esc(mapShort(s.name))}</b><span>${count}</span><em>${s.ms === null ? '—' : s.ms.toFixed(s.ms < 10 ? 1 : 0) + ' ms'}</em></li>`;
}
function mapRoute(route) {
  return `<ol class="mpRoute">${route.stretches.map((s) => mapStop(s, route.tunnel)).join('')}</ol>
    <p class="mpAbout"><span>Route to ${esc(route.address)}, traced at ${ts(route.at, false, false)}. Times show the round trip from here.</span>
    ${btn('mapRouters', mapRouters ? 'Hide routers' : 'Show routers', '', '', '', `aria-expanded="${mapRouters}"`)}</p>
    ${mapRouters ? `<table class="mpTable"><thead><tr><th scope="col">Stop</th><th scope="col">Address</th><th scope="col">Registered to</th><th scope="col">Round trip</th></tr></thead><tbody>${route.hops
      .map((hop, i) => `<tr><td>${i + 1}</td><td>${hop.address ? esc(hop.address) : 'No answer'}</td><td>${hop.address ? esc(hop.name || 'Not listed') : ''}</td><td>${hop.ms === null ? '—' : hop.ms.toFixed(1) + ' ms'}</td></tr>`).join('')}</tbody></table>` : ''}`;
}
function mapConnections(d, kind) {
  const list = d.connections;
  if (!list?.rows.length) return '';
  const other = kind === 'app' ? 'company' : 'app';
  return `<table class="mpTable"><thead><tr><th scope="col">${kind === 'app' ? 'Company' : 'App'}</th><th scope="col">Address</th><th scope="col">Received</th><th scope="col">Sent</th><th scope="col">Last active</th></tr></thead><tbody>${list.rows
    .map((c) => `<tr><td><span class="clip" title="${esc(c[other])}">${esc(c[other])}</span></td><td><span class="clip">${esc(c.remote)} · ${esc(c.proto)} ${c.port}</span></td><td>${byte(c.rx)}</td><td>${byte(c.tx)}</td><td>${ts(c.last)}</td></tr>`)
    .join('')}</tbody></table>${list.total > list.rows.length ? `<p class="mpAbout">${N(list.total - list.rows.length)} more ${mapWhen(d)}.</p>` : ''}`;
}

function mapPick(v) {
  const cut = v.indexOf(':');
  const next = { kind: v.slice(0, cut), key: v.slice(cut + 1) };
  if (mapPicked?.kind === next.kind && mapPicked.key === next.key) return null;
  const named = next.kind === 'app' ? next.key : next.kind === 'company' ? mapData.companies.find((c) => c.key === next.key)?.name
    : mapData.companies.flatMap((c) => c.route?.stretches || []).find((s) => s.key === next.key || (next.key === 'tunnel' && s.kind === 'tunnel'))?.name;
  return { ...next, name: named || next.key };
}
function mapAction(a, v) {
  if (a === 'mapRecords') {
    hType = 'connections';
    return go('history', 'all', v);
  }
  if (a === 'mapTrace') return fetchMap(true, v);
  if (a === 'mapReload') return fetchMap(true);
  if (a === 'mapMore') mapOpen = new Set(mapOpen.has(v) ? [...mapOpen].filter((key) => key !== v) : [...mapOpen, v]);
  if (a === 'mapRouters') mapRouters = !mapRouters;
  if (a === 'mapSpan') {
    mapSpan = +v;
    mapOrder = { apps: [], companies: [] };
    return fetchMap(true);
  }
  if (a === 'mapPick' || a === 'mapNone') {
    const from = mapPicked;
    mapPicked = a === 'mapNone' ? null : mapPick(v);
    mapData = { ...mapData, connections: null };
    drawMap();
    if (a === 'mapNone' && from) mapFocus('mapPick', encode(`${from.kind}:${from.key}`));
    return fetchMap(true);
  }
  return drawMap();
}
function openMap() {
  if (checkData) closeCheck();
  if (pvPage) closeProvider();
  mapPicked = null;
  mapOrder = { apps: [], companies: [] };
  fetchMap(true);
}
