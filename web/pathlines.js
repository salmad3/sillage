// Place the live map: apps on the left, companies on the right, and the
// networks between them in columns. This file only computes positions and lines.
const MAP_ROW = 38; // Pixels between two rows
const MAP_BAND = 32; // Thickness of all traffic together, less than a row
const MAP_COLUMNS = 3; // Networks drawn between the provider and a company

const mapShort = (name) => name.replace(/,?\s+(Inc|LLC|Ltd|Limited|PBC|LP|Corp|Corporation|GmbH|B\.V|S\.A|AB|AG)\.?$/i, '');

// Read a route as the points its line passes through. A gap comes before a
// point when something in between did not answer or is not listed.
function mapStops(route, provider) {
  if (!route) return null;
  const stops = [];
  let gap = false;
  for (const s of route.stretches) {
    if (s.kind === 'unknown') gap = true;
    else if (s.kind !== 'private' && s.kind !== 'router') {
      // A company can be the provider itself, so its line passes the same point.
      if (s.kind === 'company' && s.key === provider?.key) {
        stops.push({ ...provider, kind: 'provider', gap });
        gap = false;
      }
      stops.push({ kind: s.kind, key: s.kind === 'tunnel' ? 'tunnel' : s.key, name: s.name, gap });
      gap = false;
    }
  }
  return stops;
}

// Companies behind the same network sit together, so lines never cross a name.
function mapOrderCompanies(rows, stops) {
  const first = new Map();
  const group = (row) => {
    const path = stops.get(row.key);
    return path ? path.filter((s) => s.kind !== 'company').map((s) => s.key).join('|') : null;
  };
  rows.forEach((row, i) => { if (!first.has(group(row))) first.set(group(row), i); });
  const rank = (row) => (group(row) === null ? Infinity : first.get(group(row)));
  return [...rows].sort((a, b) => rank(a) - rank(b) || 0);
}

// Keep rows where they are while amounts change.
function mapSettled(rows, id, before) {
  const place = new Map(before.map((key, i) => [key, i]));
  return [...rows].sort((a, b) => (place.get(a[id]) ?? Infinity) - (place.get(b[id]) ?? Infinity) || 0);
}
function mapFold(rows, id, most, open) {
  if (open || rows.length <= most + 1) return { shown: rows, rest: null };
  const rest = rows.slice(most);
  const sum = (key) => rest.reduce((n, row) => n + row[key], 0);
  return {
    shown: rows.slice(0, most),
    rest: { count: rest.length, ids: new Set(rest.map((r) => r[id])), rx: sum('rx'), tx: sum('tx'), down: sum('down'), up: sum('up') },
  };
}

const mapMiddle = (list) => list.reduce((n, value) => n + value, 0) / list.length;

function mapLayout({ apps, companies, stops, width, total }) {
  const side = Math.round(cl(width * 0.2, 164, 250));
  const height = Math.max(apps.length, companies.length, 8) * MAP_ROW;
  const thick = (row) => 1.5 + ((row.rx + row.tx) / (total || 1)) * MAP_BAND;
  const rowY = (n, i) => (height - n * MAP_ROW) / 2 + (i + 0.5) * MAP_ROW;
  const stack = (rows) => {
    let y = height / 2 - rows.reduce((n, row) => n + thick(row), 0) / 2;
    return rows.map((row) => ((y += thick(row)), y - thick(row) / 2));
  };
  const paths = companies.map((row) => stops.get(row.key) || null);
  const middles = paths.map((path) => (path || []).filter((s) => s.kind === 'network').slice(0, MAP_COLUMNS));
  const columns = Math.max(0, ...middles.map((m) => m.length));
  const left = side + 12, right = width - side - 12;
  const start = left + (right - left) * 0.2;
  const entry = left + (right - left) * 0.42;
  const columnX = (i) => entry + ((right - entry) * (i + 1)) / (columns + 1);
  const known = paths.some(Boolean);
  const inner = stack(companies);

  // One node for each provider, tunnel and network, at the middle of its rows.
  const nodes = new Map();
  const join = (id, x, stop, i) => {
    const old = nodes.get(id) || { id, x, key: stop.key, kind: stop.kind, name: stop.name, rows: [], size: 0 };
    nodes.set(id, { ...old, rows: [...old.rows, i], size: old.size + thick(companies[i]) });
  };
  paths.forEach((path, i) => {
    const door = path?.find((s) => s.kind === 'provider' || s.kind === 'tunnel');
    if (door) join('door:' + door.key, entry, door, i);
    middles[i].forEach((stop, c) => join(`${c}:${stop.key}`, columnX(c), stop, i));
  });
  const nodeY = new Map([...nodes].map(([id, node]) => {
    // The provider carries most lines, so it lines up with the first bar.
    const level = id.startsWith('door:') && node.rows.length * 2 >= companies.length;
    return [id, level ? height / 2 : mapMiddle(node.rows.map((i) => rowY(companies.length, i)))];
  }));
  const offset = (id, i) => {
    const { rows, size } = nodes.get(id);
    const before = rows.slice(0, rows.indexOf(i)).reduce((n, k) => n + thick(companies[k]), 0);
    return nodeY.get(id) - size / 2 + before + thick(companies[i]) / 2;
  };

  const lines = companies.map((row, i) => {
    const y = rowY(companies.length, i);
    const path = paths[i];
    const points = [{ x: start, y: inner[i], gap: false }];
    const door = path?.find((s) => s.kind === 'provider' || s.kind === 'tunnel');
    if (door) points.push({ x: entry, y: offset('door:' + door.key, i), gap: door.gap });
    let gap = !path;
    middles[i].forEach((stop, c) => points.push({ x: columnX(c), y: offset(`${c}:${stop.key}`, i), gap: stop.gap }));
    if (path) gap = path[path.length - 1].gap;
    // A line that skips the columns reaches its own height first.
    if (middles[i].length < columns) points.push({ x: columnX(middles[i].length), y, gap });
    points.push({ x: right, y, gap });
    return { row, y, width: thick(row), points, traced: !!path };
  });
  const outer = stack(apps);
  return {
    height, side, start, known, lines, label: Math.round((entry - start) * 1.15),
    nodes: [...nodes.values()].map((node) => ({ ...node, y: nodeY.get(node.id) })),
    trunk: Math.max(companies.reduce((n, r) => n + thick(r), 0), apps.reduce((n, r) => n + thick(r), 0)),
    apps: apps.map((row, i) => {
      const y = rowY(apps.length, i);
      return { row, y, width: thick(row), points: [{ x: left, y }, { x: start, y: outer[i], gap: false }] };
    }),
    thick,
  };
}

const mapCurve = (a, b) => {
  const bend = (b.x - a.x) * 0.48;
  return `C${(a.x + bend).toFixed(1)} ${a.y.toFixed(1)} ${(b.x - bend).toFixed(1)} ${b.y.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`;
};
const mapFrom = (p) => `M${p.x.toFixed(1)} ${p.y.toFixed(1)}`;
const mapWhole = (points) => mapFrom(points[0]) + points.slice(1).map((p, i) => mapCurve(points[i], p)).join('');

// Draw known and unknown stretches of one line as two paths.
function mapParts(points) {
  const known = [], unknown = [];
  points.slice(1).forEach((p, i) => (p.gap ? unknown : known).push(mapFrom(points[i]) + mapCurve(points[i], p)));
  return { known: known.join(''), unknown: unknown.join('') };
}
