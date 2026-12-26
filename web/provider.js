// Provider history opens from the map. Each day is one row of 24 hours, so
// trouble that returns at the same time of day forms a column.
const pvActions = new Set(['pvOpen', 'pvClose', 'pvOn', 'pvOff', 'pvDays', 'pvPick', 'pvMore', 'pvReload', 'pvCopy']);
const PV_AGE = 5000; // Milliseconds before the open page reads again
const PV_SHOWN = 6;
let pvPage = null, // Null while the map shows
  pvDays = 14,
  pvChosen = '',
  pvAll = false,
  pvError = '',
  pvRead = 0,
  pvTicket = 0;

async function fetchProvider(force = false, params = {}) {
  if (!force && Date.now() - pvRead < PV_AGE) return;
  const id = ++pvTicket;
  pvRead = Date.now();
  try {
    const data = await request('provider', { days: pvDays, ...(pvChosen === '' ? {} : { provider: pvChosen === '-' ? '' : pvChosen }), ...params });
    if (id !== pvTicket || view !== 'map' || !pvPage) return;
    if (!Array.isArray(data?.spells)) throw Error('The history is unavailable.');
    pvPage = data;
    pvError = '';
  } catch (e) {
    if (id !== pvTicket || view !== 'map' || !pvPage) return;
    pvError = e.message;
  }
  drawMap(!force);
}
function openProvider() {
  pvPage = {};
  pvAll = false;
  pvError = '';
  fetchProvider(true);
}
function closeProvider() {
  pvTicket++;
  pvPage = null;
}

const pvName = (d) => mapShort(d.providers.find((p) => p.key === d.provider)?.name || '') || 'your provider';
const pvBeyond = (d) => d.spells.filter((s) => s.place === 'beyond');
const pvMs = (ms) => `${N(Math.round(ms))} ms`;
const pvClock = (t) => ts(t, false, false);
const pvHour = (hour) => `${String(hour).padStart(2, '0')}:00`;
const pvDate = (t, options = { month: 'short', day: 'numeric' }) => new Date(t * 1000).toLocaleDateString('en-US', options);
function pvLong(seconds) {
  if (seconds < 90) return `${N(Math.max(1, Math.round(seconds)))} sec`;
  const minutes = Math.round(seconds / 60);
  const [days, hours] = [Math.floor(minutes / 1440), Math.floor((minutes % 1440) / 60)];
  return [days && plural(days, 'day'), hours && `${hours} h`, !days && minutes % 60 && `${minutes % 60} min`].filter(Boolean).join(' ');
}
const pvTimes = (n) => (n === 1 ? 'once' : n === 2 ? 'twice' : `${N(n)} times`);
// A spell that the latest round still belongs to
const pvGoing = (d, s) => d.status.phase === 'watching' && d.status.kind === s.kind && d.status.at >= s.last && d.status.at - s.last < 5;

function pvHeadline(d) {
  const { watched, unclear } = d.totals;
  const { down, slow } = pvClear(d) ? d.totals : unclear;
  const now = d.status.phase === 'watching' && d.status.kind !== 'fine' && d.spells.find((s) => pvGoing(d, s));
  if (now) return now.kind === 'down' ? 'Your internet is down' : 'Your internet is slow right now';
  if (!watched) return d.enabled ? 'Recording has started' : 'Nothing recorded yet';
  const span = `in the last ${d.days} days`;
  if (down.count) return `Your internet went down ${pvTimes(down.count)} ${span}`;
  if (slow.count) return `Your internet was slow ${pvTimes(slow.count)} ${span}`;
  return watched < 86400 ? 'No trouble so far' : `No trouble beyond your router ${span}`;
}
const pvAny = (part) => part.down.count + part.slow.count;
const pvClear = (d) => pvAny(d.totals) > 0 || !pvAny(d.totals.unclear);
function pvAbout(d) {
  const { watched, unclear } = d.totals;
  const clear = pvClear(d);
  const { down, slow } = clear ? d.totals : unclear;
  if (!watched) return d.enabled ? 'Trouble appears here once it lasts a moment.' : 'Turn the history on to see how steady your internet is.';
  const parts = [down.count && `${pvLong(down.seconds)} without internet`, slow.count && `${pvLong(slow.seconds)} slow`].filter(Boolean);
  if (!parts.length) return `Watched for ${pvLong(watched)}.`;
  const doubt = !clear ? ' Your router doesn’t answer test messages, so this may have begun at home.' : pvAny(unclear) ? ` ${N(pvAny(unclear))} more may have begun at home.` : '';
  return `${parts.join(' and ')}${clear ? ' beyond your router' : ''}, out of ${pvLong(watched)} watched.${clear && d.gathered ? ` ${pvGathered(d)}` : ''}${doubt}`;
}
function pvGathered(d) {
  const g = d.gathered;
  return g ? `${g.share > 0.99 ? 'It all' : `${Math.round(g.share * 100)}% of it`} came between ${pvHour(g.start)} and ${pvHour(g.end)}.` : '';
}
function pvStatus(d) {
  const { phase, ms, provider } = d.status;
  if (!d.enabled) return 'Not recording';
  if (!d.live) return 'Paused with Sillage';
  return {
    settling: 'Waiting a minute for the connection to settle',
    finding: 'Finding your router and provider',
    offline: `Waiting for ${windowsHost ? 'this PC' : 'this Mac'} to be online`,
    confirming: 'Waiting for your provider to answer, to be sure this is the network from before',
    waiting: 'Waiting for your apps to use the internet',
    tunnel: 'On hold while a VPN is on',
    unseen: 'This network doesn’t answer test messages. Trying again in a few minutes',
    watching: `Recording${provider ? ` ${mapShort(provider)}` : ''}${ms ? `, latest answer ${pvMs(ms)}` : ''}`,
  }[phase] || 'Starting';
}

function providerPage() {
  const d = pvPage;
  const back = btn('pvClose', 'Map', 'chevron-left', 'ckBack');
  const alert = pvError ? `<p class="mpNote" role="alert">${esc(pvError)}</p>` : '';
  if (!d.spells) return `<section class="mp pv">${back}${alert}${pvError ? btn('pvReload', 'Try again', 'refresh-cw') : '<div class="blank">Reading the history…</div>'}</section>`;
  if (!d.kept) return `<section class="mp pv">${back}${alert}${pvIntro('Provider history needs seven days of history', d.enabled ?
    'Checks are paused. They resume when you choose seven days in Settings.' : 'Choose seven days in Settings, then turn it on here.')}
    ${d.enabled ? btn('pvOff', 'Stop recording', 'x') : ''}
    ${btn('nav', 'Open Settings', 'settings-2', 'primary', 'settings')}</section>`;
  if (!d.enabled && !d.recorded) return `<section class="mp pv">${back}${alert}${pvIntro('How steady is your internet?', 'Keep a record of when it was slow or down, and whether that began at home or beyond your router.')}
    <div class="ckForm">${btn('pvOn', 'Start recording', 'activity', 'primary')}<p>${pvConsent}</p></div></section>`;
  return `<section class="mp pv">${back}
    <div class="mpHead"><div><h1>${esc(pvHeadline(d))}</h1><p>${esc(pvAbout(d))}</p></div>
      <div class="mpTools">${segments('pvDays', { 14: '14 days', 90: '90 days' }, d.days)}${pvBeyond(d).length ? btn('pvCopy', 'Copy for your provider', 'clipboard') : ''}</div></div>
    ${alert}${pvProviders(d)}${pvGrid(d)}${pvList(d)}
    <div class="pvFoot"><p class="${d.status.phase === 'watching' ? 'on' : ''}"><i></i>${esc(pvStatus(d))}</p>${d.enabled ? btn('pvOff', 'Stop recording', 'x') : btn('pvOn', 'Start recording', 'activity')}
      <p>${pvConsent}</p></div></section>`;
}
const pvConsent = 'While this is on, Sillage sends small test messages to your router, your provider and a few companies your apps already use, every 30 seconds, or every 5 seconds when something looks wrong. The record holds times, never sites or addresses.';
const pvIntro = (title, about) => `<div class="mpHead"><div><h1>${title}</h1><p>${about}</p></div></div>`;

// A laptop meets several providers. Each has its own record.
function pvProviders(d) {
  if (d.providers.length < 2) return '';
  return `<div class="ckChoices pvChoices" role="group" aria-label="Provider">${d.providers
    .slice(0, 8)
    .map((p) => btn('pvPick', mapShort(p.name) || 'Unknown provider', '', '', p.key || '-', `aria-pressed="${p.key === d.provider}"`))
    .join('')}</div>`;
}

const pvPart = (first, last, from, to) => {
  const [a, b] = [Math.max(first, from), Math.min(last, to)];
  return b < a || (b === a && first !== last) ? null : `left:${((100 * (a - from)) / (to - from)).toFixed(3)}%;width:${((100 * (b - a)) / (to - from)).toFixed(3)}%`;
};
const pvKind = (s) => (s.place !== 'beyond' ? 'pvOther' : s.kind === 'down' ? 'pvDown' : 'pvSlow');
function pvGrid(d) {
  const { edges } = d;
  const rows = [];
  for (let i = edges.length - 2; i >= 0; i--) {
    if (d.days > 14 && edges[i + 1] <= d.since && rows.length >= 14) break; // Before the record began
    rows.push(pvDay(d, edges[i], edges[i + 1], rows.length));
  }
  const kinds = new Set(d.spells.map(pvKind));
  const label = `One row for each day. ${pvHeadline(d)}. ${pvAbout(d)}`;
  const names = { pvDown: 'Down', pvSlow: 'Slow', pvOther: 'At home or unclear' };
  return `<div class="pvGrid ${d.days > 14 ? 'pvDense' : ''}" role="img" aria-label="${esc(label)}">
    <div class="pvAxis"><span></span><div>${[0, 6, 12, 18].map((h) => `<span style="left:${(h / 24) * 100}%">${pvHour(h)}</span>`).join('')}</div><span></span></div>
    ${rows.join('')}</div>
    <p class="ckKey pvKey"><span><i class="pvSeen"></i>Watched</span>${Object.entries(names).filter(([kind]) => kinds.has(kind)).map(([kind, name]) => `<span><i class="${kind}"></i>${name}</span>`).join('')}</p>`;
}
function pvDay(d, from, to, index) {
  const spells = d.spells.filter((s) => s.last >= from && s.first < to);
  const seen = d.stretches.map(([a, b]) => pvPart(a, b, from, to)).filter(Boolean).map((style) => `<i class="pvSeen" style="${style}"></i>`).join('');
  const marks = spells.map((s) => [s, pvPart(s.first, s.last, from, to)]).filter(([, style]) => style)
    .map(([s, style]) => `<i class="${pvKind(s)}" style="${style}" title="${esc(`${pvWhen(s)}, ${pvKindName(s).toLowerCase()} for ${pvLong(s.last - s.first)}`)}"></i>`).join('');
  const lost = spells.filter((s) => pvKind(s) === 'pvDown').reduce((sum, s) => sum + Math.min(s.last, to) - Math.max(s.first, from), 0);
  const date = new Date(from * 1000);
  const name = d.days > 14 ? (index === 0 ? 'Today' : date.getDay() === 1 ? pvDate(from) : '') : index === 0 ? 'Today' : index === 1 ? 'Yesterday' : pvDate(from, { weekday: 'short', month: 'short', day: 'numeric' });
  return `<div class="pvDay"><span>${name}</span><div>${seen}${marks}</div><span>${lost && d.days <= 14 ? `${pvLong(lost)} down` : ''}</span></div>`;
}

const pvKindName = (s) => (s.kind === 'down' ? 'Down' : 'Slow');
const pvWhen = (s) => `${pvDate(s.first)}, ${pvClock(s.first)}${pvClock(s.first) === pvClock(s.last) ? '' : ` to ${pvDate(s.first) === pvDate(s.last) ? '' : pvDate(s.last) + ', '}${pvClock(s.last)}`}`;
// Say what the answers showed. The place is certain only as far as the router tells.
function pvWhy(s, isp, mine = 'Your', its = `The first router of ${isp}`) {
  const { place, stop } = s;
  const late = s.ms && s.usual && s.ms > s.usual * 1.25 ? `Answers took ${pvMs(s.ms)} instead of ${pvMs(s.usual)}.` : '';
  const lost = s.kind === 'slow' && s.lost >= 0.05 ? `${Math.round(s.lost * 100)}% of messages were lost.` : '';
  const facts = [late, lost].filter(Boolean).join(' ');
  if (place === 'app') return `${s.app} was filling the connection. ${facts}`.trim();
  if (place === 'home') return s.kind === 'down' ? `${mine} router didn’t answer either, so this began at home.` : `The delay began at home, before ${mine.toLowerCase()} router’s answer. ${facts}`.trim();
  if (place === 'either') return `${mine} router didn’t answer test messages, so this could be at home or beyond. ${facts}`.trim();
  if (s.kind === 'down') return stop === 'fine' ? `${its} answered. Nothing beyond it did.` : `${mine} router answered. ${stop === 'silent' ? `${its} didn’t, and nothing beyond it did.` : 'Nothing beyond it did.'}`;
  const where = { late: `${its} was late too.`, fine: `${its} was quick, so the delay began further in.`, silent: `${its} didn’t answer.` }[stop] || '';
  return [facts, where].filter(Boolean).join(' ') || `${mine} router was quick, but most companies behind it were late.`;
}
function pvList(d) {
  if (!d.spells.length) return '';
  const list = [...d.spells].reverse();
  const shown = pvAll ? list.slice(0, 200) : list.slice(0, PV_SHOWN);
  return `<h2 class="pvTitle">What happened</h2><table class="pvList"><thead><tr><th scope="col">When</th><th scope="col">What</th><th scope="col">How long</th><th scope="col">Details</th></tr></thead><tbody>${shown
    .map((s) => `<tr><th scope="row">${esc(pvWhen(s))}</th><td><i class="${pvKind(s)}"></i>${pvKindName(s)}</td><td>${pvGoing(d, s) ? `${pvLong(s.last - s.first)} so far` : pvLong(s.last - s.first)}</td><td>${esc(pvWhy(s, pvName(d)))}</td></tr>`)
    .join('')}</tbody></table>
    ${list.length > PV_SHOWN ? btn('pvMore', pvAll ? 'Show fewer' : `Show all ${N(list.length)}`, '', '', '', `aria-expanded="${pvAll}"`) : ''}`;
}

// Plain text, ready for a message to the provider.
function pvText(d) {
  const { down, slow, watched } = d.totals;
  // The offset can change within the record, so every time names its own.
  const zone = (t) => new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' }).formatToParts(new Date(t * 1000)).find((p) => p.type === 'timeZoneName').value;
  const [first, gathered] = [Math.max(d.edges[0], d.since), pvGathered(d)];
  const total = [down.count && `Down ${pvTimes(down.count)}, ${pvLong(down.seconds)} in all.`, slow.count && `Slow ${pvTimes(slow.count)}, ${pvLong(slow.seconds)} in all.`, gathered].filter(Boolean).join(' ');
  const rows = pvBeyond(d).map((s) => `${pvWhen(s)} ${zone(s.first)}: ${pvKindName(s).toLowerCase()} for ${pvLong(s.last - s.first)}. ${pvWhy(s, pvName(d), 'My', 'Your first router')}`);
  return [`Internet connection record${pvName(d) === 'your provider' ? '' : `: ${pvName(d)}`}`, `${pvDate(first)} to ${pvDate(d.now, { month: 'short', day: 'numeric', year: 'numeric' })}, watched for ${pvLong(watched)} with Sillage.`, total,
    'Test messages went out at least every 30 seconds. Trouble that began at home, or may have, is left out.', '', ...rows].join('\n');
}

function pvAction(a, v) {
  if (a === 'pvCopy') return request('copy', { text: pvText(pvPage) }).then(() => toast('History copied.'), (e) => toast(e.message));
  if (a === 'pvOpen') {
    if (view !== 'map' || checkData) go('map'); // Settings and the command list open it too.
    openProvider();
  }
  if (a === 'pvClose') {
    closeProvider();
    fetchMap(true);
  }
  if (a === 'pvMore') pvAll = !pvAll;
  if (a === 'pvDays') pvDays = +v;
  if (a === 'pvPick') pvChosen = v;
  if (a === 'pvOn' || a === 'pvOff') fetchProvider(true, { enabled: a === 'pvOn' });
  if (['pvDays', 'pvPick', 'pvReload'].includes(a)) fetchProvider(true);
  return drawMap();
}
