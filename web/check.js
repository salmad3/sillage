// "Is something slow?" opens from the map. It asks before it sends anything,
// then shows every answer that led to its conclusion.
const checkActions = new Set(['checkOpen', 'checkClose', 'checkFor', 'checkStart', 'checkStop', 'checkAgain', 'checkCopy']);
const CHECK_SLOTS = 24;
let checkData = null, // Null while the map shows
  checkChoices = null,
  checkFor = '',
  checkError = '',
  checkTicket = 0,
  checkTimer = 0;

async function fetchCheck(params = {}) {
  const id = ++checkTicket;
  clearTimeout(checkTimer);
  try {
    const data = await request('check', params);
    if (id !== checkTicket || view !== 'map' || !checkData) return;
    if (!Array.isArray(data?.tracks)) throw Error('The check is unavailable.');
    checkChoices = data.choices || checkChoices;
    if (data.choices && !data.choices.some((c) => c.key === checkFor)) checkFor = ''; // Not used lately
    // Opening the page asks again instead of showing an old answer.
    checkData = params.choices && data.phase === 'done' ? { phase: '', tracks: [] } : data;
    checkError = '';
    if (checkBusy()) checkTimer = setTimeout(() => fetchCheck(), 400);
  } catch (e) {
    if (id !== checkTicket || view !== 'map' || !checkData) return;
    if (checkBusy()) request('check', { stop: true }).catch(() => {});
    checkError = e.message;
    checkData = { phase: '', tracks: [] };
  }
  drawMap();
}
const checkBusy = () => ['routes', 'answers'].includes(checkData?.phase);
function openCheck(company = '') {
  checkFor = company;
  checkError = '';
  checkData = { phase: '', tracks: [] };
  fetchCheck({ choices: true });
}
function closeCheck() {
  if (checkBusy()) request('check', { stop: true }).catch(() => {});
  checkTicket++;
  clearTimeout(checkTimer);
  checkSay('');
  checkData = null;
}

const checkName = (key) => mapShort(checkData.tracks.find((t) => t.key === key)?.name || checkChoices?.find((c) => c.key === key)?.name || 'This company');
const checkList = (names) => new Intl.ListFormat('en').format(names);

// Say where the delay is, how the answers show it, and what to try.
function checkVerdict(d) {
  const ends = d.tracks.filter((t) => t.kind === 'company');
  const heard = ends.filter((t) => t.state !== 'mute');
  const stop = (kind) => d.tracks.find((t) => t.kind === kind);
  const isp = stop('provider') ? mapShort(stop('provider').name) : '';
  const routerState = stop('router')?.state || 'mute';
  const chosen = d.chosen ? checkName(d.chosen) : '';
  const others = d.slow.filter((key) => key !== d.chosen).map(checkName);
  const usually = heard.every((t) => t.usual) ? 'as usual' : 'quickly'; // A new history knows no usual times yet.
  const rest = others.length ? `Most other companies answer ${usually}, but ${checkList(others)} ${others.length === 1 ? 'is' : 'are'} slow too.` : `Other companies answer ${usually}.`;
  const late = `${N(d.slow.length)} of ${plural(heard.length, 'company', 'companies')}`;
  const own = checkBusyApp(d.busy);
  const unclear = d.tunnel ? 'A VPN is on, so the check can’t tell your home, your provider and the VPN apart.'
    : `Your router ${routerState === 'mute' ? 'ignores test messages' : 'answered only some test messages'}, so the check can’t tell your home from your provider.`;
  const found = {
    home: ['The delay is at home', `Your router answers late, and so do ${late} behind it.`, 'Move closer to the router or restart it. With a cable, try another port.'],
    app: [`${d.busy?.app} ${d.busy?.share >= 0.7 ? 'is' : 'may be'} filling your connection`, `${own}. Meanwhile, ${late} answered late.`, 'Pause it for a moment, then check again.'],
    provider: [`The delay is at ${isp}`, `Your router answers quickly. The first router of ${isp} doesn’t, and neither do ${late} behind it.`, 'Restart your modem. If it stays slow, copy the results for your provider.'],
    past: ['The delay is beyond your router', `Your router answers quickly, but ${late} behind it answer late. ${stop('provider')?.state === 'fine' ? `The first router of ${isp} is quick too, so the delay starts further in.` : 'Your provider’s own routers didn’t say where it starts.'}`, 'Restart your modem. If it stays slow, copy the results for your provider.'],
    either: ['The delay is on your side', `${late} answer late. ${unclear}`, d.tunnel ? 'Turn the VPN off for a moment, then check again.' : 'Move closer to the router or restart it, then check again.'],
    them: [`The delay is at ${chosen}`, `${rest} The cause is ${chosen} or a network just before it.`, 'Nothing at home will speed it up. Try again later.'],
    some: [`Only ${checkList(others)} ${others.length === 1 ? 'is' : 'are'} slow`, `Other companies answer ${usually}, so your own connection is fine.`, ''],
    unsure: [`${checkList(d.slow.map(checkName))} ${d.slow.length === 1 ? 'is' : 'are'} slow`, heard.length - d.slow.length < 2 ? 'Too few other companies answered to tell where the delay is.' : `The others answer ${usually}, which doesn’t point to one place.`, heard.length - d.slow.length < 2 ? 'Use a few other sites, then check again.' : 'Check again in a moment.'],
    unseen: [`${chosen} can’t be checked`, `It ignores test messages. ${rest}`, ''],
    beyond: [`The way to ${chosen} is clear`, `Its answers arrive ${usually}.${others.length ? ` ${checkList(others)} ${others.length === 1 ? 'is' : 'are'} slow.` : ''} If it still feels slow, its own servers are the likely place, and only it can fix those.`, ''],
    clear: ['Nothing is slow right now', `${plural(heard.length, 'company', 'companies')} answered ${usually}.`, 'If something still feels slow, choose that company and check again.'],
    gone: [`${windowsHost ? 'This PC' : 'This Mac'} is offline`, 'It had no network connection when the check ended.', 'Check your Wi-Fi or cable.'],
    offline: ['The internet doesn’t answer', routerState === 'fine' ? 'Your router does, so the break is after it.' : `Nothing answers ${windowsHost ? 'this PC' : 'this Mac'}, including your router.`,
      routerState === 'fine' ? 'Restart your modem, or ask your provider about an outage.' : 'Check your Wi-Fi or cable.'],
    blocked: ['This network blocks the check', 'Your apps get through, but no test message came back. Networks at work, in hotels and behind some VPNs do this.', ''],
  }[d.place];
  // An app can use most of the connection without holding anything up.
  const extra = own && !d.slow.length && ['clear', 'beyond'].includes(d.place) ? ` ${own}, and nothing else has to wait for it.` : '';
  return { title: found[0], about: found[1] + extra, advice: found[2] };
}
function checkBusyApp(busy) {
  if (!busy) return '';
  const share = busy.share ? `, about ${Math.min(100, Math.round(busy.share * 100))}% of the fastest rate on record` : '';
  return `${busy.app} is ${busy.way === 'up' ? 'sending' : 'receiving'} ${rate(busy.rate)}${share}`;
}

// The page is drawn again with every answer, so a separate line speaks to screen readers.
function checkSay(text) {
  let line = el('ckSay');
  if (!line) {
    line = document.body.appendChild(document.createElement('div'));
    line.id = line.className = 'ckSay';
    line.setAttribute('role', 'status');
  }
  if (line.textContent !== text) line.textContent = text;
}

function checkPage() {
  const d = checkData;
  const again = d.phase === 'done';
  const text = d.error ? { title: 'The check could not run', about: d.error, advice: '' }
    : again ? checkVerdict(d)
      : checkBusy() ? { title: d.chosen ? `Checking ${checkName(d.chosen)}…` : 'Checking your connection…', about: d.phase === 'routes' ? 'Finding your router and provider.' : 'Timing the answers.', advice: '' }
        : { title: 'Is something slow?', about: 'Find out whether the delay is at home, at your provider or with one company.', advice: '' };
  const tools = again ? `${d.error ? '' : btn('checkCopy', 'Copy results', 'clipboard')}${btn('checkOpen', 'Choose another', '', '', checkFor)}${btn('checkAgain', 'Check again', 'refresh-cw')}` : checkBusy() ? btn('checkStop', 'Stop', 'x') : '';
  checkSay(again || checkBusy() ? `${text.title}. ${text.about}` : '');
  return `<section class="mp ck">${btn('checkClose', 'Map', 'chevron-left', 'ckBack')}
    <div class="mpHead"><div><h1>${esc(text.title)}</h1><p>${esc(text.about)}</p>${text.advice ? `<p class="ckTry">${esc(text.advice)}</p>` : ''}</div><div class="mpTools">${tools}</div></div>
    ${checkError ? `<p class="mpNote" role="alert">${esc(checkError)}</p>` : ''}
    ${again || checkBusy() ? checkRows(d) : checkForm()}</section>`;
}

function checkForm() {
  if (!checkChoices) return checkError ? btn('checkOpen', 'Try again', 'refresh-cw', '', checkFor) : '<div class="blank">Reading recent traffic…</div>';
  if (!checkChoices.length) return `<div class="mpEmpty">${icon('route')}<p>Use the internet for a moment, then come back.</p></div>`;
  const listed = checkChoices.slice(0, 12);
  const extra = checkChoices.find((c) => c.key === checkFor && !listed.includes(c));
  const options = [{ key: '', name: 'Everything' }, ...(extra ? [extra] : []), ...listed];
  return `<div class="ckForm"><h2 id="ckAsk">What feels slow?</h2>
    <div class="ckChoices" role="group" aria-labelledby="ckAsk">${options.map((c) => btn('checkFor', mapShort(c.name), '', '', c.key, `aria-pressed="${c.key === checkFor}"`)).join('')}</div>
    ${btn('checkStart', 'Start the check', 'activity', 'primary')}
    <p>Takes about 15 seconds. It sends small test messages to up to six companies that your apps already use.</p></div>`;
}

function checkRows(d) {
  if (!d.tracks.length) return '';
  const blamed = { home: 'router', provider: 'provider', them: 'company', some: 'company' }[d.place];
  // One scale for all rows, so that the bars can be compared.
  const top = cl(Math.max(80, ...d.tracks.flatMap((t) => [(t.usual || 0) * 1.6, ...t.ticks.map((ms) => ms || 0)])), 80, 600);
  const group = { router: 'Home', provider: 'Provider', company: 'Companies' };
  return `<ul class="ckRows">${d.tracks.map((t, i) => {
    const first = d.tracks[i - 1]?.kind !== t.kind;
    return checkRow(t, first ? group[t.kind] : '', first && blamed === t.kind, top, d.phase === 'done');
  }).join('')}</ul>${d.phase === 'done' ? `<p class="ckKey"><span><i></i>Answer</span><span><i class="late"></i>Late</span><span><i class="lost"></i>Lost</span>${d.tracks.some((t) => t.usual) ? '<span><i class="usual"></i>Usual</span>' : ''}<span class="ckAt">Checked at ${ts(d.at)}. Higher bars took longer.</span></p>` : ''}`;
}

function checkMiddle(ticks) {
  const heard = ticks.filter((ms) => ms !== null).sort((a, b) => a - b);
  return heard.length ? heard[Math.floor((heard.length - 1) / 2)] : null;
}
const checkMs = (ms) => (ms === null ? '—' : `${ms.toFixed(ms < 10 ? 1 : 0)} ms`);
function checkFacts(t) {
  const lost = t.ticks.filter((ms) => ms === null).length;
  return [t.usual ? `usually ${checkMs(t.usual)}` : '', t.own ? 'from your own connections' : lost && lost < t.ticks.length ? `${N(lost)} of ${N(t.ticks.length)} lost` : ''].filter(Boolean).join(', ');
}
function checkRow(t, label, blamed, top, done) {
  const state = done ? { fine: 'Fine', slow: 'Slow', mute: 'No answer' }[t.state] : '';
  const middle = checkMs(checkMiddle(t.ticks));
  const name = mapShort(t.name);
  const facts = checkFacts(t);
  return `<li class="${done ? t.state : ''} ${blamed ? 'blamed' : ''}" aria-label="${esc([name, state, middle, facts].filter(Boolean).join(', '))}">
    <span class="ckGroup">${label}</span><b class="clip" title="${esc(t.name)}">${esc(name)}</b>${checkBars(t, top)}
    <span class="ckTime"><b>${middle}</b><small>${esc(facts)}</small></span><em>${state}</em></li>`;
}
function checkBars(t, top) {
  const step = t.kind === 'company' && !t.own ? 1 : 2; // Routers are asked half as often.
  const tall = 40;
  const y = (ms) => tall - Math.max(3, Math.min(1, ms / top) ** 0.6 * (tall - 4)); // Keeps quick answers visible
  const ticks = t.ticks.slice(-CHECK_SLOTS / step);
  const late = t.late.slice(-CHECK_SLOTS / step);
  return `<svg class="ckBars" viewBox="0 0 ${CHECK_SLOTS * 10} ${tall}" preserveAspectRatio="none" aria-hidden="true">${t.usual ? `<path class="usual" d="M0 ${y(t.usual).toFixed(1)}H${CHECK_SLOTS * 10}"/>` : ''}${ticks
    .map((ms, i) => (ms === null ? `<rect class="lost" x="${i * step * 10 + 3}" y="2" width="4" height="${tall - 2}"/>` : `<rect class="${late[i] ? 'late' : ''}" x="${i * step * 10 + 3}" y="${y(ms).toFixed(1)}" width="4" height="${(tall - y(ms)).toFixed(1)}"/>`))
    .join('')}</svg>`;
}

// Plain text, ready for a message to the provider.
function checkText(d) {
  const text = checkVerdict(d);
  const rows = d.tracks.map((t) => {
    const facts = checkFacts(t);
    return `${mapShort(t.name)}: ${checkMs(checkMiddle(t.ticks))}${facts ? ` (${facts})` : ''}, ${{ fine: 'fine', slow: 'slow', mute: 'no answer' }[t.state]}`;
  });
  return [`${text.title}. ${text.about}`, `Checked ${ts(d.at, true)} with Sillage. Round trips, middle value:`, ...rows].join('\n');
}

function checkAction(a, v) {
  if (a === 'checkCopy') return request('copy', { text: checkText(checkData) }).then(() => toast('Results copied.'), (e) => toast(e.message));
  if (a === 'checkOpen') openCheck(v);
  if (a === 'checkFor') checkFor = v;
  if (a === 'checkClose') {
    closeCheck();
    fetchMap(true);
  }
  if (a === 'checkStop') {
    checkData = { phase: '', tracks: [] };
    fetchCheck({ stop: true, choices: true });
  }
  if (a === 'checkStart' || a === 'checkAgain') {
    checkData = { phase: 'routes', tracks: [], chosen: checkFor };
    fetchCheck({ start: true, company: checkFor });
  }
  return drawMap();
}
