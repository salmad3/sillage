// What each app did today that it had not done before. Every row lines up with
// the same two weeks, so a contact that lasted looks different from a single one.
const changeActions = new Set(['changeDay', 'changeList', 'changeReload', 'changeRecords']);
const CHANGE_AGE = 60000; // Milliseconds before the open page reads again
let changeData = null,
  changeDay = null,
  changeError = '',
  changeLists = new Set(),
  changeRead = 0,
  changeTicket = 0;

// The engine counts days from year 1. Format them without a time zone.
const dayDate = (day) => new Date((day - 719163) * 86400000);
const dayText = (day, options) => dayDate(day).toLocaleDateString('en-US', { timeZone: 'UTC', ...options });
const dayName = (day) => dayText(day, { weekday: 'long', month: 'long', day: 'numeric' });
function changeWhen(d) {
  return d.day === d.today ? 'today' : d.day === d.today - 1 ? 'yesterday' : 'on ' + dayText(d.day, { month: 'long', day: 'numeric' });
}

async function fetchChanges(force = false) {
  if (!force && Date.now() - changeRead < CHANGE_AGE) return;
  const id = ++changeTicket;
  changeRead = Date.now();
  try {
    const data = await request('changes', changeDay ? { day: changeDay } : {});
    if (id !== changeTicket || view !== 'changes') return;
    if (!Array.isArray(data?.changed)) throw Error('The record is unavailable.');
    if (!force && !changeError && JSON.stringify(data) === JSON.stringify(changeData)) return;
    changeData = data;
    changeError = '';
  } catch (e) {
    if (id !== changeTicket || view !== 'changes') return;
    changeError = e.message;
    changeDay = null;
  }
  drawChanges();
}

function drawChanges() {
  if (view !== 'changes') return;
  const focus = document.activeElement?.closest?.('.ch [data-act]');
  const key = focus && [focus.dataset.act, focus.dataset.val];
  const top = el('content').scrollTop;
  el('content').innerHTML = dailyChanges();
  el('content').scrollTop = top;
  if (key)
    Array.from(document.querySelectorAll('.ch [data-act]'))
      .find((n) => n.dataset.act === key[0] && n.dataset.val === key[1])
      ?.focus({ preventScroll: true });
}

function dailyChanges() {
  if (changeError)
    return panel(
      unreadable('Changes unavailable', changeError, 'triangle-alert') + btn('changeReload', 'Try again', 'refresh-cw'),
    );
  if (!changeData) return panel('<div class="blank">Reading the record…</div>');
  const d = changeData;
  if (!d.kept)
    return `<section class="ch chEmpty"><div>${icon('calendar-days')}<h2>Changes need seven days of history</h2>
      <p>Sillage learns what is normal for each app from its earlier days.</p>
      ${btn('nav', 'Open Settings', 'settings-2', 'primary', 'settings')}</div></section>`;
  return `<section class="ch"><div class="chHead"><div>
      <h1>${esc(changeHeadline(d))}</h1><p>${changeBasis(d)}</p></div>${changeDays(d)}</div>
    ${d.changed.map((row) => changeRow(row, d)).join('')}
    ${changeRest(d)}
    <p class="chNote">Names show who runs each network. A site or app on it can belong to someone else.</p></section>`;
}
const changeLearning = (d) =>
  !d.changed.length && !d.system.length && !d.usual.length && !d.roaming.length && (d.learning.length > 0 || d.history < d.learn);
function changeHeadline(d) {
  const when = changeWhen(d);
  if (d.changed.length)
    return (d.changed.length === 1 ? '1 app' : N(d.changed.length) + ' apps') + ' did something new ' + when;
  if (!d.watched && !d.learning.length) return 'No record ' + (d.day < d.today - 1 ? 'for ' + dayText(d.day, { month: 'long', day: 'numeric' }) : 'for ' + when);
  return changeLearning(d) ? 'Learning what’s normal' : 'Nothing new ' + when;
}
function changeSpan(seconds) {
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) return 'less than a minute';
  const hours = Math.floor(minutes / 60);
  return [hours && hours + ' h', minutes % 60 && (minutes % 60) + ' min'].filter(Boolean).join(' ');
}
function changeBasis(d) {
  const watched = d.watched ? 'Watched for ' + changeSpan(d.watched) : 'Sillage was not running';
  if (d.watched && changeLearning(d))
    return esc(`${watched}. Changes appear once an app has been used on ${d.learn} earlier days, each watched for half an hour or more.`);
  const since = d.since && d.since < d.day ? ` Compared with the record since ${dayText(d.since, { month: 'long', day: 'numeric' })}.` : '';
  return esc(watched + '.' + since);
}

// The heading of the day columns is also the control that chooses a day.
function changeDays(d) {
  return `<div class="chDays" role="group" aria-label="Day">${d.days
    .map((row) => {
      const state = !row.watched ? 'No record' : row.changed ? plural(row.changed, 'app') + ' did something new' : row.judged ? 'Nothing new' : 'Still learning';
      const label = `${dayName(row.day)}. ${state}`;
      return `<button class="${row.day === d.day ? 'chosen' : ''} ${row.watched ? '' : 'off'}" data-act="changeDay"
        data-val="${row.day}" aria-pressed="${row.day === d.day}" aria-label="${esc(label)}" title="${esc(label)}">
        <span>${dayText(row.day, { weekday: 'narrow' })}</span><b>${dayText(row.day, { day: 'numeric' })}</b><i class="${row.changed ? 'hot' : ''}"></i></button>`;
    })
    .join('')}</div>`;
}

const changeContact = (place) =>
  place.key === 'local' ? 'a device on your network' : place.key === 'unlisted' ? 'an unlisted network' : place.name;
// Bytes of a day taken from saved sessions are unknown.
const changeBytes = (n) => (n === null ? '—' : byte(n));
function changeSentence(row) {
  if (row.kind === 'app') return 'Seen online for the first time';
  if (row.kind === 'upload') return 'Sent much more than usual';
  const total = row.places.length + row.more;
  const kind = row.places.some((place) => ['local', 'unlisted'].includes(place.key)) ? 'networks' : 'companies';
  // The order in time is certain. Whether the update is the cause is not.
  const after = row.order === 'after' ? ' after an update' : '';
  return total === 1
    ? `First recorded contact with ${changeContact(row.places[0])}${after}`
    : `Contacted ${N(total)} new ${kind}${after}`;
}
function changeUpload({ sent, usual }) {
  return `Sent ${byte(sent)} in all. ${usual < 1024 ? 'It usually sends almost nothing.' : 'About ' + byte(usual) + ' is typical for a day.'}`;
}
function changeRow(row, d) {
  const { update } = row;
  // The detailed history can be shorter than this record.
  const kept = d.today - d.day < Math.floor(S.retention / 86400);
  return `<article class="chRow"><div class="chWhat"><h2 class="clip" title="${esc(row.app)}">${esc(row.app)}</h2>
      <h3>${esc(changeSentence(row))}</h3>
      ${row.upload ? `<p>${esc(changeUpload(row.upload))}</p>` : ''}
      ${update ? `<p class="chUpdate">${icon('arrow-up-circle')}<span>Updated from ${esc(update.before)} to ${esc(update.after)}, ${ts(update.at, true, false)}${row.order === 'before' ? '. The new contact came first.' : ''}</span></p>` : ''}
      ${row.places.length ? changePlaces(row) : ''}
    </div><div class="chSide">${changeStrip(row, d)}
      ${kept ? `<div>${btn('changeRecords', 'Connections', 'arrow-up-right', '', row.app, `aria-label="Connections of ${esc(row.app)}"`)}</div>` : ''}</div></article>`;
}
function changePlaces(row) {
  return `<table class="chPlaces"><thead><tr><th scope="col">${row.kind === 'app' ? 'Contact' : 'New contact'}</th><th scope="col">First contact</th>
      <th scope="col">Received</th><th scope="col">Sent</th></tr></thead><tbody>${row.places
        .map(
          (place) => `<tr><th scope="row"><span class="clip" title="${esc(place.name)}">${esc(place.name)}</span></th>
          <td>${ts(place.first, false, false)}${row.order === 'mixed' && place.afterUpdate ? '<small>after the update</small>' : ''}</td>
          <td>${changeBytes(place.rx)}</td><td>${changeBytes(place.tx)}</td></tr>`,
        )
        .join('')}</tbody></table>${row.more ? `<p class="chExtra">${N(row.more)} more</p>` : ''}`;
}
const changeMarks = {
  used: 'used as usual',
  new: 'something new',
  again: 'the new contact again',
  idle: 'not used',
  off: 'no record',
};
function changeStrip(row, d) {
  const known = row.strip.some((mark) => mark.tx !== null);
  const most = Math.max(...row.strip.map((mark) => mark.tx || 0));
  const marks = row.strip.map(({ state, tx }, i) => {
    const quiet = state === 'idle' || state === 'off';
    const about = `${dayText(d.days[i].day, { month: 'short', day: 'numeric' })}, ${changeMarks[state]}${quiet || tx === null ? '' : ', ' + byte(tx) + ' sent'}`;
    const height = quiet ? '' : `style="height:${Math.max((tx / (most || 1)) * 100, 9).toFixed(1)}%"`;
    return `<i class="${state}" ${height} title="${esc(about)}"></i>`;
  });
  const count = (...states) => row.strip.filter((mark) => states.includes(mark.state)).length;
  const again = count('again');
  const text = `Used on ${N(count('used', 'new', 'again'))} of the last ${plural(row.strip.length, 'day')}${known ? `, sending at most ${byte(most)} to the internet in one` : ''}.${again ? ` The new contact came back on ${plural(again, 'later day')}.` : ''}`;
  return `<div class="chStrip" role="img" aria-label="${esc(text)}">${marks.join('')}</div>
    <p>${known ? 'Sent to the internet each day, at most ' + byte(most) : 'Days with network use'}</p>`;
}

// Apps without a finding still get an answer, one line per reason.
function changeRest(d) {
  const updated = [...d.usual, ...d.roaming].filter((row) => row.update && changeSameDay(row.update.at, d.day));
  const rest = d.usual.filter((row) => !updated.includes(row));
  const roaming = d.roaming.filter((row) => !updated.includes(row));
  const groups = [
    ['updated', 'Updated, nothing new', updated, (row) => `${row.app} ${row.update.before} → ${row.update.after}`],
    ['system', 'New in macOS services', d.system, (row) => `${row.app} · ${row.places.join(', ')}`],
    ['usual', 'As usual', rest],
    ['roaming', 'New companies most days', roaming],
    ['learning', 'Still learning', d.learning, (row) => row.app + (row.days ? ' · ' + plural(row.days, 'earlier day') : '')],
  ].filter(([, , list]) => list.length);
  if (!groups.length) return '';
  return `<div class="chRest">${groups
    .map(([key, label, list, text = (row) => row.app]) => {
      const open = changeLists.has(key);
      const shown = open ? list : list.slice(0, 6);
      return `<div><h2>${label}</h2><ul>${shown.map((row) => `<li>${esc(text(row))}</li>`).join('')}</ul>
        ${list.length > 6 ? btn('changeList', open ? 'Show fewer' : N(list.length - 6) + ' more', '', '', key, `aria-expanded="${open}" aria-label="${open ? 'Show fewer' : 'Show all'}: ${label}"`) : ''}</div>`;
    })
    .join('')}</div>`;
}
function changeSameDay(t, day) {
  const at = new Date(t * 1000);
  return Date.UTC(at.getFullYear(), at.getMonth(), at.getDate()) === dayDate(day).getTime();
}

function changeAction(a, v) {
  if (a === 'changeRecords') {
    hType = 'connections';
    if (!windowsHost) return go('history', 'all', v);
    // Windows adds a mark to one of two programs with the same name. Search for both.
    hSpan = S.retention;
    return go('history', 'all', '', v);
  }
  if (a === 'changeList') {
    changeLists = new Set(changeLists.has(v) ? [...changeLists].filter((key) => key !== v) : [...changeLists, v]);
    return drawChanges();
  }
  if (a === 'changeDay') changeDay = +v === changeData.today ? null : +v;
  return fetchChanges(true);
}
