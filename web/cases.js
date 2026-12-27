// One shared investigation for queue groups, reviewed notes and monitor entries.
// The rendered result is bound to the exact event, even across live refreshes.
let caseState = null;
const caseTypes = {
  transport: 'Connection check',
  spread: 'Public IPs',
  burst: 'Upload spike',
  upload: 'Transfer',
  ram: 'Memory',
  cpu: 'CPU',
  listen: 'Listening port',
  first: 'First connection',
};
const caseDialog = document.createElement('dialog');
caseDialog.id = 'caseDialog';
caseDialog.setAttribute('aria-label', 'Event investigation');
document.body.append(caseDialog);
const caseHost = () => (caseDialog.open ? el('caseDetached') : el('caseInline'));
const caseSame = (a, b) => a && b && a.id === b.id && a.t === b.t && a.app === b.app;
const caseCoverage = (w) => Math.min(100, Math.floor((100 * w.coverage) / 60 + 0.2));
const amount = (n) => (n == null ? '—' : N(n));
const caseButton = (act, text, v = '', title = '') =>
  btn(act, text, '', 'caseAction', v, title ? 'title="' + esc(title) + '"' : '');
function closeCase() {
  const restore = caseDialog.open && inQueue() && reviewGroup();
  caseState = null;
  if (caseDialog.open) caseDialog.close();
  caseDialog.replaceChildren();
  if (restore)
    queueMicrotask(() => {
      if (inQueue() && reviewGroup() && !caseDialog.open) beginCase(reviewGroup());
    });
}
caseDialog.addEventListener('cancel', (e) => {
  e.preventDefault();
  closeCase();
});
caseDialog.addEventListener('click', (e) => {
  if (e.target === caseDialog) closeCase();
});
function caseMain(g) {
  return (
    ['burst', 'transport', 'listen', 'spread', 'upload', 'ram', 'cpu', 'first']
      .map((k) => g.notes.find((n) => n.kind === k))
      .find(Boolean) || g.notes[0]
  );
}
function newCase(note, group = null) {
  return {
    note,
    key: group?.key,
    group,
    tab: 'brief',
    detail: null,
    error: '',
    pending: false,
    filter: 'all',
    expanded: null,
    signatures: new Map(),
  };
}
function beginCase(g) {
  if (caseDialog.open || !el('caseInline')) return;
  const old = caseState;
  if (!old || old.key !== g.key || !g.notes.some((n) => caseSame(old.note, n)))
    caseState = newCase(caseMain(g), g);
  else old.group = g;
  const c = caseState;
  const stale =
    c.detail &&
    (S.now - c.detail.asOf >= 25 || (c.note.t - 120 < S.now - S.retention && S.now > c.detail.asOf));
  if ((!c.detail || stale) && !c.pending) loadCase(c);
  else drawCase(c);
}
async function loadCase(c) {
  c.pending = true;
  c.error = '';
  drawCase(c);
  const n = c.note;
  try {
    const d = await request('eventDetail', { note: n.id, time: n.t, app: n.app });
    if (!caseSame(n, d.note) || (d.findings && (d.schema !== 'sillage.investigation/v1' ||
       d.kind !== 'alert' || d.anchor.note !== n.id || d.anchor.app !== n.app || d.anchor.t !== n.t)))
      throw Error('Event changed. Refresh Review.');
    ivCheckSaved(d);
    c.detail = d;
    c.note = d.note;
  } catch (e) {
    c.error = e.message;
  } finally {
    c.pending = false;
    if (caseState === c) drawCase(c);
  }
}
function detachedCase(n) {
  if (!n) return;
  caseState = newCase(n);
  caseDialog.innerHTML = `<section><div class="cfDialogHead"><div><small>Event investigation · ${ts(n.t, true)}</small><h1>${esc(n.app)}</h1></div>${btn('caseClose', '', 'x', 'ghost', '', 'aria-label="Close investigation"')}</div><div class="cf" id="caseDetached"></div></section>`;
  if (!caseDialog.open) caseDialog.showModal();
  caseDialog.scrollTop = 0;
  loadCase(caseState);
}
function caseHeader(c) {
  const d = c.detail,
    n = c.note,
    g = c.group;
  const choices =
    g?.notes.length > 1
      ? `<div class="cfSwitch" role="group" aria-label="Select recorded event">${g.notes.map((note) => btn('casePick', (caseTypes[note.kind] || 'Event') + ' · ' + ts(note.t), '', '', note.id, `aria-pressed="${n.id === note.id}"`)).join('')}</div>`
      : '';
  const tabs = {
    brief: 'Summary',
    nets: 'Destinations',
    ...(d?.browser ? { origins: 'Request sources' } : {}),
    processes: 'Processes',
    ...(g ? { window: 'Wider view' } : {}),
  };
  return (
    choices +
    `<div class="cfBar" role="group" aria-label="Investigation sections">${Object.entries(tabs)
      .map(([key, label]) => btn('caseTab', label, '', '', key, `aria-pressed="${c.tab === key}"`))
      .join(
        '',
      )}${btn('caseReload', '', 'refresh-cw', 'ghost', '', 'aria-label="Refresh this investigation" title="Refresh this investigation" ' + (c.pending ? 'disabled' : ''))}</div>`
  );
}
function drawCase(c) {
  const target = caseHost();
  if (!target || c !== caseState) return;
  const d = c.detail;
  const focus = target.contains(document.activeElement) ? document.activeElement : null;
  if (el('groupWindow') && c.group) el('groupWindow').hidden = c.tab !== 'window';
  let content = c.error
    ? `<p role="alert">${esc(c.error)} ${caseButton('caseReload', 'Try again')}</p>`
    : !d
      ? '<p role="status">Reconstructing activity from local samples…</p>'
      : c.tab === 'brief'
        ? caseBrief(d)
        : c.tab === 'nets'
          ? caseNetworks(c)
          : c.tab === 'origins'
            ? caseSources(d)
            : c.tab === 'processes'
              ? caseProcesses(c)
              : '';
  target.innerHTML = caseHeader(c) + content + (d && c.tab !== 'window' ? caseFoot(d, c) : '');
  if (focus)
    [...target.querySelectorAll('button')]
      .find((b) => b.dataset.act === focus.dataset.act && b.dataset.val === focus.dataset.val)
      ?.focus({ preventScroll: true });
}
function caseFoot(d, c) {
  return `<div class="cfFoot">${caseButton('caseTimeline', 'Open timeline ↗')}<span>Read at ${ts(d.asOf)} · ${d.scope === 'All' ? 'All sockets' : 'Public IP traffic'}</span></div>`;
}
function cfSpan(seconds) {
  const n = Math.floor(seconds);
  return !n ? '0s' : (n >= 60 ? Math.floor(n / 60) + 'm ' : '') + (n % 60 ? (n % 60) + 's' : '');
}
function caseMoreCoverage(d) {
  return d.saved && !d.saved.limited && d.saved.coverage > d.during.coverage;
}
function caseCompare(d) {
  const windows = [d.before, d.during, d.after];
  const maximum = Math.max(...windows.map((w) => w.rx + w.tx), 1);
  const detail = [];
  if (caseMoreCoverage(d))
    detail.push('The snapshot covers more of this minute than the remaining connection records.');
  if (d.during.good) {
    detail.push(N(d.during.visible) + ' visible IPs', N(d.during.active) + ' moved data');
    detail.push(d.during.new == null ? 'New IP comparison unavailable'
      : N(d.during.new) + ' new to this app since ' + ts(d.historyStart, true, false));
  } else if (!detail.length) detail.push('No retained socket measurements in the flagged minute.');
  if (d.during.coverage < 54 || !d.during.endValid) detail.push('Incomplete detail');
  if (d.after.end > d.asOf) detail.push('Follow-up in progress');
  return `<div class="cfCaption"><h3>${d.scope === 'All' ? 'All sockets' : 'Public IPs'} · 60-second windows</h3><small>${N(d.during.good)} of ${N(d.during.samples)} polls with detail</small></div>
    <div class="cfMatrix" role="group" aria-label="Traffic comparison over three consecutive minutes">
      <div class="cfCols cfKey"><span>Period</span><span>Active</span><span>New</span><span>Received</span><span>Sent</span><span>Detail</span><span class="cfScale">Total volume</span></div>
      ${windows
        .map((w, i) => {
          const has = !!w.good,
            l = ['Before', 'At flag', 'After'][i];
          return `<div class="cfCols ${i === 1 ? 'cfSelected' : ''}" title="${ts(w.start)} – ${ts(w.end)} · ${has ? N(w.visible) + ' visible addresses' : 'No socket detail'}">
          <span>${l}</span><span>${has ? N(w.active) : '—'}</span><span>${has ? amount(w.new) : '—'}</span><span>${has ? byte(w.rx, false, true) : '—'}</span><span>${has ? byte(w.tx, false, true) : '—'}</span><span>${caseCoverage(w)}%</span>
          <span class="cfVolume" aria-hidden="true"><i style="width:${(100 * w.rx) / maximum}%"></i><i style="width:${(100 * w.tx) / maximum}%"></i></span></div>`;
        })
        .join('')}
    </div>
    <small class="cfSmall">${detail.join(' · ')}</small>`;
}
function caseGroups(peers) {
  const networks = new Map();
  for (const p of peers) {
    const key = String(p.route?.asn || p.scope);
    let a = networks.get(key);
    if (!a) {
      a = {
        key,
        name: p.route?.name || (p.scope === 'Internet' ? 'Unmapped network' : p.scope),
        asn: p.route?.asn,
        peers: [],
        rx: 0,
        tx: 0,
        arrived: 0,
        newCount: 0,
        last: 0,
        post: 0,
        postTx: 0,
      };
      networks.set(key, a);
    }
    a.peers.push(p);
    a.tx += p.tx;
    a.rx += p.rx;
    a.arrived += +p.arrived;
    a.newCount += +(p.new === true);
    a.last = Math.max(a.last, p.lastByte || 0);
    a.post = Math.max(a.post, p.followLast || 0);
    a.postTx += p.followTx;
  }
  return [...networks.values()];
}
function caseLead(d) {
  const n = d.note;
  if (n.kind === 'cpu' || n.kind === 'ram') {
    const p = d.processes[0],
      v = n.kind === 'cpu' ? p?.cpu : p?.rss;
    return p && v != null
      ? `<div class="cfLine"><strong>Session peak</strong><span>${esc(p.name)} · PID ${p.pid} · ${n.kind === 'cpu' ? pct(v) + ' CPU' : byte(v) + ' resident'}. This peak may fall outside the alert minute.</span>${caseButton('caseTab', 'Processes', 'processes')}</div>`
      : '';
  }
  if (n.kind === 'listen')
    return `<div class="cfLine"><strong>Access</strong><span>A local listener may be restricted by the firewall. Reachability is unknown.</span>${caseButton('caseTab', 'Processes', 'processes')}</div>`;
  if (n.kind === 'transport') return '';
  const spread = n.kind === 'spread';
  const arrivals = d.during.endValid ? d.peers.filter((p) => p.arrived) : [];
  const useArrivals = spread && arrivals.length;
  const rows = caseGroups(useArrivals ? arrivals : d.peers).sort((a, b) =>
    useArrivals ? b.arrived - a.arrived || b.tx - a.tx : b.tx - a.tx || b.rx - a.rx,
  );
  const a = rows[0];
  if (!a || !d.during.good) return '';
  const detail = useArrivals
    ? `${N(a.arrived)} ${a.arrived === 1 ? 'IP appeared' : 'IPs appeared'} in the final sample`
    : `${N(a.peers.length)} ${a.peers.length === 1 ? 'IP' : 'IPs'} in this minute`;
  const follow = d.follow;
  const recurrence =
    follow.coverage > 0 && a.last
      ? ` ${a.post ? 'Latest transfer at ' + ts(a.post) : 'No later bytes observed'} · ${cfSpan(follow.coverage)} sampled afterward.`
      : '';
  return `<div class="cfLine"><strong>${useArrivals ? 'At the flag' : a.tx ? 'Most sent' : 'Visible peer'}</strong><span><b>${esc(a.name)}</b> · ${detail} · ${byte(a.tx)} sent.${recurrence}</span>${caseButton('caseNetwork', 'Inspect', a.key)}</div>
  ${casePrivacy(a.asn)}`;
}
function casePrivacy(asn) {
  return asn === 30286
    ? '<div class="cfLine"><strong>Privacy</strong><span>ThreatMetrix provides device profiling for fraud prevention. A network match alone cannot confirm fingerprinting or identify the site.</span></div>'
    : '';
}
const caseProcessKey = (p) => p.pid + '-' + (p.lifetime ?? p.started);
function caseInspect(p) {
  const query = { pid: p.pid, started: p.started };
  if (p.lifetime) query.lifetime = p.lifetime;
  return request('identity', query);
}
function caseBrief(d) {
  const a = d.assessment,
    n = d.note;
  const others = d.related.filter((t) => !caseState?.group?.notes.some((u) => u.id === t.id));
  const nearby = others.length
    ? `<div class="cfRelated"><strong>Nearby events</strong>${others.map((t) => caseButton('caseNearby', t.title + ' · ' + ts(t.t), t.id)).join('')}</div>`
    : '';
  const b = d.browser;
  const matches = b?.matches || [];
  const at = matches.filter((m) => m.atEvent && (n.kind !== 'spread' || m.appeared));
  const names = [...new Set(at.map((m) => m.source).filter(Boolean))];
  const attribution =
    !b || ['cpu', 'ram', 'listen', 'transport'].includes(n.kind)
      ? ''
      : `<div class="cfLine"><strong>Request source</strong><span>${names.length === 1 ? esc(names[0]) + ' · ' + (at.find((m) => m.source)?.kind === 'extension' ? 'extension ID' : 'initiator') + (n.kind === 'spread' ? ' matched to an arriving IP' : ' in the same sample') : names.length ? N(names.length) + ' possible initiators at the flag' : matches.length ? N(matches.length) + ' request matches in this minute' : 'Unknown · no matching request was recorded.'}</span>${caseButton('caseTab', matches.length ? 'View matches' : 'Why?', 'origins')}</div>`;
  const active = d.processes.filter((p) => p.tx || p.rx);
  const owner = active.length === 1 ? active[0] : null;
  const ident = owner && caseState.signatures.get(caseProcessKey(owner));
  const proc =
    active.length && ['upload', 'burst', 'spread', 'first'].includes(n.kind)
      ? `<div class="cfLine"><strong>Traffic owner</strong><span>${active.length === 1 ? esc(active[0].name) + ' · PID ' + active[0].pid : N(active.length) + ' processes with transfers'}${d.truncated ? ' shown' : ''}</span>${owner?.present && !ident ? caseButton('caseVerify', 'Verify signature', d.processes.indexOf(owner)) : caseButton('caseTab', 'Processes', 'processes')}</div>${caseSignature(ident)}`
      : '';
  return `<div class="cfFinding ${a.level}">
      <div class="ivTitle"><h2>${icon(a.level === 'urgent' ? 'triangle-alert' : a.level === 'info' ? 'info' : 'flag')}${esc(a.title)}</h2>
        <div>${d.saved ? btn('caseSaved', 'Saved snapshot', '', '', '', 'data-intent="secondary" aria-haspopup="dialog"') : ''}
        ${d.findings?.length ? btn('caseExplain', 'Open evidence', '', '', '', 'data-intent="primary" aria-haspopup="dialog"') : ''}</div></div>
      <div class="cfAdvice"><p>${esc(a.reason)}</p><p>${esc(a.action)}</p></div>
    </div>
    <div class="cfRule"><time>${ts(n.t)}</time><span><strong>${esc(n.title)}</strong> · ${esc(n.body)}</span></div>
    ${n.kind === 'transport' ? '' : caseCompare(d)}
    <div class="cfFacts">${transportEvidence(d)}${caseLead(d)}${attribution}${proc}${nearby}</div>
    ${n.kind === 'transport' ? `<details class="trContext"><summary>${esc(n.app)} traffic around this alert</summary><small class="cfSmall">Includes other sites and background activity. These byte counts cannot be assigned to the observed requests.</small>${caseCompare(d)}</details>` : ''}
    ${d.truncated ? '<small class="cfSmall">Each list shows up to 150 records. Totals cover all matching samples.</small>' : ''}`;
}
function caseNetworks(c) {
  const d = c.detail,
    w = d.during;
  const filters = { all: 'All', active: 'Active', new: 'New', arrived: 'At flag' };
  const match = (p) =>
    c.filter === 'active'
      ? p.tx || p.rx
      : c.filter === 'new'
        ? p.new
        : c.filter === 'arrived'
          ? p.arrived && w.endValid
          : true;
  const groups = caseGroups(d.peers.filter(match)).sort((a, b) => b.tx - a.tx || b.rx - a.rx);
  const follow = d.follow;
  const header =
    (d.note.kind === 'transport'
      ? '<p class="cfNotice">These connections cover the whole browser during the flagged minute. For hosts linked to the alert, open Request sources.</p>'
      : '') +
    `<div class="cfCaption"><h3>Network operators</h3>${segments('caseFilter', filters, c.filter)}</div>
 <small class="cfSmall">${d.routes.available ? 'IPtoASN · ' + esc(d.routes.date) : 'Offline routing snapshot unavailable'} · Shared servers can host many sites. Select an operator to see its addresses.</small>`;
  const rows = groups
    .map((a) => {
      const open = c.expanded === a.key;
      return `<button data-act="caseExpand" data-val="${encode(a.key)}" class="cfNet" aria-expanded="${open}"><span>${icon(open ? 'chevron-down' : 'chevron-right')}<span>${esc(a.name)} ${a.asn ? '<small>AS' + a.asn + '</small>' : ''}</span></span><span>${N(a.peers.length)}</span><span>${w.new == null ? '—' : N(a.newCount)}</span><span>${byte(a.rx)}</span><span>${byte(a.tx)}</span></button>
   ${
     open
       ? `<section class="cfExpanded">${casePrivacy(a.asn)}
      <small class="cfSmall">${a.post ? 'Later transfers through ' + ts(a.post) + ' · ' + byte(a.postTx) + ' sent to these addresses' : follow.coverage ? 'No later transfer observed to these addresses' : 'Awaiting follow-up samples'} · ${cfSpan(follow.coverage)} observed after the flag</small>
      ${a.peers
        .sort((x, y) => Number(y.arrived) - Number(x.arrived) || y.tx - x.tx)
        .map((p) => {
          const contexts = (d.browser?.matches || []).filter((m) => m.ip === p.remote);
          const flags = [
            w.endValid && p.arrived ? 'Appeared at flag' : '',
            p.new ? 'New' : '',
            !p.rx && !p.tx ? 'No bytes' : '',
          ].filter(Boolean);
          return `<div class="cfPeer" data-act="caseTimeline" data-val="${encode(p.remote)}"><div>${caseButton('caseTimeline', p.remote, p.remote, 'Open this IP in the timeline')} <small>${flags.join(' · ')}</small></div>
           <span>${byte(p.rx)} in · ${byte(p.tx)} out</span>
           <small>${p.ports.length ? 'Port ' + p.ports.join(', ') : 'No port'} · ${p.firstByte ? 'Data ' + ts(p.firstByte) + (p.lastByte !== p.firstByte ? ' – ' + ts(p.lastByte) : '') : 'Seen ' + ts(p.first)}${p.followLast ? ' · Later data ' + ts(p.followLast) : ''}</small>
           ${contexts.length ? `<div>${contexts.map((m) => caseButton('caseTab', (m.source || 'Unknown') + ' → ' + m.host, 'origins')).join(' ')}</div>` : ''}</div>`;
        })
        .join('')}</section>`
       : ''
   }`;
    })
    .join('');
  const ports = d.ports
    .map(
      (p) =>
        `<div class="cfPort"><span>${esc(p.proto)} · ${p.rport || 'Unknown'}</span><span>${byte(p.rx)}</span><span>${byte(p.tx)}</span></div>`,
    )
    .join('');
  return (
    header +
    (rows
      ? `<div class="cfNet cfKey"><span>Operator</span><span>IPs</span><span>New</span><span>Received</span><span>Sent</span></div>` +
        rows
      : `<p class="cfNotice">${!w.good ? 'No usable socket detail.' : c.filter === 'new' && w.new == null ? 'Two consecutive minutes with at least 90% detail are needed to label IPs as new.' : !w.endValid && c.filter === 'arrived' ? 'The alert poll is missing.' : 'No addresses in this selection.'}</p>`) +
    `<small class="cfSmall">At flag shows addresses first visible in this minute’s final sample. New compares against the app’s retained socket history.${d.truncated ? ' Lists may be incomplete.' : ''}</small>` +
    (ports
      ? `<div class="cfCaption"><h3>Ports · entire minute</h3><small>Protocol and port do not reveal content</small></div><div class="cfPort cfKey"><span>Transport · port</span><span>Received</span><span>Sent</span></div>${ports}`
      : '')
  );
}
function caseSources(d) {
  const heading =
    '<div class="cfOriginKey cfKey" aria-hidden="true"><span>Time</span><span>Initiator</span><span></span><span>Destination</span></div>';
  if (d.note.kind === 'transport') {
    const rows = d.transport?.rows || [];
    if (!rows.length)
      return '<p class="cfNotice">The original connection reports are unavailable. Other browser activity cannot identify their source.</p>';
    const list = rows
      .map((r) => {
        const trigger = r.note === d.note.id && r.noteTime === d.note.t;
        const origin =
          {
            extension: 'Reported extension ID',
            site: 'Reported site',
            navigation: 'No initiating site reported',
            unknown: 'Initiator unavailable',
          }[r.kind] || '';
        return `<div class="cfOrigin"><time>${ts(r.t)}${trigger ? '<small>At flag</small>' : ''}</time><div><b>${esc(trSource(r))}</b><small>${esc(origin)}</small></div>${icon('arrow-right')}<div><b>${esc(addr(r.host, r.port))}</b><small>${esc(trLabel(r))} · ${esc(r.signal)}</small></div></div>`;
      })
      .join('');
    return `<div class="cfCaption"><h3>Sources for this connection alert</h3>${trActivity(d.note.app)}</div>
      <p>Only reports linked to this alert appear here. A reported site may be a frame or a background worker. Page navigation can have no known initiator.</p>${heading}${list}
      ${d.transport.truncated ? '<small class="cfSmall">Only part of the interval is available.</small>' : ''}
      ${rows.some((r) => r.kind === 'extension') ? '<small class="cfSmall">Look up this ID on the browser’s Extensions page with Developer mode on.</small>' : ''}`;
  }
  const b = d.browser,
    rows = b.matches;
  const hint = rows.length
    ? 'Sillage matched responses to sockets in this browser by server IP, port and sample time. A frame or worker can make its own requests. Several requests can share the same socket.'
    : 'There is no matched request for this event. An IP or network name alone cannot identify the initiating site or extension.';
  const list = [...rows]
    .sort((a, b) => +b.appeared - +a.appeared)
    .map(
      (m) =>
        `<div class="cfOrigin"><time>${ts(m.last)}${m.appeared ? '<small>Arriving IP</small>' : m.atEvent ? '<small>At flag</small>' : ''}</time><div><b>${esc(m.source || 'Unknown initiator')}</b><small>${{ extension: 'Reported extension ID', site: 'Reported site', navigation: 'Page navigation', unknown: 'Initiator unavailable' }[m.kind]}</small></div>${icon('arrow-right')}<div><b>${esc(m.host)}</b>${caseButton('caseTimeline', addr(m.ip, m.port), m.ip)}</div></div>`,
    )
    .join('');
  return `<div class="cfCaption"><h3>${rows.length ? 'Request matches' : 'Source unknown'}</h3>${caseButton('caseSetup', b.enabled ? 'Manage link' : 'Set up Site Inspector')}</div>
    <p>${hint}</p>${list ? heading : ''}${list}${b.truncated ? '<small class="cfSmall">Only recent matches are shown.</small>' : ''}
    <div class="cfNote"><h3>What the browser can report</h3>
    <p>Site Inspector can match requests it sees while monitoring runs. Permissions, caching and private windows limit visibility. Browsers can also hide extension requests. Look up a reported ID on the browser’s Extensions page with Developer mode on.</p>
    <p>These matches are leads. They cannot assign a precise byte count to a page or establish which tab triggered a rule. Sillage never reads past browsing history.</p></div>`;
}
function caseSignature(id) {
  if (!id) return '';
  if (id.error || id.busy)
    return `<div class="cfIdentity" role="status">${esc(id.error || 'Checking the current executable locally…')}</div>`;
  return `<div class="cfIdentity"><strong>Signature · ${esc(id.signature)}</strong>${[
    id.developer,
    id.teamID,
    id.identifier,
  ]
    .filter(Boolean)
    .map((x) => '<span>' + esc(x) + '</span>')
    .join(
      '',
    )}<small>${esc(id.path)}</small>${(id.warnings || []).map((w) => '<small>' + esc(w) + '</small>').join('')}</div>`;
}
function caseProcesses(c) {
  const d = c.detail;
  const listeners = d.listeners
    .map(
      (l) =>
        `<div class="cfRule"><time>PID ${l.pid}</time><span>${esc(l.proto)} · ${esc(addr(l.local, l.lport))} · ${l.confirmed ? 'Listener recorded' : 'Later state, timing uncertain'}</span></div>`,
    )
    .join('');
  const procs = d.processes
    .map((p, i) => {
      const id = c.signatures.get(caseProcessKey(p));
      return `<div class="cfProc"><div><b>${esc(p.name)}</b><small>PID ${p.pid}${p.ppid != null ? ' · Parent ' + p.ppid : ''}${!p.atEvent ? ' · Earlier in minute' : ''}</small></div><span>${byte(p.tx)}</span><span>${p.cpu == null ? '—' : pct(p.cpu)}</span><span>${byte(p.rss)}</span><span>${p.present ? btn('caseVerify', id?.busy ? 'Checking…' : id?.signature ? 'Recheck' : 'Verify', '', 'caseAction', i, id?.busy ? 'disabled' : 'title="Verify the running executable on disk"') : '—'}</span></div>${caseSignature(id)}`;
    })
    .join('');
  return (
    (listeners ? `<div class="cfCaption"><h3>Listening sockets</h3></div>${listeners}` : '') +
    `<div class="cfCaption"><h3>Processes in this minute</h3><small>${d.truncated ? 'Partial list' : 'Session peaks may span other minutes'}</small></div>
   <p>Verify checks the file on disk now for a matching live process. A valid signature identifies signed code and cannot establish the intent of this activity.</p>
   ${procs ? `<div class="cfProc cfKey"><span>Process</span><span>Sent</span><span>Peak CPU</span><span>Peak RAM</span><span>Signature</span></div>${procs}` : '<p class="cfNotice">No process details retained for this minute.</p>'}`
  );
}
function braveStateLabel(status) {
  return (
    status.error ||
    (status.listening
      ? status.last
        ? 'Last report ' + ts(status.last, true)
        : 'Listening · waiting for a public web response'
      : status.enabled
        ? 'Receiver paused'
        : 'Off')
  );
}
const extensionPages = {
  'Chrome / Chromium': 'chrome://extensions',
  Brave: 'brave://extensions',
  Edge: 'edge://extensions',
  Vivaldi: 'vivaldi://extensions',
};
function braveSettings() {
  const status = S.brave || {};
  const state = braveStateLabel(status);
  const pages = Object.entries(extensionPages)
    .map(([name, url]) => `<option value="${url}">${name} · ${url}</option>`)
    .join('');
  return `<div id="braveSetup"><div class="preference"><div><h3>Request sources · <span id="braveStatus">${esc(state)}</span></h3>
 <p>Site Inspector matches public responses to sockets in the same browser. It also records connection warnings. Sillage keeps browser names, hosts, initiators or extension IDs, IPs, ports and times locally for up to ${S.retention === 3600 ? '1 hour' : S.retention === 86400 ? '1 day' : '7 days'}. It excludes page contents, URL paths, queries and cookies.</p>
 <p>${windowsHost ? 'Use a standard installation under Program Files or Local AppData.' : 'Open each browser you plan to use before setup.'} Sillage supports Chrome, Brave, Chromium, Edge and Vivaldi.</p>
 </div>${btn('caseToggle', status.enabled ? 'Turn off…' : 'Set up…', '', '', status.enabled ? 'off' : 'on')}</div>
 ${
   status.enabled
     ? `<div class="cfSetup"><details ${status.last ? '' : 'open'}><summary>Connect Site Inspector in each browser</summary>
 <ol><li>Open the Extensions page and turn on <b>Developer mode</b>.
 <div class="cfExtensionPage"><select id="extensionPage" aria-label="Extensions page by browser">${pages}</select>${caseButton('caseBraveURL', 'Copy address')}</div></li>
 <li>Choose <b>Load unpacked</b> and select the same folder in each browser.${windowsHost ? ' For per-tab measurements, choose Sillage Precision from the extracted package instead. It requires debugger permission.' : ''} ${caseButton('caseBraveFolder', 'Show folder')}</li>
 <li>Allow access to the sites you want to monitor. With monitoring on, open a public site and check <b>Link</b> in the extension. It can take 30 seconds to connect.</li></ol>
 <p>After an update or a new browser installation, choose <b>Set up again</b>. Reload Site Inspector in each browser where it’s already installed.</p></details>
 <small>Site Inspector skips private windows. Remove it in one browser to revoke its access. Turning off this link deletes saved matches, checks and related alerts for every browser. ${caseButton('caseToggle', 'Set up again', 'on')}</small></div>`
     : ''
 }</div>`;
}
async function caseAction(a, v, b) {
  const c = caseState;
  switch (a) {
    case 'caseBraveURL':
      await request('copy', { text: el('extensionPage').value });
      toast('Extensions address copied');
      return;
    case 'caseBraveFolder':
      if (!(await request('showBrave'))) toast('Missing companion. Use Set up again.');
      return;
    case 'caseToggle': {
      b.disabled = true;
      try {
        const state = await request('braveLink', { enabled: v === 'on' });
        if (state) {
          closeCase();
          S.brave = state;
          if (el('braveSetup')) el('braveSetup').outerHTML = braveSettings();
          if (state.enabled && !state.error) await request('showBrave');
          toast(
            state.error ||
              (state.enabled ? 'Load the folder in each browser.' : 'Link off. Saved matches erased.'),
          );
        }
      } finally {
        b.disabled = false;
      }
      return;
    }
    case 'incident': {
      const note = [...(report?.signals || []), ...(historyData?.rows || []), ...S.signals].find(
        (x) => x.id === +v && x.kind,
      );
      if (note) detachedCase(note);
      else toast('Refresh the event list to reopen this alert.');
      return;
    }
    case 'caseSetup':
      go('settings');
      requestAnimationFrame(() => el('braveSetup')?.scrollIntoView({ block: 'center' }));
      return;
    case 'caseClose':
      closeCase();
      return;
  }
  if (!c) return;
  switch (a) {
    case 'caseSaved':
    case 'caseExplain':
      if (c.detail && caseSame(c.note, c.detail.note)) ivAlert(c.detail, b, a === 'caseSaved');
      return;
    case 'caseNearby':
    case 'casePick': {
      const n = c.group?.notes.find((x) => x.id === +v);
      if (n) {
        caseState = newCase(n, c.group);
        el('rvDetail').scrollTop = 0;
        await loadCase(caseState);
      } else {
        const neighbor = c.detail?.related.find((x) => x.id === +v);
        if (neighbor) detachedCase({ ...neighbor, app: c.note.app });
      }
      return;
    }
    case 'caseTab':
      c.tab = v;
      break;
    case 'caseFilter':
      c.filter = v;
      c.expanded = null;
      break;
    case 'caseNetwork':
      c.tab = 'nets';
      c.filter = c.note.kind === 'spread' && c.detail.during.arrived ? 'arrived' : 'all';
      c.expanded = v;
      break;
    case 'caseExpand':
      c.expanded = c.expanded === v ? null : v;
      break;
    case 'caseReload': {
      const next = newCase(c.note, c.group);
      next.tab = c.tab;
      caseState = next;
      return loadCase(next);
    }
    case 'caseTimeline': {
      const n = c.note;
      if (c.group)
        reviewBack = {
          key: c.key,
          evidenceScope: evidenceScope(c.group),
          app: filterApp,
          query: q,
          level: reviewLevel,
          span: hSpan,
          page,
        };
      launchExplore(
        {
          start: n.t - 119,
          end: Math.min(S.now, n.t + 60),
          scope: c.detail.scope === 'Internet' ? 'Internet' : '',
          app: n.app,
          ...(v ? { remote: v } : {}),
        },
        n,
      );
      return;
    }
    case 'caseVerify': {
      const p = c.detail.processes[+v];
      if (!p?.present) return;
      const k = caseProcessKey(p);
      c.signatures.set(k, { busy: true });
      drawCase(c);
      try {
        const id = await caseInspect(p);
        c.signatures.set(k, id);
      } catch (e) {
        c.signatures.set(k, { error: e.message });
      }
      break;
    }
  }
  drawCase(c);
  if (a === 'caseNetwork' || a === 'caseTab' || a === 'caseFilter') {
    const pane = caseDialog.open ? caseDialog : el('rvDetail');
    if (pane) pane.scrollTop = 0;
    const target = caseHost()?.querySelector('[data-act="caseTab"][aria-pressed=true]');
    if (target && a !== 'caseFilter') target.focus({ preventScroll: true });
  }
}
