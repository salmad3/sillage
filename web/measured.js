// Measured downloads have their own denominator. A completion can arrive
// without a sampled connection and belongs to one browser/profile/session.
function msOverview(d) {
  const s = d.summary;
  return `<div class="tmTools msOverview">
    <div class="stTotal" title="${N(s.rx)} encoded bytes"><span>Measured downloads</span><strong>${s.requests ? stAmount(s.rx) : '—'}</strong></div>
    <div class="stTotal"><span>Responses</span><strong>${N(s.requests)}</strong></div>
    <div class="stTotal"><span>Sites</span><strong>${N(s.sites)}</strong></div>
    <div class="stTotal"><span>Tab sessions</span><strong>${N(s.tabs)}</strong></div>
    <div class="stTotal"><span>Profiles</span><strong>${N(s.profiles)}</strong></div>
    ${d.limited ? '<b role="status">Some responses may be missing.</b>' : ''}
    </div>`;
}

function msRows(st) {
  const d = st.data;
  if (!d.rows.length) {
    if (st.query.search) return stBlank(st);
    if (!d.link?.enabled)
      return `<div class="trEmpty"><h2>Site Inspector is off</h2>
        <p>Connect Site Inspector and start Precision in each tab you want to compare.</p>
        ${trAction('Setup', 'Extension settings')}</div>`;
    return `<div class="trEmpty"><h2>No measured downloads in this period</h2>
      <p>In Site Inspector Precision, choose <b>This tab → Start measuring</b> in each tab you want to compare. Reload the page or keep browsing. Completed responses appear here as they arrive.</p>
      <p>Measurement requires debugger access in the optional Precision build. Earlier socket samples cannot identify a tab.</p></div>`;
  }
  const max = Math.max(...d.rows.map((r) => r.rx));
  return d.rows
    .map((r, i) => {
      const selected = r.key === d.selected?.key;
      return `<button class="stGrid stRow" id="stRow-${i}" data-act="transportSiteRow" data-key="${esc(r.key)}" data-val="${i}" tabindex="${selected || (!d.selected && !i) ? 0 : -1}" aria-pressed="${selected}">
      <span title="${esc(r.name)}">${esc(r.name)}</span>
      <span class="stVolume" title="${N(r.rx)} encoded bytes">${stAmount(r.rx)}<i style="width:${(100 * r.rx) / max}%"></i></span>
      <span>${N(r.matches)}</span><span>${N(r.tabs)}</span><span>${N(r.peers)}</span><time title="${ts(r.last, true)}">${ts(r.last)}</time>
    </button>`;
    })
    .join('');
}

function msDetail(st) {
  const d = st.data,
    r = d.selected,
    tab = d.selectedTab;
  if (!r) {
    return st.inspected
      ? `<div class="stItem"><small>Selected site</small><h2>${esc(st.inspected.name)}</h2>
       <p>No measured responses in this period. Widen the interval to see earlier sessions.</p></div>`
      : '<div class="stItem"><h2>Tab sessions</h2><p>Choose a measured site to compare tabs. Sillage keeps each browser and profile separate, even on a shared connection.</p></div>';
  }
  const expired = st.query.tabKey && !tab;
  const label = tab ? 'Tab ' + tmID(tab.tab) : 'All tabs';
  const scope = tab
    ? `<div class="stInterval">${esc(trAppNames[tab.app] || tab.app)} · Profile ${esc(tmID(tab.profile))}</div>`
    : '';
  const tabs = d.details
    .map(
      (t, i) => `
    <button class="msTab" data-act="transportSiteSession" data-key="${esc(t.key)}" data-val="${i}"
      title="${esc(t.app)} · Profile ${esc(t.profile)} · Tab ${esc(t.tab)} · ${N(t.rx)} bytes"
      aria-pressed="${t.key === tab?.key}">
      <span>Tab ${esc(tmID(t.tab))}</span><strong>${byte(t.rx)}</strong>
      <small>${esc(trAppNames[t.app] || t.app)} · Profile ${esc(tmID(t.profile))} · ${N(t.matches)} ${t.matches === 1 ? 'response' : 'responses'}</small>
      <i style="width:${(100 * t.rx) / r.rx}%"></i>
    </button>`,
    )
    .join('');
  const hosts = d.hosts
    .map(
      (
        h,
      ) => `<div class="tmDest"><span>${esc(h.name)}</span><span title="${N(h.rx)} encoded bytes">${byte(h.rx)}</span>
      <small>${N(h.matches)} ${h.matches === 1 ? 'response' : 'responses'}${h.h3Requests
          ? ` · <span title="${N(h.h3Requests)} responses over QUIC · ${N(h.h3Rx)} encoded bytes">HTTP/3 ${byte(h.h3Rx)}</span>`
          : ''}</small></div>`,
    )
    .join('');
  return `<div class="stItem">
    <small>Measured site</small><h2>${esc(r.name)}</h2>
    <div class="stInterval">${ts(r.first, true)} – ${ts(r.last, true)}</div>
    <div class="stCaption"><h3>Tab sessions</h3>
      ${st.query.tabKey ? stAction('AllSessions', 'All tabs') : '<small>Received</small>'}</div>
    ${tabs}
    ${d.detailOffset || d.detailHasMore ? stPager(st, 'details') : ''}
    </div><div class="stPeers">
    ${
      expired
        ? '<p>The selected session has left this period. Choose another tab or select All tabs.</p>'
        : `<div class="stCaption"><h3>Destinations</h3><small>${esc(label)}</small></div>
      ${scope}${hosts}${d.hostOffset || d.hostHasMore ? stPager(st, 'hosts') : ''}`
    }
    </div>`;
}

// A late or mismatched reply must never put another profile's destinations
// underneath the current selection.
function msScope(d, q) {
  return (
    Array.isArray(d.hosts) &&
    (!q.select || !d.selected || q.select === d.selected.key) &&
    d.details.every(
      (r) => (!q.browser || r.app === q.browser) && r.key === [r.app, r.profile, r.tab].join(':'),
    ) &&
    (!d.selectedTab ||
      (d.selectedTab.key === q.tabKey &&
        d.details.some((t) => t.key === q.tabKey && tmSame(t, d.selectedTab)))) &&
    (!d.hosts.length || (d.selected && (!q.tabKey || d.selectedTab)))
  );
}
