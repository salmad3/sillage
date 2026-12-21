'use strict';

// Only the opt-in worker includes this module. The popup supplies a verified
// selection, never a debugger target supplied by the page or a native message.
const tabMeter = (() => {
  const sessions = new Map();
  const duration = 300000;
  const unavailable = 'Could not measure this tab. Check site access and close any open DevTools for it.';
  let profile;

  function token() {
    return Array.from(crypto.getRandomValues(new Uint8Array(12)), (n) => n.toString(16).padStart(2, '0')).join('');
  }

  // Concurrent starts in one profile share a single read or creation. An
  // unavailable storage area must never fall back to a common profile label.
  async function loadProfile() {
    const { meterProfile } = await chrome.storage.local.get('meterProfile');
    if (typeof meterProfile === 'string' && /^[a-f0-9]{24}$/.test(meterProfile)) return meterProfile;
    const id = token();
    await chrome.storage.local.set({ meterProfile: id });
    return id;
  }

  function destination(raw) {
    if (typeof raw !== 'string') return null;
    try {
      const url = new URL(raw);
      const host = publicHost(url);
      if (host && !publicAddress(host) && url.port !== '0')
        return { host, origin: url.protocol + '//' + host + '/*' };
    } catch {
      // Never surface the input, including in parser errors.
    }
    return null;
  }

  function sameSite(s, tab) {
    return (
      tab?.id === s.id &&
      tab.windowId === s.windowId &&
      tab.incognito === false &&
      !tab.discarded &&
      destination(tab.url)?.host === s.site &&
      (!tab.pendingUrl || destination(tab.pendingUrl)?.host === s.site)
    );
  }

  // Coalesce permission checks by origin. Revocation closes all sessions,
  // including any measurements whose permission checks are still in flight.
  function allowed(s, origin) {
    if (!s.access.has(origin)) {
      if (s.access.size >= 512) return false;
      s.access.set(
        origin,
        chrome.permissions.contains({ origins: [origin] }).catch(() => false),
      );
    }
    return s.access.get(origin);
  }

  function end(s, detached = false) {
    if (!s) return;
    if (detached) s.detached = true;
    if (s.closing) return s.closing;
    s.ready = false;
    clearTimeout(s.timer);
    s.pending.clear();
    s.totals.clear();
    s.access.clear();
    // Hold the reservation through a racing attach. Only detach a session we
    // successfully acquired, never another client's existing connection.
    s.closing = Promise.resolve(s.attaching)
      .then(async () => {
        if (s.attaching && !s.detached) await chrome.debugger.detach({ tabId: s.id });
      })
      .catch(() => {})
      .finally(async () => {
        if (s.badgeSet) {
          await s.badgeSet.catch(() => {});
          await chrome.action.setBadgeText({ tabId: s.id, text: '' }).catch(() => {});
        }
        if (sessions.get(s.id) === s) sessions.delete(s.id);
      });
    return s.closing;
  }

  function stopAll() {
    for (const s of sessions.values()) end(s);
  }

  function live(s) {
    if (!s || s.closing) return false;
    const elapsed = Date.now() - s.created;
    if (elapsed >= 0 && elapsed < duration) return true;
    end(s);
    return false;
  }

  function result(site, s, error = '') {
    return {
      active: !!s,
      profile: s?.profile || '',
      tab: s?.tab || '',
      site,
      start: s ? Math.floor(s.created / 1000) : 0,
      rx: s?.rx || 0,
      requests: s?.requests || 0,
      skipped: s?.skipped || 0,
      rows: s
        ? [...s.totals.values()]
            .sort((a, b) => b.rx - a.rx)
            .slice(0, 64)
            .map((r) => ({ ...r }))
        : [],
      error,
    };
  }

  async function status(tab) {
    const s = sessions.get(tab.id);
    if (!live(s) || !s.ready || s.site !== tab.host || s.windowId !== tab.windowId) return result(tab.host);
    return result(tab.host, s);
  }

  async function stop(tab) {
    const s = sessions.get(tab.id);
    if (s && s.site === tab.host && s.windowId === tab.windowId) await end(s);
    return result(tab.host);
  }

  async function selected(s) {
    if (!live(s)) return false;
    const current = await chrome.tabs.get(s.id);
    return (
      live(s) &&
      sameSite(s, current) &&
      current.active === true &&
      !current.pendingUrl &&
      (await allowed(s, destination(current.url).origin)) &&
      live(s)
    );
  }

  async function start(tab) {
    if (
      !Number.isInteger(tab.id) ||
      tab.id < 0 ||
      !Number.isInteger(tab.windowId) ||
      tab.windowId < 0 ||
      !tab.host
    )
      return result('', null, unavailable);
    if (sessions.has(tab.id)) return status(tab);
    if (sessions.size >= 8)
      return result(tab.host, null, 'Stop another measurement first. Eight tabs are active.');
    const s = {
      id: tab.id,
      windowId: tab.windowId,
      site: tab.host,
      created: Date.now(),
      rx: 0,
      requests: 0,
      skipped: 0,
      validating: 0,
      access: new Map(),
      pending: new Map(),
      totals: new Map(),
    };
    sessions.set(s.id, s);
    s.timer = setTimeout(() => end(s), duration);
    const target = { tabId: s.id };
    try {
      if (!(await selected(s)) || !live(s)) throw new Error();
      profile ??= loadProfile().catch(() => {
        profile = undefined;
        throw new Error();
      });
      s.profile = await profile;
      s.tab = token();
      if (!(await selected(s)) || !live(s)) throw new Error();
      s.attaching = chrome.debugger.attach(target, '1.3');
      await s.attaching;
      if (!(await selected(s)) || !live(s)) throw new Error();
      // Only this tab's main target. No child sessions, request interception,
      // payload retrieval, cache manipulation or automatic reload.
      await chrome.debugger.sendCommand(target, 'Network.enable', {
        maxTotalBufferSize: 0,
        maxResourceBufferSize: 0,
        maxPostDataSize: 0,
      });
      if (!(await selected(s)) || !live(s)) throw new Error();
      s.badgeSet = chrome.action.setBadgeText({ tabId: s.id, text: 'REC' });
      await s.badgeSet;
      if (!(await selected(s)) || !live(s)) throw new Error();
      s.ready = true;
      return result(s.site, s);
    } catch {
      await end(s);
      return result(s.site, null, unavailable);
    }
  }

  function responseInfo(request, response) {
    const dest = destination(response?.url);
    if (
      !dest ||
      dest.origin !== request.origin ||
      !publicAddress(response.remoteIPAddress) ||
      !Number.isInteger(response.status) ||
      response.status < 200 ||
      response.status > 599 ||
      [
        response.fromDiskCache,
        response.fromServiceWorker,
        response.fromPrefetchCache,
        response.fromEarlyHints,
      ].some((value) => value !== undefined && value !== false)
    )
      return null;
    const protocol = ['h2', 'h3', 'http/1.1'].includes(response.protocol) ? response.protocol : 'other';
    return { ...dest, protocol };
  }

  async function complete(s, response, rx) {
    const t = Math.floor(Date.now() / 1000);
    if (
      !response ||
      !Number.isSafeInteger(rx) ||
      rx <= 0 ||
      rx > 2 ** 40 ||
      !(await allowed(s, response.origin))
    ) {
      s.skipped++;
      return;
    }
    if (!live(s)) return;
    const { host, protocol } = response;
    if (!Number.isSafeInteger(s.rx + rx) || (!s.totals.has(host) && s.totals.size >= 256)) {
      s.skipped++;
      return;
    }
    const row = s.totals.get(host) || { host, rx: 0, requests: 0 };
    row.rx += rx;
    row.requests++;
    s.totals.set(host, row);
    s.rx += rx;
    s.requests++;
    // Popup totals are measured here. The relay stops on loss of acknowledgement.
    sendMeasurement({ t, profile: s.profile, tab: s.tab, request: token(), site: s.site, host, rx, protocol });
  }

  chrome.debugger.onEvent.addListener((source, method, data) => {
    const s = sessions.get(source?.tabId);
    if (!s?.ready || source.sessionId !== undefined || !live(s)) return;
    const id = data?.requestId;
    if (typeof id !== 'string' || !id || id.length > 128) return;
    const entry = s.pending.get(id);
    if (method === 'Network.requestWillBeSent') {
      // Redirects reuse the request ID. Only the final response can finish.
      if (entry) {
        s.pending.delete(id);
        s.skipped++;
        if (![301, 302, 303, 307, 308].includes(data.redirectResponse?.status)) return;
      }
      const request = destination(data.request?.url);
      if (request && s.pending.size + s.validating < 1024) s.pending.set(id, { request });
      else s.skipped++;
      return;
    }
    if (!entry) return;
    if (method === 'Network.responseReceived' && entry.response === undefined) {
      entry.response = responseInfo(entry.request, data.response);
    } else if (method === 'Network.loadingFinished') {
      s.pending.delete(id);
      // The final encoded length already includes chunks from dataReceived.
      s.validating++;
      complete(s, entry.response, data.encodedDataLength)
        .catch(() => end(s))
        .finally(() => s.validating--);
    } else if (
      ['Network.requestServedFromCache', 'Network.loadingFailed', 'Network.responseReceived'].includes(method)
    ) {
      s.pending.delete(id);
      s.skipped++;
    }
  });

  chrome.debugger.onDetach.addListener((source) => end(sessions.get(source.tabId), true));
  // Moving a live tab to another window invalidates the original popup.
  chrome.tabs.onDetached.addListener((id) => end(sessions.get(id)));
  chrome.tabs.onRemoved.addListener((id) => end(sessions.get(id)));
  chrome.tabs.onReplaced.addListener((_, id) => end(sessions.get(id)));
  chrome.tabs.onUpdated.addListener((id, change, tab) => {
    const s = sessions.get(id);
    if (s && (!sameSite(s, tab) || (change.url && destination(change.url)?.host !== s.site))) end(s);
  });
  chrome.webRequest.onBeforeRequest.addListener(
    (event) => {
      const s = sessions.get(event.tabId);
      if (s && (event.incognito || destination(event.url)?.host !== s.site)) end(s);
    },
    { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
  );
  chrome.permissions.onRemoved.addListener(stopAll);

  return { start, stop, status, stopAll, busy: () => [...sessions.values()].some(live) };
})();
