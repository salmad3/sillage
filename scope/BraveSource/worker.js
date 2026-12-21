// Observe public web events locally. Never intercept, block or change requests.
// A popup can request a hostname summary. Its selection never labels an event.
'use strict';

const HOST = 'local.macscope.brave';
const BATCH = 64;
// A page can finish several batches while the helper starts or acknowledges
// a send. Bound the entire backlog, including the single batch in flight.
const QUEUE_LIMIT = 512;
const OBSERVATIONS = 2048;
const WINDOW_SECONDS = 300;
// Browser error text is version-dependent. Keep only these exact labels, never
// descriptive text. No action is taken on these events.
const HTTPS_ERRORS = new Set([
  'ERR_CERT_COMMON_NAME_INVALID',
  'ERR_CERT_DATE_INVALID',
  'ERR_CERT_AUTHORITY_INVALID',
  'ERR_CERT_CONTAINS_ERRORS',
  'ERR_CERT_NO_REVOCATION_MECHANISM',
  'ERR_CERT_UNABLE_TO_CHECK_REVOCATION',
  'ERR_CERT_REVOKED',
  'ERR_CERT_INVALID',
  'ERR_CERT_WEAK_SIGNATURE_ALGORITHM',
  'ERR_CERT_WEAK_KEY',
  'ERR_CERT_NAME_CONSTRAINT_VIOLATION',
  'ERR_CERT_VALIDITY_TOO_LONG',
  'ERR_CERT_KNOWN_INTERCEPTION_BLOCKED',
  'ERR_SSL_PROTOCOL_ERROR',
  'ERR_SSL_VERSION_OR_CIPHER_MISMATCH',
  'ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN',
]);

// Session diagnostics contain counts and timestamps only. They disappear
// when the browser stops this service worker.
let channel = null;
let probe = null;
let timer = null;
let retryAfter = 0;
let code = 'waiting';
const pending = [];
const stats = {
  responses: 0,
  eligible: 0,
  checks: 0,
  acks: 0,
  sent: 0,
  delivered: 0,
  dropped: 0,
  startedAt: Date.now(),
  lastAck: 0,
  checkedAt: 0,
};
const series = Array(30).fill(0);
let bucket = Math.floor(stats.startedAt / 2000);
const states = {
  waiting: 'Waiting for a public web response.',
  connecting: 'Checking the local helper connection.',
  ready: 'The local helper reached the Sillage socket.',
  idle: 'The helper went idle. It will reconnect on the next eligible request.',
  missing: 'Helper registration missing. Use Set up again in Sillage.',
  denied: 'Brave refused the helper connection. Review the companion permissions.',
  timeout: 'The local helper did not respond in time.',
  unavailable: 'The local helper is unavailable. Check that Sillage is monitoring.',
};

function advance(now) {
  const next = Math.floor(now / 2000);
  const n = next < bucket ? series.length : Math.min(series.length, next - bucket);
  if (n) series.copyWithin(0, n).fill(0, series.length - n);
  bucket = next;
}

function queued() {
  return pending.length + (channel?.outstanding || 0);
}

function health() {
  const now = Date.now();
  advance(now);
  if (retryAfter <= now || retryAfter - now > 30000) retryAfter = 0;
  if (!channel && code === 'ready' && now - stats.checkedAt >= 75000) code = 'idle';
  const status = probe ? 'connecting' : code;
  return {
    ...stats,
    code: status,
    state: states[status],
    retryAfter,
    series: series.slice(),
    pending: queued(),
  };
}

function statusError(error) {
  const message = error?.message || '';
  if (/not found|not registered/i.test(message)) return 'missing';
  if (/forbidden|not allowed|denied/i.test(message)) return 'denied';
  return 'unavailable';
}

chrome.runtime.onMessage.addListener((msg, sender, answer) => {
  if (
    sender?.id !== chrome.runtime.id ||
    typeof sender.url !== 'string' ||
    sender.url.split(/[?#]/, 1)[0] !== chrome.runtime.getURL('status.html') ||
    sender.tab?.incognito ||
    !msg ||
    Object.keys(msg).length !== 1
  )
    return;
  if (msg.action === 'site') {
    // The full diagnostics page may check health but cannot request site data.
    if (sender.tab !== undefined || (sender.frameId !== undefined && sender.frameId !== 0)) return;
    readPopupSite(sender.documentId, answer);
    return true;
  }
  if (msg.action === 'health') answer(health());
  else if (msg.action === 'checkLink') {
    const age = Date.now() - stats.checkedAt;
    if (probe || (stats.checkedAt && age >= 0 && age < 1000)) {
      answer(health());
      return;
    }
    checkLink(answer);
    return true; // Asynchronous response, bounded by the local handshake timeout.
  }
});

function bare(name) {
  return name.toLowerCase().replace(/^\[|\]$|\.$/g, '');
}

// Keep local and special-use literals out of native messages. The receiver
// independently validates the payload and the address's public scope.
function publicAddress(value) {
  if (typeof value !== 'string' || value.length > 47) return '';
  const ip = bare(value);
  if (ip.includes(':')) {
    if (!/^[a-f\d:.]+$/.test(ip)) return '';
    let normalized;
    try {
      normalized = bare(new URL('http://[' + ip + ']/').hostname);
    } catch {
      return '';
    }
    // Retain globally routed unicast only. Skip mapped and tunneled IPs.
    if (!/^[23]/.test(normalized) || /^(?:2002:|2001:(?:0:|:|db8:|[12][a-f\d]:))/.test(normalized)) return '';
    return normalized;
  }
  if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) return '';
  const octets = ip.split('.').map(Number);
  const [a, b, c] = octets;
  if (octets.some((n) => n > 255) || octets.join('.') !== ip) return '';
  if (
    [0, 10, 127].includes(a) ||
    a >= 224 ||
    (a === 100 && b >= 64 && b < 128) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b < 32) ||
    (a === 192 && (b === 168 || (b === 0 && [0, 2].includes(c)) || (b === 88 && c === 99))) ||
    (a === 198 && ([18, 19].includes(b) || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  )
    return '';
  return ip;
}

function publicHost(url) {
  if (!['https:', 'http:'].includes(url.protocol)) return '';
  const host = bare(url.hostname);
  if (host.includes(':') || /^[.\d]+$/.test(host)) return publicAddress(host);
  if (
    !host.includes('.') ||
    host.length > 253 ||
    /\.(?:local|internal|localhost|lan|home|home\.arpa|localdomain|intranet|corp)$/.test(host)
  )
    return '';
  return host.split('.').every((label) => /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/.test(label)) ? host : '';
}

// No tab observer or history API. Reduce the selected tab immediately to
// a DNS name and ephemeral identity checks, discarded after the query.
async function activeSite(documentId) {
  if (typeof chrome.runtime.getContexts !== 'function') return null;
  // Chromium may omit documentId for browser action popups. In that case
  // require exactly one matching status popup and recheck its context ID.
  const url = chrome.runtime.getURL('status.html');
  const contexts = await chrome.runtime.getContexts({
    ...(documentId ? { documentIds: [documentId] } : { documentUrls: [url] }),
    contextTypes: ['POPUP'],
    incognito: false,
  });
  const context = contexts[0];
  if (
    contexts.length !== 1 ||
    !context?.contextId ||
    (documentId ? context.documentId !== documentId : context.documentUrl !== url) ||
    context.contextType !== 'POPUP' ||
    context.incognito !== false
  )
    return null;
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  const tab = tabs[0];
  if (
    tabs.length !== 1 ||
    tab?.active !== true ||
    tab.incognito !== false ||
    !Number.isInteger(tab.id) ||
    tab.id < 0 ||
    !Number.isInteger(tab.windowId) ||
    tab.windowId < 0 ||
    tab.pendingUrl ||
    typeof tab.url !== 'string'
  )
    return null;
  try {
    const url = new URL(tab.url);
    const host = publicHost(url);
    if (!host || publicAddress(host) || url.port === '0') return null;
    return { host, id: tab.id, windowId: tab.windowId, contextId: context.contextId };
  } catch {
    return null;
  }
}

const SITE_COUNTS = [
  'first',
  'last',
  'rx',
  'tx',
  'connections',
  'sharedConnections',
  'matches',
  'navigations',
  'flags',
  'signals',
];
const SITE_PATTERNS = new Set([
  '',
  'interception',
  'revoked',
  'pin',
  'cluster',
  'fallback',
  'repeat',
  'redirect',
]);
const siteNumber = (n) => Number.isSafeInteger(n) && n >= 0;
const sitePort = (n) => siteNumber(n) && n > 0 && n < 65536;
const siteKeys = (obj, keys) =>
  obj &&
  typeof obj === 'object' &&
  !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length &&
  keys.every((key) => Object.hasOwn(obj, key));

// Allow only the documented aggregate response. No extra native fields can
// ride along in the reply, even when a different helper version is installed.
function validSite(s, host) {
  if (
    !siteKeys(s, [
      ...SITE_COUNTS,
      'enabled',
      'host',
      'start',
      'end',
      'checks',
      'limitedChecks',
      'sampled',
      'total',
      'truncated',
      'series',
      'rows',
    ]) ||
    s.host !== host ||
    s.enabled !== true ||
    typeof s.checks !== 'boolean' ||
    typeof s.limitedChecks !== 'boolean' ||
    !siteNumber(s.sampled) ||
    !siteNumber(s.start) ||
    !siteNumber(s.end) ||
    s.end - s.start !== 299 ||
    !siteNumber(s.total) ||
    s.total > 120000 ||
    !Array.isArray(s.rows) ||
    s.rows.length > 64 ||
    !Array.isArray(s.series) ||
    s.series.length !== 30 ||
    !s.series.every(siteNumber)
  )
    return false;
  const within = (n) => siteNumber(n) && n >= s.start && n <= s.end;
  const countsOK = (r) =>
    SITE_COUNTS.every((key) => siteNumber(r[key])) &&
    typeof r.truncated === 'boolean' &&
    (r.first === 0 || within(r.first)) &&
    (r.last === 0 || within(r.last)) &&
    r.first <= r.last;
  return (
    countsOK(s) &&
    s.rows.every(
      (r) =>
        siteKeys(r, [...SITE_COUNTS, 'host', 'ips', 'ports', 'events', 'truncated']) &&
        countsOK(r) &&
        typeof r.host === 'string' &&
        r.host &&
        publicHost({ protocol: 'https:', hostname: r.host }) === r.host &&
        Array.isArray(r.ips) &&
        r.ips.length <= 5 &&
        r.ips.every((ip) => ip && publicAddress(ip) === ip) &&
        Array.isArray(r.ports) &&
        r.ports.length <= 5 &&
        r.ports.every(sitePort) &&
        Array.isArray(r.events) &&
        r.events.length <= 4 &&
        r.events.every(
          (e) =>
            siteKeys(e, ['t', 'signal', 'pattern', 'port']) &&
            within(e.t) &&
            sitePort(e.port) &&
            SITE_PATTERNS.has(e.pattern) &&
            (HTTPS_ERRORS.has(e.signal) || e.signal === 'HTTP_REDIRECT' || e.signal === 'HTTP_RESPONSE'),
        ),
    )
  );
}

// A short response may finish between socket samples. Keep only successful
// public DNS observations from this relay, in memory. Manifest incognito
// access is disabled. Chromium can omit incognito on webRequest events.
function observation(event, { t, host, source, kind, port }) {
  if (
    (event.incognito !== undefined && event.incognito !== false) ||
    !siteNumber(event.tabId) ||
    event.tabId > 0x7fffffff ||
    !Number.isInteger(event.statusCode) ||
    event.statusCode < 200 ||
    event.statusCode >= 400 ||
    publicAddress(host) ||
    (kind !== 'navigation' && (kind !== 'site' || !source || publicAddress(source)))
  )
    return null;
  return { tabId: event.tabId, t, host, source, port };
}

function expireObservations(session) {
  if (session !== channel) return;
  clearTimeout(session.expiry);
  const now = Date.now();
  let next = Infinity;
  session.observed = session.observed.filter(({ t }) => {
    const expires = (t + WINDOW_SECONDS) * 1000;
    if (expires <= now || t * 1000 > now + 1000) return false;
    next = Math.min(next, expires);
    return true;
  });
  if (next < Infinity) session.expiry = setTimeout(() => expireObservations(session), next - now);
}

function withObservations(site, tab, relay) {
  if (relay !== channel || !relay?.ready || site.truncated || site.total !== site.rows.length) return site;
  expireObservations(relay);
  const known = new Set(site.rows.map((row) => row.host));
  const extra = new Map();
  for (const { tabId, t, host, source, port } of relay.observed) {
    // Only direct navigations have an empty source in this cache.
    if (
      tabId !== tab.id ||
      (source || host) !== tab.host ||
      t < site.start ||
      t > site.end ||
      known.has(host)
    )
      continue;
    if (!extra.has(host)) {
      extra.set(host, {
        host,
        first: t,
        last: t,
        browserOnly: true,
        observations: 0,
        rx: 0,
        tx: 0,
        connections: 0,
        sharedConnections: 0,
        matches: 0,
        navigations: 0,
        flags: 0,
        signals: 0,
        ips: [],
        ports: [],
        events: [],
        truncated: false,
      });
    }
    const row = extra.get(host);
    row.first = Math.min(row.first, t);
    row.last = Math.max(row.last, t);
    row.observations++;
    if (!source) row.navigations++;
    if (!row.ports.includes(port)) {
      if (row.ports.length < 5) row.ports.push(port);
      else row.truncated = true;
    }
  }
  if (!extra.size) return site;
  const rows = [...extra.values()].sort((a, b) => b.last - a.last || b.observations - a.observations);
  const total = site.total + rows.length;
  return {
    ...site,
    total,
    truncated: total > 64,
    rows: site.rows.concat(rows.slice(0, 64 - site.rows.length)),
  };
}

// Separate read-only native connection, one command and one bounded answer.
// Never mix site lookups with delivery health, the check button or the queue.
function readPopupSite(documentId, answer) {
  const relay = channel;
  let port,
    phase = 'opening',
    done = false;
  const finish = (code, host = '', site = null) => {
    if (done) return;
    done = true;
    clearTimeout(deadline);
    closePort(port);
    answer({ code, host, site });
  };
  const unavailable = () => finish('unavailable');
  const deadline = setTimeout(unavailable, 5000);
  activeSite(documentId)
    .then((first) => {
      if (done) return;
      if (!first) return finish('restricted');
      const selectionUnchanged = async () => {
        const latest = await activeSite(documentId);
        return (
          latest &&
          latest.contextId === first.contextId &&
          latest.id === first.id &&
          latest.windowId === first.windowId &&
          latest.host === first.host
        );
      };
      const session = (port = chrome.runtime.connectNative(HOST));
      session.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        if (port === session) unavailable();
      });
      session.onMessage.addListener((data) => {
        if (done || port !== session) return;
        if (phase === 'opening') {
          if (data !== true) return unavailable();
          phase = 'checking';
          selectionUnchanged()
            .then((same) => {
              if (done) return;
              if (!same) return finish('changed');
              phase = 'sent';
              session.postMessage({ action: 'site', host: first.host });
            })
            .catch(unavailable);
          return;
        }
        if (phase !== 'sent') return unavailable();
        port = null;
        closePort(session);
        // Only ASCII fields survive validation, so the serialized character
        // count then equals the UTF-8 length of the accepted wire message.
        if (
          !siteKeys(data, ['site']) ||
          !validSite(data.site, first.host) ||
          JSON.stringify(data).length > 128 * 1024
        )
          return unavailable();
        selectionUnchanged()
          .then((same) => {
            if (done) return;
            if (!same) return finish('changed');
            finish('ready', first.host, withObservations(data.site, first, relay));
          })
          .catch(unavailable);
      });
    })
    .catch(unavailable);
}

function describeEvent(event, requireIP) {
  if (event.incognito || event.fromCache !== false || !Number.isFinite(event.timeStamp)) return null;
  const ip = publicAddress(event.ip);
  // A failed handshake may end before the browser exposes an endpoint.
  // An explicitly present IP must always be public.
  if (!ip && (requireIP || event.ip !== undefined)) return null;
  let destination;
  try {
    destination = new URL(event.url);
  } catch {
    return null;
  }
  const host = publicHost(destination);
  if (!host) return null;
  const port = Number(destination.port || (destination.protocol === 'https:' ? 443 : 80));
  if (!port) return null;
  let source = '';
  let kind = 'unknown';
  if (event.initiator) {
    try {
      const origin = new URL(event.initiator);
      if (origin.protocol === 'chrome-extension:' && /^[a-p]{32}$/.test(origin.hostname)) {
        source = origin.hostname;
        kind = 'extension';
      } else {
        source = publicHost(origin);
        if (source) kind = 'site';
      }
    } catch {
      // 'null' denotes an opaque origin. Do not substitute the target.
    }
  } else if (event.type === 'main_frame') {
    kind = 'navigation';
  }
  return {
    protocol: destination.protocol,
    ip,
    descriptor: { t: Math.floor(event.timeStamp / 1000), port, host, source, kind },
  };
}

// Supplemental records never include the remote IP, even as a literal hostname.
// No target, request ID, header, certificate details or raw error are retained.
function observeTransport({ host, port, source, kind, t }, signal) {
  if (publicAddress(host)) return;
  if (kind === 'site' && publicAddress(source)) {
    kind = 'unknown';
    source = '';
  }
  enqueue({ t, host, port, source, kind, signal });
}

function responseStarted(event) {
  if (!event.incognito) stats.responses++;
  const item = describeEvent(event, true);
  if (!item) return;
  stats.eligible++;
  const { ip, descriptor, protocol } = item;
  enqueue({ ...descriptor, ip }, observation(event, descriptor));
  if (
    protocol === 'http:' &&
    Number.isInteger(event.statusCode) &&
    event.statusCode >= 100 &&
    event.statusCode <= 599
  ) {
    observeTransport(descriptor, 'HTTP_RESPONSE');
  }
}

function beforeRedirect(event) {
  if (
    ![301, 302, 303, 307, 308].includes(event.statusCode) ||
    /internal redirect/i.test(event.statusLine || '')
  )
    return;
  const item = describeEvent(event, false);
  if (item?.protocol !== 'https:') return;
  try {
    const target = new URL(event.redirectUrl);
    if (target.protocol !== 'http:' || !publicHost(target)) return;
  } catch {
    return;
  }
  observeTransport(item.descriptor, 'HTTP_REDIRECT');
}

function errorOccurred(event) {
  if (typeof event.error !== 'string') return;
  const code = event.error.startsWith('net::') ? event.error.slice(5) : event.error;
  if (!HTTPS_ERRORS.has(code)) return;
  const item = describeEvent(event, false);
  if (item?.protocol === 'https:') observeTransport(item.descriptor, code);
}

function closePort(port) {
  try {
    port?.disconnect();
  } catch {
    /* Already closed. */
  }
}

function retire(session) {
  if (channel !== session) return;
  channel = null;
  clearTimeout(timer);
  clearTimeout(session.deadline);
  clearTimeout(session.expiry);
  session.observed.length = 0;
  session.inflight.length = 0;
  for (const entry of pending) entry.observation = null;
  timer = null;
  closePort(session.port);
}

function fail(session, reason) {
  if (session !== channel) return;
  // An interrupted batch may have reached the socket. Never replay it.
  stats.dropped += pending.length + session.outstanding;
  pending.length = 0;
  retire(session);
  code = reason;
  retryAfter = Date.now() + 30000;
}

function watchdog(session) {
  clearTimeout(session.deadline);
  session.deadline = setTimeout(() => fail(session, 'timeout'), 4000);
}

// A stale prefix may span several batches. Keep fresh rows in arrival order
// even if the browser delivered their timestamps out of order.
function discardStale() {
  const now = Math.floor(Date.now() / 1000);
  let kept = 0;
  for (const entry of pending) {
    if (entry.row.t >= now - 8 && entry.row.t <= now + 1) pending[kept++] = entry;
  }
  stats.dropped += pending.length - kept;
  pending.length = kept;
}

function flush(session) {
  if (channel !== session || !session.ready || session.outstanding) return;
  clearTimeout(timer);
  timer = null;
  discardStale();
  const fresh = pending.splice(0, BATCH);
  const batch = fresh.map(({ row }) => row);
  if (!batch.length) return;
  session.outstanding = batch.length;
  session.inflight = fresh.map((entry) => entry.observation).filter(Boolean);
  try {
    session.port.postMessage(batch);
    stats.sent += batch.length;
    stats.checks += batch.filter((r) => r.signal).length;
    watchdog(session);
  } catch (error) {
    fail(session, statusError(error));
  }
}

function connect() {
  const session = {
    port: null,
    outstanding: 0,
    ready: false,
    deadline: null,
    observed: [],
    inflight: [],
    expiry: null,
  };
  code = 'connecting';
  channel = session;
  try {
    const port = (session.port = chrome.runtime.connectNative(HOST));
    watchdog(session);
    port.onDisconnect.addListener(() => {
      const error = chrome.runtime.lastError;
      if (channel !== session) return;
      if (!session.ready || session.outstanding) {
        fail(session, statusError(error));
        return;
      }
      // A 75-second idle exit is normal. Preserve any unsent rows racing it.
      retire(session);
      code = 'idle';
      if (pending.length) connect();
    });
    port.onMessage.addListener((message) => {
      if (channel !== session || message !== true) return;
      if (session.ready && !session.outstanding) return;
      clearTimeout(session.deadline);
      if (session.outstanding) {
        if (session.inflight.length) {
          session.observed.push(...session.inflight);
          session.inflight.length = 0;
          if (session.observed.length > OBSERVATIONS)
            session.observed.splice(0, session.observed.length - OBSERVATIONS);
          expireObservations(session);
        }
        stats.lastAck = Date.now();
        advance(stats.lastAck);
        series[series.length - 1] += session.outstanding;
        stats.delivered += session.outstanding;
        stats.acks++;
        session.outstanding = 0;
      }
      session.ready = true;
      code = 'ready';
      retryAfter = 0;
      flush(session);
    });
  } catch (error) {
    fail(session, statusError(error));
  }
}

// The helper only sends its initial true after connecting to the private
// UNIX socket. A separate, short-lived check never sends a record or counts
// that handshake as a batch acknowledgement.
function checkLink(answer) {
  const test = {};
  probe = test;
  function finish(result) {
    if (probe !== test) return;
    probe = null;
    clearTimeout(test.deadline);
    closePort(test.port);
    stats.checkedAt = Date.now();
    // An idle port might point at an old receiver after pause/resume. Leave
    // any queued or in-flight work on its existing channel undisturbed.
    if (channel?.ready && !channel.outstanding && !pending.length) retire(channel);
    code = result;
    retryAfter = result === 'ready' || channel ? 0 : stats.checkedAt + 30000;
    answer(health());
  }
  try {
    test.port = chrome.runtime.connectNative(HOST);
    test.deadline = setTimeout(() => finish('timeout'), 4000);
    test.port.onDisconnect.addListener(() => finish(statusError(chrome.runtime.lastError)));
    test.port.onMessage.addListener((msg) => {
      if (msg === true) finish('ready');
    });
  } catch (error) {
    finish(statusError(error));
  }
}

function enqueue(row, observation = null) {
  const wait = retryAfter - Date.now();
  if (queued() >= QUEUE_LIMIT) discardStale();
  if ((wait > 0 && wait <= 30000) || queued() >= QUEUE_LIMIT) {
    stats.dropped++;
    return;
  }
  pending.push({ row, observation });
  if (!channel) connect();
  const active = channel;
  if (active?.ready && !active.outstanding && !timer) timer = setTimeout(() => flush(active), 60);
}

chrome.webRequest.onResponseStarted.addListener(responseStarted, { urls: ['http://*/*', 'https://*/*'] });
chrome.webRequest.onBeforeRedirect.addListener(beforeRedirect, { urls: ['https://*/*'] });
chrome.webRequest.onErrorOccurred.addListener(errorOccurred, { urls: ['https://*/*'] });
