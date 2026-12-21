// Precision uses its own native port. A normal webRequest response or socket
// match is never used to populate an individual tab's received byte count.
'use strict';

let meterPort = null;
const meterOffline = 'Open Sillage 2.10 or later, enable Request sources and resume monitoring.';
const meterChanged = 'The active tab changed. Reopen Site Inspector on the tab you want to measure.';

function releaseMeter(link, failed) {
  if (link !== meterPort) return;
  meterPort = null;
  clearTimeout(link.timer);
  link.rows.length = 0;
  link.resolve(false);
  if (failed) tabMeter.stopAll();
  closePort(link.port);
}

function flushMeter(link) {
  if (link !== meterPort || link.state !== 'ready') return;
  clearTimeout(link.timer);
  if (!link.rows.length && !tabMeter.busy() && !link.starting) return releaseMeter(link, false);
  const rows = link.rows.splice(0, BATCH);
  link.state = 'sending';
  link.count = rows.length;
  link.timer = setTimeout(() => releaseMeter(link, true), 4000);
  try {
    link.port.postMessage(rows);
  } catch {
    releaseMeter(link, true);
  }
}

function sendMeasurement(row) {
  const link = meterPort;
  if (!link || !['ready', 'sending'].includes(link.state)) return false;
  if (link.rows.length >= 1024) {
    releaseMeter(link, true);
    return false;
  }
  link.rows.push(row);
  if (link.state === 'ready' && link.rows.length === 1) {
    clearTimeout(link.timer);
    link.timer = setTimeout(() => flushMeter(link), 40);
  }
  return true;
}

function openMeter() {
  if (meterPort) return meterPort;
  const port = chrome.runtime.connectNative(HOST);
  const link = { port, state: 'opening', rows: [], count: 0, starting: 0 };
  link.opened = new Promise((resolve) => {
    link.resolve = resolve;
  });
  meterPort = link;
  link.timer = setTimeout(() => releaseMeter(link, true), 4000);
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    releaseMeter(link, true);
  });
  port.onMessage.addListener((data) => {
    if (link !== meterPort) return;
    if (link.state === 'opening' && data === true) {
      link.state = 'sending';
      try {
        port.postMessage({ action: 'measure' });
      } catch {
        releaseMeter(link, true);
      }
      return;
    }
    if (link.state !== 'sending' || !siteKeys(data, ['measured']) || data.measured !== link.count)
      return releaseMeter(link, true);
    clearTimeout(link.timer);
    link.state = 'ready';
    link.resolve(true);
    // Heartbeats carry no browsing metadata and stop after the final flush.
    link.timer = setTimeout(() => flushMeter(link), link.rows.length ? 0 : 1800);
  });
  return link;
}

// A short-lived, one-use confirmation associates a Start click with the
// exact tab and popup that displayed the consent text. No tab ID is accepted
// from the message. A full diagnostics page cannot initiate measurements.
let confirmation = null;
let expiry;
function clearPermit() {
  clearTimeout(expiry);
  confirmation = null;
}
function sameSelection(a, b) {
  return (
    a && b && a.id === b.id && a.windowId === b.windowId && a.host === b.host && a.contextId === b.contextId
  );
}

async function meterAction(action, documentId, ticket) {
  const current = await activeSite(documentId);
  if (!current) return { error: 'Open a regular public website to measure a tab.' };
  if (action === 'measureStatus') {
    const result = await tabMeter.status(current);
    if (!sameSelection(current, await activeSite(documentId))) return { error: meterChanged };
    if (!result.active) {
      clearPermit();
      expiry = setTimeout(clearPermit, 60000);
      confirmation = { current, ticket: crypto.randomUUID(), expires: Date.now() + 60000 };
      return { ...result, ticket: confirmation.ticket };
    }
    return result;
  }
  if (action === 'measureStop') return tabMeter.stop(current);
  const permit = confirmation;
  clearPermit();
  if (
    !permit ||
    ticket !== permit.ticket ||
    Date.now() > permit.expires ||
    !sameSelection(permit.current, current)
  )
    return { error: meterChanged };
  const link = openMeter();
  link.starting++;
  try {
    if (!(await link.opened) || meterPort !== link) return { error: meterOffline };
    if (!sameSelection(current, await activeSite(documentId))) return { error: meterChanged };
    // A failed link already stops every session it could have started.
    // Never start after that cleanup or stop a later session by tab ID.
    if (meterPort !== link) return { error: meterOffline };
    const result = await tabMeter.start(current);
    return meterPort === link ? result : { error: meterOffline };
  } finally {
    link.starting--;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, answer) => {
  if (
    sender?.id !== chrome.runtime.id ||
    sender.url !== chrome.runtime.getURL('status.html') ||
    sender.tab !== undefined ||
    (sender.frameId !== undefined && sender.frameId !== 0) ||
    !msg ||
    !['measureStatus', 'measureStart', 'measureStop'].includes(msg.action) ||
    !siteKeys(msg, msg.action === 'measureStart' ? ['action', 'ticket'] : ['action'])
  )
    return;
  meterAction(msg.action, sender.documentId, msg.ticket).then(answer, () => answer({ error: meterOffline }));
  return true;
});
