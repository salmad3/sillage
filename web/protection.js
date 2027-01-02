// The chooser starts the check in the desktop host. A status read can never
// select a target. Keep the answer separate from snapshots and export rows.
const scanActions = new Set(['scanStatus', 'pickScan', 'cancelScan']);
let scanResult = { state: 'loading' }, scanSequence = 0, scanTimer, scanPending = false;
const priorScan = () => !['loading', 'idle', 'cancelled'].includes(scanResult.state) &&
  !(scanResult.state === 'unavailable' && scanResult.reason === 'missing') &&
  !(scanResult.state === 'incomplete' && scanResult.reason === 'cleanup');

function closeProtection() {
  clearTimeout(scanTimer);
  scanSequence++;
  if (scanPending || priorScan()) stopScan().then(({ state }) => {
    if (state === 'unconfirmed') toast('Could not confirm that the file check stopped.');
  });
  scanResult = { state: 'loading' };
  scanPending = false;
}
// Both hosts can keep a hidden dashboard alive after the window closes.
window.__protectionClosed = () => {
  if (view === 'protection') go('overview');
};

// An incomplete or contradictory reply must never reassure someone about
// a file. Keep only the fields this page can display.
function readScanResult(answer) {
  const { state, reason, signature, bytes, elapsed, engine, definitions } = answer || {};
  if (!['idle', 'unavailable', 'running', 'stopping', 'cancelled', 'incomplete', 'match', 'no_match'].includes(state))
    return { state: 'error' };
  const result = { state, reason };
  if (Number.isSafeInteger(bytes) && bytes >= 0) result.bytes = bytes;
  if (Number.isFinite(elapsed) && elapsed >= 0) result.elapsed = elapsed;
  if (typeof engine === 'string' && /^\d+\.\d+\.\d+$/.test(engine)) result.engine = engine;
  if (Number.isFinite(definitions) && definitions > 0 && Number.isFinite(new Date(definitions * 1000).getTime()))
    result.definitions = definitions;
  if (state === 'match' && typeof signature === 'string' && /^[a-z0-9._-]{1,128}$/i.test(signature))
    result.signature = signature;
  if (state === 'match' || state === 'no_match') {
    if (!result.engine || !result.definitions || !result.bytes || result.elapsed == null ||
        (state === 'match' ? !result.signature : signature != null))
      return { state: 'incomplete', reason: 'failed' };
  }
  return result;
}

const scanStopReply = (answer) => ['idle', 'stopping', 'cancelled'].includes(answer.state) ||
  (answer.state === 'incomplete' && answer.reason === 'cleanup');

async function stopScan() {
  try {
    const answer = readScanResult(await request('cancelScan'));
    if (scanStopReply(answer)) return answer;
  } catch {
    // A native error may contain the selected path.
  }
  return { state: 'unconfirmed' };
}

async function scanRequest(id, action, poll) {
  if (action === 'cancelScan') return stopScan();
  // Clear the old answer before a new selection or a retry. A cancelled
  // picker, invalid file or delayed reply must never inherit its verdict.
  if (!poll && priorScan()) {
    const cleared = await stopScan();
    if (id !== scanSequence || !['idle', 'cancelled'].includes(cleared.state)) return cleared;
    scanResult = { state: 'idle' };
    el('scanAnswer').innerHTML = scanAnswer();
  }
  try {
    const data = await request(action);
    if (action === 'pickScan' && data === null) return { state: 'idle' };
    const answer = readScanResult(data);
    // Only the chooser or polling its active job can produce a verdict.
    if (action === 'scanStatus' && !(poll && scanResult.state === 'running') &&
        answer.state !== 'unavailable' && !scanStopReply(answer)) return { state: 'error' };
    return answer;
  } catch {
    // A timeout doesn't close a native picker or stop a running parser.
    if (id === scanSequence && (poll || action === 'pickScan')) {
      const stopped = await stopScan();
      if (stopped.state !== 'idle') return stopped;
    }
    return { state: 'error' };
  }
}

async function fileAction(action, poll = false) {
  if (view !== 'protection' || scanPending) return;
  const id = ++scanSequence;
  clearTimeout(scanTimer);
  scanPending = !poll;
  const controls = el('scanControls');
  const focused = controls.contains(document.activeElement);
  if (!poll) for (const button of controls.children) button.disabled = true;
  const answer = await scanRequest(id, action, poll);
  if (id !== scanSequence || view !== 'protection') return;
  scanPending = false;
  if (answer.state === 'running' || answer.state === 'stopping') {
    scanTimer = setTimeout(() => fileAction('scanStatus', true), 600);
    if (poll && answer.state === scanResult.state) return; // Keep the Cancel button under the pointer.
  }
  scanResult = answer;
  const active = document.activeElement;
  const restore = controls.contains(active) || (focused && active === document.body);
  el('scanAnswer').innerHTML = scanAnswer();
  el('scanControls').innerHTML = scanControls();
  if (restore) el('scanControls').firstElementChild?.focus({ preventScroll: true });
}

const incompleteScan = {
  busy: 'Another check is still running. Wait for it to finish before choosing another file.',
  cleanup: 'A temporary copy may remain on this device. Sillage tries to remove it before the next check and when you reopen the app.',
  stale: 'The official signatures are missing or out of date. Update them with FreshClam before trying again.',
  invalid_file: 'Choose a single local file. Folders, links and network shares are outside this check.',
  empty: 'The selected file is empty.',
  too_large: 'This file exceeds the 64 MiB limit. Use your usual antivirus to check it.',
  unreadable: 'ClamAV could not read this file. Check that you can access it.',
  changed: 'The file changed during the check. Wait until it finishes saving and try again.',
  encrypted: 'ClamAV could not inspect encrypted content. Confirm the source before you open it.',
  limit: 'ClamAV reached a scan limit. Some content may have gone unchecked.',
  timeout: 'The check stopped after two minutes. Some content may have gone unchecked.',
  failed: 'ClamAV could not finish the check. Check your installation and try again.',
};

function scanVerdict({ state, reason }) {
  switch (state) {
    case 'loading': return ['Looking for ClamAV…', ''];
    case 'unavailable': {
      const setup = windowsHost
        ? 'Extract the Windows ZIP from clamav.net into C:\\Program Files\\ClamAV. Use 1.4.7 for x64 or 1.5.5 for ARM64.'
        : 'Use the official macOS installer from clamav.net.';
      return [reason === 'unsupported' ? 'ClamAV couldn’t be verified' : 'Set up ClamAV',
        setup + ' Run FreshClam to download the signatures, then check again.'];
    }
    case 'idle': return ['Check a file for malware', 'Choose one local file up to 64 MiB. ClamAV compares it with the signatures on this device.'];
    case 'running': return ['Checking the file…', 'This can take up to two minutes. Leaving this page stops the check.'];
    case 'stopping': return ['Stopping the check…', 'Waiting for ClamAV to stop and Sillage to remove its temporary copy.'];
    case 'unconfirmed': return ['Stop unconfirmed', 'The check may still be running. Try stopping it again before choosing another file.'];
    case 'cancelled': return ['Check cancelled', 'The check stopped before it could give a result.'];
    case 'match': return ['ClamAV found a match', 'Keep the file closed. A match can be a false alarm. Verify the sender through another channel and check the file with your usual antivirus.'];
    case 'no_match': return ['ClamAV reported no match', 'The file could still be harmful. Confirm its source before you open it.'];
    case 'incomplete': return ['File check incomplete', Object.hasOwn(incompleteScan, reason) ? incompleteScan[reason] : incompleteScan.failed];
    default: return ['Scanner unavailable', 'Sillage couldn’t verify the status of the check. Try again before choosing a file.'];
  }
}

function scanAnswer() {
  const { state, signature, engine, bytes, elapsed, definitions } = scanResult;
  const [heading, advice] = scanVerdict(scanResult);
  const facts = [];
  if (state === 'match' && signature) facts.push(['Signature', signature]);
  if (engine) facts.push(['ClamAV', engine]);
  if (definitions) facts.push(['Signatures dated', new Date(definitions * 1000).toLocaleDateString('en-US', { dateStyle: 'medium' })]);
  if (bytes != null) facts.push(['File size', byte(bytes)]);
  if (elapsed != null) facts.push(['Elapsed', elapsed.toFixed(2) + ' s']);
  return `<h1 data-state="${esc(state)}">${esc(heading)}</h1><p>${esc(advice)}</p>` +
    (facts.length ? '<dl>' + facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('') + '</dl>' : '');
}

function scanControls() {
  const { state } = scanResult;
  const primary = 'data-intent="primary"' + (scanPending ? ' disabled' : '');
  if (state === 'loading' || state === 'stopping') return '';
  if (state === 'unconfirmed') return btn('cancelScan', 'Try stopping again', '', '', '', primary);
  if (state === 'running') return btn('cancelScan', 'Cancel check', '', '', '', primary);
  if (!['idle', 'cancelled', 'match', 'no_match', 'incomplete'].includes(state))
    return btn('scanStatus', 'Check again', 'refresh-cw', '', '', primary);
  const done = priorScan();
  return btn('pickScan', done ? 'Choose another file…' : 'Choose file…', 'folder-open', '', '', primary) +
    (done ? btn('cancelScan', 'Clear result', '', '', '', 'data-intent="secondary"' + (scanPending ? ' disabled' : '')) : '');
}

function protectionPage() {
  return `<section class="fileCheck" aria-label="File check">
    <div class="scanLabel">${icon('file-search')} File check</div>
    <div id="scanAnswer" role="status" aria-atomic="true">${scanAnswer()}</div>
    <div id="scanControls">${scanControls()}</div>
    <dl class="scanNotes">
      <div><dt>Coverage</dt><dd>Sillage never scans automatically. Keep your usual antivirus on for continuous protection.</dd></div>
      <div><dt>Signatures</dt><dd>The check requires official signatures updated within the last three days.</dd></div>
      <div><dt>Privacy</dt><dd>Sillage checks a temporary copy on this device. The result stays out of history and agent access. Leaving this page clears it.</dd></div>
    </dl>
  </section>`;
}
