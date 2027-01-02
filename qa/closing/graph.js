// Inserted only in the disposable dashboard. Observe actual DOM changes
// without polling the web view, which could wake a stalled renderer.
window.watchGraph = () => {
  const axis = () => Array.from(document.querySelectorAll('#sharedPlot svg text')).at(-1)?.textContent;
  const ages = [], frames = [], updates = [], refreshes = [];
  let valid = true;
  // WinForms verifies minimization on the native window. A minimized
  // WebView2 controller need not report the page as hidden.
  const recording = () => (windowsHost || document.hidden) && S.live && !S.menuBar;
  if (!axis() || !recording()) return false;
  const started = performance.now();
  const elapsed = () => (performance.now() - started) / 1000;
  // Record when the native wake-up reaches WebKit. Never request one.
  const refresh = window.__backgroundRefresh;
  if (!windowsHost) window.__backgroundRefresh = () => {
    refreshes.push(elapsed());
    return refresh();
  };
  const baseline = graphTail().at(-1)?.t ?? Math.floor(S.sample.ts);
  const observer = new MutationObserver(() => {
    const next = axis();
    if (!next) return;
    const now = elapsed(), drawn = Date.now() / 1000;
    const point = graphTail().at(-1);
    const sample = point?.t ?? Math.floor(S.sample.ts);
    // The axis labels a bucket. Check both displayed values before
    // retaining the underlying single-sample rates for comparison.
    const rates = point ?? (sourceAvailable('physical') ? S.sample : null);
    const down = rates?.down ?? null, up = rates?.up ?? null;
    const values = document.querySelectorAll('#values > strong');
    if (!recording() || next !== ts(Math.floor(sample / 3) * 3) ||
        values[0]?.innerHTML !== trackVal('down', down) ||
        values[1]?.innerHTML !== trackVal('up', up)) valid = false;
    // One axis bucket can contain two samples. A snapshot can also redraw
    // a live reading, which must not reset the measured interval.
    const previous = frames.at(-1);
    const last = previous?.[1] ?? baseline;
    if (sample > last) {
      frames.push([drawn, sample, down, up]);
      updates.push(now);
      ages.push(drawn - sample);
    } else if (sample < last || (previous && (previous[2] !== down || previous[3] !== up))) {
      valid = false;
    }
  });
  observer.observe(el('tape'), {childList: true, subtree: true});
  window.endGraphCheck = () => {
    observer.disconnect();
    if (!windowsHost) window.__backgroundRefresh = refresh;
    if (!valid || !recording() || Date.now() / 1000 - S.sample.ts > 12) return null;
    const duration = elapsed();
    let last = 0, gap = 0;
    for (const at of [...updates, duration]) {
      gap = Math.max(gap, at - last);
      last = at;
    }
    return {gap, ages, frames, timing: {updates, refreshes, duration}};
  };
  return true;
};
