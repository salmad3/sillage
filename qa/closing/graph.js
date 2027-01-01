// Inserted only in the disposable dashboard. Observe actual DOM changes
// without polling the web view, which could wake a stalled renderer.
window.watchGraph = () => {
  const axis = () => Array.from(document.querySelectorAll('#sharedPlot svg text')).at(-1)?.textContent;
  const ages = [], frames = [];
  let label = axis(), last = performance.now(), longest = 0, valid = true;
  // WinForms verifies minimization on the native window. A minimized
  // WebView2 controller need not report the page as hidden.
  const recording = () => (windowsHost || document.hidden) && S.live && !S.menuBar;
  if (!label || !recording()) return false;
  const observer = new MutationObserver(() => {
    const next = axis();
    if (!next) return;
    const now = performance.now(), drawn = Date.now() / 1000;
    const point = graphTail().at(-1);
    const sample = point?.t ?? Math.floor(S.sample.ts);
    if (next !== label) {
      ages.push(drawn - sample);
      longest = Math.max(longest, now - last);
      last = now;
      label = next;
    }
    // The axis labels a bucket. Check both displayed values before
    // retaining the underlying single-sample rates for comparison.
    const rates = point ?? (sourceAvailable('physical') ? S.sample : null);
    const down = rates?.down ?? null, up = rates?.up ?? null;
    const values = document.querySelectorAll('#values > strong');
    if (next !== ts(Math.floor(sample / 3) * 3) ||
        values[0]?.innerHTML !== trackVal('down', down) ||
        values[1]?.innerHTML !== trackVal('up', up)) valid = false;
    // A saved snapshot often redraws the latest live reading.
    const previous = frames.at(-1);
    if (previous?.[1] !== sample) frames.push([drawn, sample, down, up]);
    else if (previous[2] !== down || previous[3] !== up) valid = false;
  });
  observer.observe(el('tape'), {childList: true, subtree: true});
  window.endGraphCheck = () => {
    observer.disconnect();
    if (!valid || !recording() || Date.now() / 1000 - S.sample.ts > 12) return null;
    return {gap: Math.max(longest, performance.now() - last) / 1000, ages, frames};
  };
  return true;
};
