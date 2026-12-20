let metric = 'traffic',
  brushing = false;
function boundsForPoint(t, step) {
  const w = Math.max(step * 3, 30);
  return { start: Math.max(S.now - S.retention, Math.round(t - w)), end: Math.min(S.now, Math.round(t + w)) };
}
