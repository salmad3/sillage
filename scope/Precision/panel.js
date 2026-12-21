// Loaded by the alternate popup only. Never include measurements in the
// diagnostics page, the site estimate or the copyable link report.
(() => {
  const panel = el('meter'),
    button = el('showMeter'),
    toggle = el('meterToggle');
  let generation = 0;
  let ticket = '';
  let running = false;
  let timer;

  function reset() {
    generation++;
    clearTimeout(timer);
    ticket = '';
    running = false;
    toggle.disabled = true;
    el('meterBytes').removeAttribute('title');
    el('meterSite').removeAttribute('title');
    button.removeAttribute('data-live');
    panel.removeAttribute('data-live');
    el('meterReadout').hidden = el('meterError').hidden = el('meterIntro').hidden = true;
    for (const id of ['Site', 'Time', 'Bytes', 'Count', 'IDs', 'List', 'Error', 'Coverage'])
      el('meter' + id).replaceChildren();
    el('meterState').textContent = 'This tab';
  }

  function close() {
    reset();
    panel.hidden = true;
    button.setAttribute('aria-pressed', 'false');
  }

  function label(key, token) {
    return textNode('span', key + ' ' + token.slice(0, 8).toUpperCase());
  }

  function quantity(count, unit) {
    return number.format(count) + ' ' + unit + (count === 1 ? '' : 's');
  }

  function display(result) {
    const wasRunning = running;
    const scroll = el('meterList').scrollTop;
    reset();
    if (!result || result.error) {
      el('meterError').textContent =
        result?.error || 'No reply from Site Inspector. Reopen the popup to try again.';
      el('meterError').hidden = false;
      toggle.textContent = 'Check again';
      toggle.disabled = false;
      return;
    }
    el('meterSite').textContent = el('meterSite').title = result.site;
    running = result.active;
    ticket = result.ticket || '';
    button.toggleAttribute('data-live', running);
    panel.toggleAttribute('data-live', running);
    toggle.textContent = running ? 'Stop measuring' : 'Start measuring';
    toggle.disabled = false;
    el('meterState').textContent = running ? 'Measuring' : wasRunning ? 'Measurement ended' : 'This tab';
    el('meterIntro').hidden = running;
    el('meterReadout').hidden = !running;
    if (running) {
      const remaining = Math.max(0, result.start + 300 - Math.floor(Date.now() / 1000));
      el('meterTime').textContent =
        Math.floor(remaining / 60) + ':' + String(remaining % 60).padStart(2, '0') + ' left';
      el('meterBytes').textContent = sizeSite(result.rx);
      el('meterBytes').title = quantity(result.rx, 'byte');
      el('meterCount').textContent = number.format(result.requests);
      el('meterIDs').append(label('Profile', result.profile), label('Tab', result.tab));
      for (const row of result.rows) {
        const item = document.createElement('div');
        item.title = [row.host, quantity(row.requests, 'response'), quantity(row.rx, 'byte')].join(' · ');
        item.append(textNode('span', row.host), textNode('b', sizeSite(row.rx)));
        el('meterList').append(item);
      }
      el('meterList').scrollTop = scroll;
      const skipped = result.skipped ? ' · ' + number.format(result.skipped) + ' skipped' : '';
      el('meterCoverage').textContent =
        (result.requests
          ? 'History in Browser activity → Tabs'
          : 'Waiting for responses. Reload or use the page to generate traffic.') + skipped;
    }
    // Refresh a waiting screen before its single-use start ticket expires.
    timer = setTimeout(() => update('measureStatus'), running ? 1000 : 45000);
  }

  async function update(action) {
    clearTimeout(timer);
    if (document.hidden || panel.hidden) return;
    const current = ++generation;
    if (action !== 'measureStatus') {
      toggle.disabled = true;
      toggle.textContent = running ? 'Stopping…' : 'Connecting…';
    }
    const message = action === 'measureStart' ? { action, ticket } : { action };
    const result = await chrome.runtime.sendMessage(message).catch(() => null);
    if (generation !== current || panel.hidden || document.hidden) return;
    if (action === 'measureStop' && !result?.error) return update('measureStatus');
    display(result);
  }

  el('amountLabel').title = 'Socket estimate for this site across tabs and profiles in this browser';
  toggle.onclick = () => update(running ? 'measureStop' : ticket ? 'measureStart' : 'measureStatus');
  button.onclick = () => {
    if (!isPopup) return;
    if (!panel.hidden) {
      close();
      switchSite(true);
      return;
    }
    switchSite(false);
    el('diagnostics').hidden = true;
    el('showLink').querySelector('span').textContent = 'Link';
    el('showLink').title = 'Local link and delivery counters';
    button.setAttribute('aria-pressed', 'true');
    panel.hidden = false;
    update('measureStatus');
  };
  el('showLink').onclick = () => {
    const returnToSite = panel.hidden && siteEl.hidden;
    close();
    switchSite(returnToSite);
  };
  document.addEventListener('visibilitychange', () => {
    if (panel.hidden) return;
    if (document.hidden) reset();
    else update('measureStatus');
  });
})();
