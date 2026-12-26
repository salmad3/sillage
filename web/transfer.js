// One sampled address, fixed at the flag. Never distribute upload bytes
// among request hosts, or infer process continuity from a shared name.
function ivTransferSummary(d) {
  const { owner, baseline } = d.transfer;
  const trace = baseline.span || baseline;
  const first = owner.byName[0];
  const amount =
    byte(trace.currentTx) + (d.follow.good ? ' including later samples.' : ' sampled at the flag.');
  if (!first) return amount + ' Sender totals could not be verified.';
  if (trace.status === 'compared')
    return (
      amount +
      ' ' +
      N(trace.atOrAbove) +
      ' of ' +
      N(trace.active) +
      ' earlier active periods reached that amount.'
    );
  if (owner.nameCount === 1) return amount + ' Recorded sender · ' + first.name;
  return amount + ' ' + first.name + ' sent ' + byte(first.duringTx + first.followTx) + '.';
}

function ivTransferHosts(service, follow) {
  const render = (label, r) => {
    if (r.state === 'disabled') return 'Site Inspector is off.';
    if (r.state === 'unsupported') return 'No browser evidence for this app.';
    if (r.state === 'none') return label + ' · No matching requests';
    const state = { shared: 'Shared endpoint', partial: 'Partial evidence', observed: 'Observed' }[r.state];
    return (
      label +
      ' · ' +
      state +
      (r.totalTicks ? ' in ' + N(r.matchedTicks) + ' of ' + ivSamples(r.totalTicks, 'sending sample') : '') +
      (r.hosts.length ? ' · ' + r.hosts.map(esc).join(', ') : '') +
      (r.truncated ? ' · Limited' : '')
    );
  };
  const lines = [render('Flag', service.during)];
  if (follow) lines.push(render('Later', service.follow));
  return [...new Set(lines)].join('<br>');
}

function ivPriorUploads(baseline) {
  const prior = (r, label) => {
    const excluded = (r.minutes ?? r.intervals) - r.covered;
    const counts =
      'Uploads seen in ' + N(r.active) + ' of ' + N(r.covered) + ' · ' + N(excluded) + ' excluded';
    return [
      label + '<small>' + counts + '</small>',
      byte(r.currentTx),
      byte(r.medianTx),
      r.status === 'compared'
        ? N(r.atOrAbove) + ' of ' + N(r.active)
        : r.status === 'incomplete'
          ? 'Gaps'
          : 'Too few',
    ];
  };
  const rows = [prior(baseline, 'Flagged minute')];
  if (baseline.span) rows.push(prior(baseline.span, 'Combined · ' + cfSpan(baseline.span.seconds)));
  return (
    ivTable(['Period', 'Sent', 'Prior median', 'At least this much'], rows) +
    '<p>Earlier uploads by this app to the same IP. Ranking requires 90% poll coverage and ten active periods spanning an hour. Some sockets can go unmeasured.' +
    (baseline.shortened ? ' History scan limited.' : '') +
    '</p>'
  );
}

function ivSignature(id) {
  if (!id) return '';
  if (id.error) return esc(id.error);
  if (id.busy) return 'Checking…';
  return (
    'Signature · ' +
    esc(id.signature) +
    (id.developer ? ' · ' + esc(id.developer) : '') +
    (id.warnings || []).map((w) => '<br>' + esc(w)).join('')
  );
}

function ivOwnerTable(s, owner) {
  if (owner.status !== 'matched')
    return '<p>Socket totals do not reconcile. Sender details are unavailable.</p>';
  const pid = s.owners === 'pid';
  const rows = pid ? owner.senders : owner.byName;
  const count = pid ? owner.senderCount : owner.nameCount;
  const choice = (key, label) =>
    `<button data-iv-owners="${key}" aria-pressed="${s.owners === key}">${label}</button>`;
  const table = ivTable(
    [pid ? 'Process ID' : 'Process name', 'At flag', 'Later', 'Total'],
    rows.map((r, i) => {
      let name = esc(r.name);
      if (!pid) {
        name += '<small>' + ivSamples(r.senders, 'PID') + '</small>';
      } else {
        name += '<small>' + (r.pid > 0 ? 'PID ' + r.pid : 'Unknown PID') + '</small>';
        if (r.continuity !== 'observed')
          name +=
            '<small>' +
            (r.continuity === 'ambiguous' ? 'Conflicting task records' : 'Incomplete task history') +
            '</small>';
        else if (r.ppid) name += '<small>Recorded parent · ' + esc(r.parent || 'PID ' + r.ppid) + '</small>';
        if (r.present && r.continuity === 'observed') {
          const id = s.signatures.get(caseProcessKey(r));
          name += `<button data-iv-verify="${i}" aria-label="Verify signature for PID ${r.pid}" aria-disabled="${!!id?.busy}">${id?.busy ? 'Checking…' : 'Verify signature'}</button>`;
          name += `<small role="status" data-iv-result="${i}">${ivSignature(id)}</small>`;
        }
      }
      return [
        name,
        byte(r.duringTx),
        s.data.follow.good ? byte(r.followTx) : '—',
        '<strong>' + byte(r.duringTx + r.followTx) + '</strong>',
      ];
    }),
  );
  return `<div class="ivOwnerMode" role="group" aria-label="Group senders">
    ${choice('name', 'By name')}${choice('pid', 'By process ID')}
    ${rows.length < count ? '<span>Top ' + rows.length + ' of ' + N(count) + '</span>' : ''}
    </div>${table}`;
}

function ivTransferRows(s) {
  const { during, follow, peers, transfer } = s.data;
  const { service, owner, baseline } = transfer;
  const peer = peers[transfer.peer];
  const time = ivStamp(during.start, follow.end);
  const coverage = cfSpan(during.coverage + follow.coverage);
  const range = time + ' · ' + coverage + ' sampled' + (follow.shortened ? ' · Follow-up shortened' : '');
  return [
    `<section class="ivTransfer">
      <strong>${esc(peer.remote)}</strong> · ${esc(service.operator || 'Network unknown')} · Service unconfirmed
      <p>${esc(range)}</p>
      ${ivOwnerTable(s, owner)}
      <h3>Earlier uploads</h3>
      ${ivPriorUploads(baseline)}
      <h3>Request hostnames</h3>
      <p>${ivTransferHosts(service, peer.followTx)}</p>
      <p>A network can host many services. Matching requests cannot establish which one received the upload.</p>
    </section>`,
    s.owners === 'pid'
      ? 'A signature checks the current executable on disk. Verification requires a matching live process.'
      : 'Names can cover several processes. Choose By process ID to inspect individual senders.',
  ];
}

async function ivOwnerAction(s, button) {
  if (s.section.section !== 'transfer') return;
  const scroll = el('ivScroll').scrollTop;
  if (button.dataset.ivOwners) {
    s.owners = button.dataset.ivOwners;
    ivView(s, s.items.indexOf(s.section));
    el('ivScroll').scrollTop = scroll;
    el('ivScroll').querySelector('[aria-pressed=true]').focus({ preventScroll: true });
    return;
  }
  const d = s.data;
  const row = d.transfer.owner.senders[+button.dataset.ivVerify];
  if (!row?.present || row.continuity !== 'observed') return;
  const key = caseProcessKey(row);
  if (s.signatures.get(key)?.busy) return;
  s.signatures.set(key, { busy: true });
  button.setAttribute('aria-disabled', 'true');
  button.textContent = 'Checking…';
  let result;
  try {
    const { signature, developer, warnings } = await caseInspect(row);
    result = { signature, developer, warnings };
  } catch (e) {
    result = { error: e.message };
  }
  if (s !== ivSession || s.data !== d) return;
  s.signatures.set(key, result);
  // The pane may be temporarily hidden behind the AI result, or the
  // user may already be inspecting another sender. Keep focus in place.
  const index = button.dataset.ivVerify;
  const current = el('ivEvidence').querySelector('[data-iv-verify="' + index + '"]');
  if (!current) return;
  current.setAttribute('aria-disabled', 'false');
  current.textContent = 'Recheck signature';
  current.nextElementSibling.innerHTML = ivSignature(result);
}
