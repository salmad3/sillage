// Column settings belong to this window only. Table nodes are replaced on refresh.
let columnsBusy = false;
const tableColumns = (() => {
  const layouts = new Map(),
    tables = new WeakMap();
  let drag = null,
    menu = null,
    focused = null,
    installed = false;
  function stop(e) {
    e.preventDefault();
    e.stopImmediatePropagation();
  }
  function header(target) {
    const th = target.closest?.('th');
    return th && tables.has(th.closest('table')) ? th : null;
  }
  const visible = (r) => r.heads.filter((h) => !r.layout.hidden.has(h.cellIndex));

  // Normalize only visible columns. Keep widths relative to the table on window resize.
  function widths(r) {
    const { weights } = r.layout;
    const shown = visible(r);
    const sum = shown.reduce((n, h) => n + weights[h.cellIndex], 0);
    shown.forEach((h, i) => {
      const pct = (100 * weights[h.cellIndex]) / sum;
      h.style.width = pct + '%';
      const grip = r.grips[h.cellIndex];
      grip.hidden = i === shown.length - 1;
      grip.setAttribute('aria-valuenow', Math.round(pct));
      grip.setAttribute('aria-valuetext', pct.toFixed(1) + '% of table width');
    });
  }

  function apply(r) {
    if (r.layout.hidden.size || r.hadHidden) {
      for (const row of r.table.rows) {
        for (const cell of row.cells) cell.hidden = r.layout.hidden.has(cell.cellIndex);
      }
      r.hadHidden = r.layout.hidden.size > 0;
    }
    widths(r);
  }

  const watch = new ResizeObserver(() => {
    for (const table of el('content').querySelectorAll('table[data-kind]')) {
      const r = tables.get(table);
      if (r) fitDefault(r);
    }
  });
  function fitDefault(r) {
    if (!inDesk() || r.layout.custom) return;
    const width = el('content').clientWidth;
    let hidden = [];
    if (width < 715) {
      hidden =
        {
          app: width < 610 ? ['Listen', 'Memory'] : ['Listen'],
          process: width < 610 ? ['Start', 'Parent'] : ['Start'],
          link: ['Errors'],
          flow: width < 610 ? ['Type', 'RTT'] : ['RTT'],
        }[r.table.dataset.kind] || [];
    }
    const indices = r.labels.flatMap((x, i) => (hidden.includes(x) ? [i] : []));
    if (indices.length === r.layout.hidden.size && indices.every((i) => r.layout.hidden.has(i))) return;
    r.layout.hidden = new Set(indices);
    apply(r);
    if (menu?.r === r) updateMenu();
  }
  function prepare() {
    closeMenu();
    endDrag(true);
    const resume = focused;
    focused = null;

    const counts = new Map();
    for (const table of document.querySelectorAll('#content table')) {
      if (table.closest('#drawer, #modal')) continue;
      const heads = Array.from(table.tHead?.rows[0]?.cells || []);
      if (heads.length < 2 || heads.some((h) => h.colSpan !== 1 || h.rowSpan !== 1)) continue;
      const labels = heads.map((h, i) => h.textContent.trim() || 'Column ' + (i + 1));
      const signature = JSON.stringify([view === 'overview' ? 'apps' : view, labels]);
      const n = counts.get(signature) || 0;
      counts.set(signature, n + 1);
      if (tables.has(table)) continue;
      const key = signature + n;
      if (!layouts.has(key)) {
        const original = heads.map((h) => parseFloat(h.style.width) || 100 / heads.length);
        layouts.set(key, { original, weights: original.slice(), hidden: new Set() });
      }
      const grips = heads.map((h, i) => {
        h.classList.add('column-head');
        h.tabIndex = 0;
        h.title = labels[i] + ' · Right-click or press Shift+F10 for columns';
        h.setAttribute('aria-haspopup', 'menu');
        h.setAttribute('aria-keyshortcuts', 'Shift+F10 Alt+ArrowDown Alt+ArrowLeft Alt+ArrowRight');
        const grip = document.createElement('span');
        grip.className = 'column-grip';
        grip.tabIndex = 0;
        grip.setAttribute('role', 'separator');
        grip.setAttribute('aria-orientation', 'vertical');
        grip.setAttribute('aria-label', 'Resize ' + labels[i] + ' column');
        grip.title = 'Drag or press Alt+←/→ to resize · Double-click to reset widths';
        h.append(grip);
        return grip;
      });
      const r = { table, heads, labels, grips, layout: layouts.get(key) };
      tables.set(table, r);
      fitDefault(r);
      apply(r);
      // Polling replaces the table node, including a keyboard user's active handle.
      if (resume?.layout === r.layout && document.activeElement === document.body) {
        (resume.grip ? grips : heads)[resume.index].focus({ preventScroll: true });
      }
    }
  }

  // Trade space with the adjacent visible column, keeping the other widths stable.
  function divider(h) {
    const r = tables.get(h.closest('table'));
    const shown = visible(r);
    if (shown.length < 2) return;
    const n = Math.min(shown.indexOf(h), shown.length - 2);
    const left = shown[n],
      right = shown[n + 1];
    const a = left.getBoundingClientRect().width,
      b = right.getBoundingClientRect().width;
    if (!a || !b) return;
    const i = left.cellIndex,
      j = right.cellIndex;
    const original = r.layout.weights.slice();
    return { r, i, j, original, a, b };
  }
  function resize(d, delta) {
    const { r, i, j, original, a, b } = d;
    r.layout.custom = true;
    const w = original[i] + original[j];
    const x = Math.max(Math.min(46, a), Math.min(a + b - Math.min(46, b), a + delta));
    r.layout.weights[i] = (w * x) / (a + b);
    r.layout.weights[j] = w - r.layout.weights[i];
    widths(r);
  }
  function endDrag(cancel) {
    if (!drag) return;
    const { r, original, grip, id } = drag;
    drag = null;
    if (cancel) {
      r.layout.weights = original;
      widths(r);
    }
    if (grip.hasPointerCapture(id)) grip.releasePointerCapture(id);
    grip.classList.remove('dragging');
    document.documentElement.classList.remove('column-resize');
    columnsBusy = false;
  }

  function closeMenu(restore = false) {
    if (!menu) return;
    const { panel, h, r } = menu;
    menu = null;
    panel.remove();
    h.removeAttribute('aria-expanded');
    columnsBusy = false;
    if (restore && h.isConnected) (h.hidden ? visible(r)[0] : h).focus({ preventScroll: true });
  }
  function updateMenu() {
    const { r, items } = menu;
    const only = visible(r).length === 1;
    r.heads.forEach((h, i) => {
      items[i].setAttribute('aria-checked', String(!h.hidden));
      items[i].disabled = only && !h.hidden;
    });
  }
  function choose(button) {
    if (!button || button.disabled) return;
    const { r, items } = menu;
    const i = items.indexOf(button);
    const { layout } = r;
    if (i === r.heads.length) {
      layout.custom = false;
      layout.hidden.clear();
      layout.weights = layout.original.slice();
      apply(r);
      fitDefault(r);
      closeMenu(true);
      return;
    }
    layout.custom = true;
    if (layout.hidden.has(i)) layout.hidden.delete(i);
    else layout.hidden.add(i);
    apply(r);
    updateMenu();
    button.focus({ preventScroll: true });
  }
  function openMenu(h, x, y) {
    closeMenu();
    endDrag(true);
    const r = tables.get(h.closest('table'));
    const panel = document.createElement('div');
    panel.className = 'column-menu';
    panel.setAttribute('role', 'menu');
    panel.setAttribute('aria-label', 'Table columns');
    const title = document.createElement('div');
    title.textContent = 'Show columns';
    panel.append(title);
    const items = [...r.labels, 'Reset columns'].map((label, i) => {
      const button = document.createElement('button');
      button.type = 'button';
      button.tabIndex = -1;
      button.setAttribute('role', i === r.heads.length ? 'menuitem' : 'menuitemcheckbox');
      button.textContent = label;
      panel.append(button);
      return button;
    });
    menu = { r, h, panel, items };
    columnsBusy = true;
    h.setAttribute('aria-expanded', 'true');
    updateMenu();
    document.body.append(panel);
    const rect = h.getBoundingClientRect();
    panel.style.left = Math.max(6, Math.min(x ?? rect.left, innerWidth - panel.offsetWidth - 6)) + 'px';
    panel.style.top = Math.max(6, Math.min(y ?? rect.bottom, innerHeight - panel.offsetHeight - 6)) + 'px';
    const item = items[h.cellIndex];
    (item.disabled ? items.find((b) => !b.disabled) : item).focus();
  }
  function keys(e) {
    if (drag && e.key === 'Escape') {
      stop(e);
      endDrag(true);
      return;
    }
    if (menu) {
      const buttons = menu.items.filter((b) => !b.disabled);
      const i = buttons.indexOf(document.activeElement);
      if (e.key === 'Tab') {
        closeMenu(true);
        return;
      }
      if (e.key === 'Escape') {
        stop(e);
        closeMenu(true);
        return;
      }
      if (e.key === 'Enter' || e.key === ' ') {
        stop(e);
        choose(buttons[i]);
        return;
      }
      if (['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(e.key)) {
        stop(e);
        const next =
          e.key === 'Home' ? 0 : e.key === 'End' ? buttons.length - 1 : i + (e.key === 'ArrowDown' ? 1 : -1);
        buttons[(next + buttons.length) % buttons.length].focus();
      }
      return;
    }
    const h = header(e.target);
    if (!h) return;
    const grip = e.target.classList.contains('column-grip');
    if (
      e.key === 'ContextMenu' ||
      (e.shiftKey && e.key === 'F10') ||
      (e.altKey && e.key === 'ArrowDown') ||
      (e.key === 'Enter' && (grip || !h.hasAttribute('data-sort')))
    ) {
      stop(e);
      openMenu(h);
    } else if ((grip || e.altKey) && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
      stop(e);
      const d = divider(h);
      if (d) resize(d, (e.key === 'ArrowLeft' ? -1 : 1) * (e.shiftKey ? 32 : 10));
    }
  }

  function install() {
    if (installed) return;
    installed = true;
    watch.observe(el('content'));
    const on = (type, fn) => document.addEventListener(type, fn, true);
    // After Escape releases pointer capture, a pending click may target the parent header.
    let fromGrip = false;
    on('keydown', keys);
    on('contextmenu', (e) => {
      const h = header(e.target);
      if (!h) return;
      stop(e);
      if (e.clientX || e.clientY) openMenu(h, e.clientX, e.clientY);
      else openMenu(h);
    });
    on('pointerdown', (e) => {
      focused = null;
      if (menu && !menu.panel.contains(e.target)) closeMenu();
      fromGrip = !!e.target.closest?.('.column-grip');
      if (!fromGrip || e.button !== 0 || e.ctrlKey || drag) return;
      stop(e);
      const d = divider(header(e.target));
      if (!d) return;
      drag = { ...d, id: e.pointerId, x: e.clientX, grip: e.target };
      columnsBusy = true;
      e.target.setPointerCapture(e.pointerId);
      e.target.classList.add('dragging');
      document.documentElement.classList.add('column-resize');
    });
    on('pointermove', (e) => {
      if (drag && e.pointerId === drag.id) {
        stop(e);
        resize(drag, e.clientX - drag.x);
      }
    });
    for (const event of ['pointerup', 'pointercancel', 'lostpointercapture']) {
      on(event, (e) => {
        if (drag && e.pointerId === drag.id) endDrag(event !== 'pointerup');
      });
    }
    on('click', (e) => {
      if (menu && menu.panel.contains(e.target)) {
        stop(e);
        choose(e.target.closest('button'));
      } else if ((fromGrip && e.detail) || e.target.closest?.('.column-grip')) stop(e);
      fromGrip = false;
    });
    on('dblclick', (e) => {
      if (!e.target.closest?.('.column-grip')) return;
      stop(e);
      const r = tables.get(e.target.closest('table'));
      r.layout.weights = r.layout.original.slice();
      widths(r);
    });
    on('scroll', (e) => {
      if (menu && !menu.panel.contains(e.target)) closeMenu();
    });
    on('focusin', (e) => {
      if (menu && !menu.panel.contains(e.target)) closeMenu();
      const h = header(e.target);
      focused = h && {
        layout: tables.get(h.closest('table')).layout,
        index: h.cellIndex,
        grip: e.target.classList.contains('column-grip'),
      };
    });
    for (const event of ['resize', 'blur'])
      window.addEventListener(event, () => {
        closeMenu();
        endDrag(true);
      });
  }
  return { install, prepare };
})();
function installColumns() {
  tableColumns.install();
}
function prepareColumns() {
  tableColumns.prepare();
}
