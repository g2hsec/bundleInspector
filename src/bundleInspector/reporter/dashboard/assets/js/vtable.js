/* BundleInspector dashboard - accessible, virtualized finding grid. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var V = BI.vtable = BI.vtable || {};
  var OVERSCAN = 6;
  function msg(key, fallback) {
    return BI.i18n ? BI.i18n.message(key, fallback) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }

  V.create = function (opts) {
    opts = opts || {};
    var columns = opts.columns || [];
    var normalRowHeight = opts.rowHeight || 42;
    var compactRowHeight = opts.compactRowHeight || Math.max(30, normalRowHeight - 8);
    var height = opts.height || 560;
    var grid = columns.map(function (c) { return c.width || "1fr"; }).join(" ");
    var rows = [];
    var sortCol = -1, sortDir = 1, scheduled = false, printing = !!opts.printAll;

    function rowHeight() {
      return document.documentElement.getAttribute("data-density") === "compact"
        ? compactRowHeight : normalRowHeight;
    }

    var wrap = el("div", "bi-vt-wrap");
    wrap.setAttribute("role", "grid");
    bindAttr(wrap, "aria-label", opts.label || msg("nav.findings", "Findings"));
    wrap.setAttribute("aria-colcount", String(columns.length));

    var xscroll = el("div", "bi-vt-x");
    var surface = el("div", "bi-vt-surface");
    surface.style.minWidth = opts.minWidth || "940px";
    xscroll.appendChild(surface);
    wrap.appendChild(xscroll);

    var head = el("div", "bi-vt-head");
    head.setAttribute("role", "row");
    head.style.gridTemplateColumns = grid;
    var headers = [];

    function activateSort(ci) {
      if (!columns[ci] || !columns[ci].sort) { return; }
      if (sortCol === ci) { sortDir = -sortDir; } else { sortCol = ci; sortDir = 1; }
      applySort();
      updateHeaders();
      scroll.scrollTop = 0;
      render();
    }

    columns.forEach(function (c, ci) {
      var h = el("div", "bi-vt-hcell" + (c.sort ? " sortable" : ""));
      h.setAttribute("role", "columnheader");
      h.setAttribute("aria-colindex", String(ci + 1));
      h.appendChild(el("span", null, c.label));
      h.appendChild(el("span", "bi-vt-caret"));
      if (c.sort) {
        h.tabIndex = 0;
        h.setAttribute("aria-sort", "none");
        h.addEventListener("click", function () { activateSort(ci); });
        h.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            activateSort(ci);
          }
        });
      }
      headers.push(h);
      head.appendChild(h);
    });
    surface.appendChild(head);

    var scroll = el("div", "bi-vt");
    scroll.style.height = height + "px";
    var body = el("div", "bi-vt-body");
    body.setAttribute("role", "rowgroup");
    var win = el("div", "bi-vt-win");
    var empty = el("div", "bi-vt-empty",
      opts.empty || msg("empty.filter_matches", "No findings match the current filters."));
    empty.setAttribute("role", "status");
    empty.setAttribute("aria-live", "polite");
    empty.setAttribute("data-testid", "findings-empty");
    body.appendChild(win);
    scroll.appendChild(body);
    surface.appendChild(scroll);
    wrap.appendChild(empty);

    function updateHeaders() {
      headers.forEach(function (h, i) {
        var caret = h.querySelector(".bi-vt-caret");
        if (caret) { caret.textContent = i === sortCol ? (sortDir > 0 ? " ^" : " v") : ""; }
        if (h.hasAttribute("aria-sort")) {
          h.setAttribute("aria-sort", i === sortCol ? (sortDir > 0 ? "ascending" : "descending") : "none");
        }
      });
    }

    function applySort() {
      if (sortCol < 0 || !columns[sortCol] || !columns[sortCol].sort) { return; }
      var keyOf = columns[sortCol].sort;
      // A grid with structural rows (for example group headers) orders its own rows.
      if (opts.sortRows) { rows = opts.sortRows(rows.slice(), keyOf, sortDir); return; }
      rows.sort(function (a, b) {
        var ka = keyOf(a), kb = keyOf(b);
        if (ka < kb) { return -sortDir; }
        if (ka > kb) { return sortDir; }
        return 0;
      });
    }

    function focusRow(position) {
      if (!rows.length) { return; }
      position = Math.max(0, Math.min(rows.length - 1, position));
      scroll.scrollTop = position * rowHeight();
      render();
      var target = win.querySelector('[data-row-position="' + position + '"]');
      if (target) { target.focus(); }
    }

    function buildRow(dataIdx, position) {
      var row = el("div", "bi-vt-row");
      row.style.gridTemplateColumns = grid;
      row.style.height = printing ? "auto" : rowHeight() + "px";
      row.setAttribute("role", "row");
      row.setAttribute("aria-rowindex", String(position + 2));
      row.setAttribute("data-row-position", String(position));
      if (opts.rowLabel) { row.setAttribute("aria-label", opts.rowLabel(dataIdx)); }
      columns.forEach(function (column, ci) {
        var cell = el("div", "bi-vt-cell");
        cell.setAttribute("role", "gridcell");
        cell.setAttribute("aria-colindex", String(ci + 1));
        var value = column.cell(dataIdx);
        if (value && value.nodeType) { cell.appendChild(value); }
        else if (BI.i18n && BI.i18n.isMessage && BI.i18n.isMessage(value)) {
          BI.i18n.bindMessage(cell, value);
        }
        else { cell.textContent = value == null ? "" : String(value); }
        row.appendChild(cell);
      });
      if (opts.decorateRow) { opts.decorateRow(row, dataIdx); }
      if (opts.onRowClick) {
        row.tabIndex = 0;
        row.addEventListener("click", function () { opts.onRowClick(dataIdx); });
        row.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault(); opts.onRowClick(dataIdx);
          } else if (event.key === "ArrowDown") {
            event.preventDefault(); focusRow(position + 1);
          } else if (event.key === "ArrowUp") {
            event.preventDefault(); focusRow(position - 1);
          } else if (event.key === "Home") {
            event.preventDefault(); focusRow(0);
          } else if (event.key === "End") {
            event.preventDefault(); focusRow(rows.length - 1);
          } else if (event.key === "PageDown") {
            event.preventDefault(); focusRow(position + Math.max(1, Math.floor(height / rowHeight())));
          } else if (event.key === "PageUp") {
            event.preventDefault(); focusRow(position - Math.max(1, Math.floor(height / rowHeight())));
          }
        });
      }
      return row;
    }

    // Every row is rendered when printing, and for a grid that asks to virtualize only above a
    // row count (`virtualizeAbove`) while it is at or below that count.
    function renderAll() {
      return printing || (typeof opts.virtualizeAbove === "number" && rows.length <= opts.virtualizeAbove);
    }

    function render() {
      var total = rows.length, rh = rowHeight();
      var activeRow = win.contains(document.activeElement)
        ? document.activeElement.getAttribute("data-row-position") : null;
      wrap.setAttribute("aria-rowcount", String(total + 1));
      empty.hidden = total > 0;
      xscroll.hidden = total === 0;
      if (renderAll()) {
        scroll.style.height = "auto";
        body.style.height = "auto";
        win.style.transform = "none";
        win.style.position = "static";
        win.innerHTML = "";
        rows.forEach(function (dataIdx, position) { win.appendChild(buildRow(dataIdx, position)); });
        if (activeRow != null && !printing) {
          var kept = win.querySelector('[data-row-position="' + activeRow + '"]');
          if (kept) { kept.focus({ preventScroll: true }); }
        }
        return;
      }
      scroll.style.height = height + "px";
      win.style.position = "absolute";
      body.style.height = (total * rh) + "px";
      var visible = Math.ceil(height / rh);
      var first = Math.max(0, Math.floor(scroll.scrollTop / rh) - OVERSCAN);
      var last = Math.min(total, first + visible + 2 * OVERSCAN);
      win.style.transform = "translateY(" + (first * rh) + "px)";
      win.innerHTML = "";
      for (var i = first; i < last; i++) { win.appendChild(buildRow(rows[i], i)); }
      if (activeRow != null) {
        var restored = win.querySelector('[data-row-position="' + activeRow + '"]');
        if (restored) { restored.focus({ preventScroll: true }); }
      }
    }

    function onScroll() {
      if (scheduled || renderAll()) { return; }
      scheduled = true;
      window.requestAnimationFrame(function () { scheduled = false; render(); });
    }
    function onDensity() { render(); }
    function beforePrint() { printing = true; render(); }
    function afterPrint() { printing = false; render(); }
    scroll.addEventListener("scroll", onScroll);
    document.addEventListener("bundleinspector:densitychange", onDensity);
    window.addEventListener("beforeprint", beforePrint);
    window.addEventListener("afterprint", afterPrint);

    return {
      element: wrap,
      setRows: function (indexArray, keepScroll) {
        rows = (indexArray || []).slice();
        applySort();
        if (!keepScroll) { scroll.scrollTop = 0; }
        render();
      },
      count: function () { return rows.length; },
      focusFirstRow: function () { focusRow(0); },
      destroy: function () {
        document.removeEventListener("bundleinspector:densitychange", onDensity);
        window.removeEventListener("beforeprint", beforePrint);
        window.removeEventListener("afterprint", afterPrint);
      },
    };
  };
})(window.BI = window.BI || {});
