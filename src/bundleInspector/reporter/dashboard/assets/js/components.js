/* BundleInspector dashboard - shared UI building blocks (BI.ui). */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var UI = BI.ui = BI.ui || {};

  UI.tag = function (text, cls) { return el("span", "bi-tag" + (cls ? " " + cls : ""), text); };

  UI.kpi = function (label, value, accent, onActivate) {
    var box = el(onActivate ? "button" : "div", "bi-kpi" + (onActivate ? " bi-kpi-action" : ""));
    if (onActivate) {
      box.type = "button";
      box.addEventListener("click", onActivate);
      box.setAttribute("aria-label", label + ": " + String(value == null ? 0 : value));
    }
    box.appendChild(el("div", "bi-kpi-label", label));
    var shown = (typeof value === "number") ? BI.fmt.num(value) : String(value == null ? "0" : value);
    box.appendChild(el("div", "bi-kpi-value" + (accent ? " bi-accent" : ""), shown));
    return box;
  };

  UI.sevLabel = function (sev) {
    var lab = el("span", "bi-sev-label bi-sev-" + sev);
    lab.appendChild(el("span", "bi-bar"));
    lab.appendChild(el("span", null, sev));
    return lab;
  };

  UI.partyTag = function (isFirstParty) {
    return isFirstParty === false ? UI.tag("vendor", "bi-vendor") : UI.tag("first-party", "bi-firstparty");
  };

  // A static (non-virtualized) table for small collections. headers: [str]; rows: [[cell]].
  // A cell is a Node, a string, or {node, cls}.
  UI.table = function (headers, rows, empty, options) {
    options = options || {};
    if (!rows.length) {
      var noData = el("div", "bi-empty", empty || "No data.");
      noData.setAttribute("role", "status");
      return noData;
    }
    var wrap = el("div", "bi-scroll-x");
    var t = el("table", "bi-table");
    if (options.label) { t.setAttribute("aria-label", options.label); }
    var thead = el("thead"), htr = el("tr");
    headers.forEach(function (h) {
      var th = el("th", null, h);
      th.setAttribute("scope", "col");
      htr.appendChild(th);
    });
    thead.appendChild(htr); t.appendChild(thead);
    var tb = el("tbody");
    rows.forEach(function (cells, rowIndex) {
      var tr = el("tr");
      if (options.onRowClick) {
        tr.className = "bi-table-action";
        tr.tabIndex = 0;
        if (options.rowLabel) { tr.setAttribute("aria-label", options.rowLabel(cells, rowIndex)); }
        tr.addEventListener("click", function () { options.onRowClick(cells, rowIndex); });
        tr.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault(); options.onRowClick(cells, rowIndex);
          }
        });
      }
      cells.forEach(function (c) {
        var td = el("td");
        if (c && c.nodeType) { td.appendChild(c); }
        else if (c && c.node) { td.appendChild(c.node); if (c.cls) { td.className = c.cls; } }
        else { td.textContent = c == null ? "" : String(c); }
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
    t.appendChild(tb); wrap.appendChild(t); return wrap;
  };
})(window.BI = window.BI || {});
