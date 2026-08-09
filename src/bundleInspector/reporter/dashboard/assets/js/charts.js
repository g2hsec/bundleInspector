/* BundleInspector dashboard - inline SVG/DOM charts (BI.charts). On-brand violet bars. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el, num = BI.fmt.num;
  var C = BI.charts = BI.charts || {};

  // rows: [{label, value}]. Renders horizontal violet bars (label | track | count).
  C.bar = function (rows, onSelect) {
    var max = 0;
    rows.forEach(function (r) { if (r.value > max) { max = r.value; } });
    max = max || 1;
    var chart = el("div", "bi-barchart");
    rows.forEach(function (r) {
      var row = el(onSelect ? "button" : "div", "bi-barrow" + (onSelect ? " bi-barrow-action" : ""));
      if (onSelect) {
        row.type = "button";
        row.setAttribute("aria-label", r.label + ": " + num(r.value));
        row.addEventListener("click", function () { onSelect(r); });
      }
      row.appendChild(el("div", "lbl", r.label));
      var track = el("div", "bi-bartrack");
      var fill = el("div", "bi-barfill");
      fill.style.width = Math.max(2, Math.round((r.value / max) * 100)) + "%";
      track.appendChild(fill);
      row.appendChild(track);
      row.appendChild(el("div", "cnt", num(r.value)));
      chart.appendChild(row);
    });
    return chart;
  };
})(window.BI = window.BI || {});
