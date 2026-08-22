/* BundleInspector dashboard - formatting + DOM helpers (BI.fmt). No network, no ES-module. */
(function (BI) {
  "use strict";
  var F = BI.fmt = BI.fmt || {};

  F.escapeHtml = function (s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };
  F.num = function (n) {
    if (BI.i18n && BI.i18n.number) { return BI.i18n.number(n); }
    return (typeof n === "number" && isFinite(n)) ? String(n) : "0";
  };
  F.el = function (tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) { n.className = cls; }
    if (text != null) {
      if (BI.i18n && BI.i18n.isMessage && BI.i18n.isMessage(text)) {
        BI.i18n.bindMessage(n, text);
      } else { n.textContent = String(text); }
    }
    return n;
  };
  F.bytes = function (b) {
    if (typeof b !== "number" || !isFinite(b) || b <= 0) { return "0 B"; }
    var u = ["B", "KB", "MB", "GB"], i = 0, v = b;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (i === 0 ? v : v.toFixed(1)) + " " + u[i];
  };
  F.dur = function (s) {
    if (typeof s !== "number" || !isFinite(s) || s < 0) { return "-"; }
    if (s < 60) { return s.toFixed(s < 10 ? 2 : 1) + "s"; }
    var m = Math.floor(s / 60);
    return m + "m " + Math.round(s - m * 60) + "s";
  };
  F.date = function (iso) {
    if (!iso || typeof iso !== "string") { return "-"; }
    if (BI.i18n && BI.i18n.date) { return BI.i18n.date(iso); }
    return iso.replace("T", " ").replace(/\.\d+.*$/, "").replace(/Z$/, " UTC");
  };
  F.truncate = function (s, n) {
    s = String(s == null ? "" : s);
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  };
})(window.BI = window.BI || {});

/* Canonical operational priority. Raw detector fields remain on each finding for auditability. */
(function (BI) {
  "use strict";
  var T = BI.triage = BI.triage || {};
  var STEP_DOWN = { critical: "high", high: "medium", medium: "low", low: "info", info: "info" };

  T.isNoise = function (finding) {
    var metadata = finding && finding.metadata || {};
    if (metadata.confirmed === true) { return false; }
    return metadata.likely_fp === true
      || (typeof metadata.third_party_file === "string" && metadata.third_party_file.trim() !== "");
  };
  T.severity = function (finding) {
    var severity = finding && finding.severity;
    if (!Object.prototype.hasOwnProperty.call(STEP_DOWN, severity)) { severity = "info"; }
    if (T.isNoise(finding)) { return "info"; }
    var metadata = finding && finding.metadata || {};
    return metadata.confirmed !== true && finding && finding.confidence === "low"
      ? STEP_DOWN[severity] : severity;
  };
  T.riskTier = function (finding) {
    if (T.isNoise(finding)) { return "P3"; }
    var tier = finding && finding.risk_tier;
    var metadata = finding && finding.metadata || {};
    if (metadata.confirmed !== true && finding && finding.confidence === "low"
        && (tier === "P0" || tier === "P1")) {
      return "P2";
    }
    return tier || null;
  };
  T.riskScore = function (finding) {
    var score = finding && finding.risk_score;
    score = typeof score === "number" && isFinite(score) ? Math.max(0, score) : 0;
    if (T.isNoise(finding)) { return 0; }
    var metadata = finding && finding.metadata || {};
    return metadata.confirmed !== true && finding && finding.confidence === "low"
      ? Math.min(score, 4.99) : score;
  };
})(window.BI = window.BI || {});
