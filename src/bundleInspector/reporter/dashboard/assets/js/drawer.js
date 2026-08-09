/*
 * BundleInspector dashboard - per-finding drill-down drawer (BI.drawer), IA section G.
 * Content is the tested, Python-produced fragment (snippet_html, why/impact/fix, flow) plus the
 * finding's own (already-masked) fields. snippet_html is injected via innerHTML because it is
 * autoescaped + masked at the Python layer; every other raw value goes through textContent.
 */
(function (BI) {
  "use strict";
  var el = BI.fmt.el, esc = BI.fmt.escapeHtml;
  var D = BI.drawer = BI.drawer || {};

  var current = null, lastFocus = null, appRoot = null;

  function focusables(container) {
    var sel = 'a[href], button:not([disabled]), input:not([disabled]), select, textarea, ' +
      'summary, [tabindex]:not([tabindex="-1"])';
    return Array.prototype.slice.call(container.querySelectorAll(sel))
      .filter(function (e) { return e.offsetParent !== null || e === document.activeElement; });
  }

  function close() {
    if (!current) { return; }
    document.removeEventListener("keydown", onKey, true);
    current.remove();
    current = null;
    if (appRoot) { appRoot.inert = false; appRoot.removeAttribute("aria-hidden"); appRoot = null; }
    if (lastFocus && lastFocus.focus) { lastFocus.focus(); }
  }
  function onKey(e) {
    if (!current) { return; }
    if (e.key === "Escape") { e.preventDefault(); close(); return; }
    if (e.key === "Tab") {
      // trap Tab within the dialog so focus cannot reach the (inert) background
      var f = focusables(current);
      if (!f.length) { e.preventDefault(); return; }
      var first = f[0], last = f[f.length - 1], act = document.activeElement;
      if (e.shiftKey && (act === first || !current.contains(act))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (act === last || !current.contains(act))) { e.preventDefault(); first.focus(); }
    }
  }

  function meta(label, value) {
    var cell = el("div", "bi-dr-meta");
    cell.appendChild(el("div", "k", label));
    cell.appendChild(el("div", "v", value == null || value === "" ? "-" : String(value)));
    return cell;
  }
  function badge(text, cls) { return el("span", "bi-badge " + cls, text); }

  D.open = function (finding, fragment) {
    finding = finding || {};
    fragment = fragment || {};
    close();
    lastFocus = document.activeElement;

    var overlay = el("div", "bi-drawer-overlay");
    overlay.addEventListener("click", function (e) { if (e.target === overlay) { close(); } });
    var panel = el("aside", "bi-drawer");
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-modal", "true");
    panel.setAttribute("aria-labelledby", "bi-dr-title");

    var ev = finding.evidence || {};
    var md = finding.metadata || {};
    var sev = BI.triage.severity(finding);
    var riskTier = BI.triage.riskTier(finding) || "-";

    // header
    var head = el("div", "bi-dr-head");
    var htitle = el("div", "bi-dr-titlewrap");
    htitle.appendChild(BI.ui.sevLabel(sev));
    var titleEl = el("h3", "bi-dr-title", finding.title || finding.value_type || "Finding");
    titleEl.id = "bi-dr-title";
    htitle.appendChild(titleEl);
    head.appendChild(htitle);
    var closeBtn = el("button", "bi-btn", "Close");
    closeBtn.type = "button";
    closeBtn.setAttribute("aria-label", "Close details");
    closeBtn.addEventListener("click", close);
    head.appendChild(closeBtn);
    panel.appendChild(head);

    var bodyWrap = el("div", "bi-dr-body");

    // badges
    var badges = el("div", "bi-dr-badges");
    if (fragment.confirmed) { badges.appendChild(badge("CONFIRMED", "bi-b-confirmed")); }
    if (fragment.likely_fp) { badges.appendChild(badge("LIKELY FP", "bi-b-fp")); }
    else if (fragment.noise) { badges.appendChild(badge("DEMOTED", "bi-b-fp")); }
    if (fragment.third_party) { badges.appendChild(badge("vendor: " + fragment.third_party, "bi-b-vendor")); }
    if (fragment.download && fragment.download.primary_risk) {
      badges.appendChild(badge("DOWNLOAD: " + fragment.download.primary_risk, "bi-b-download"));
    }
    if (badges.childNodes.length) { bodyWrap.appendChild(badges); }

    // meta grid
    var grid = el("div", "bi-dr-grid");
    grid.appendChild(meta("Category", finding.category));
    grid.appendChild(meta("Type", finding.value_type));
    grid.appendChild(meta("Confidence", finding.confidence));
    grid.appendChild(meta("Risk tier", riskTier));
    if (sev !== (finding.severity || "info") || riskTier !== (finding.risk_tier || "-")) {
      grid.appendChild(meta(
        "Raw detector priority",
        (finding.severity || "info") + " / " + (finding.risk_tier || "-")
      ));
    }
    grid.appendChild(meta("AI finding reference", fragment.ai_finding_ref || "-"));
    grid.appendChild(meta("Party", md.third_party_file ? ("vendor (" + md.third_party_file + ")") : "first-party"));
    grid.appendChild(meta("Location", (ev.file_url || "-") + (ev.line ? ":" + ev.line : "")));
    bodyWrap.appendChild(grid);

    // extracted / masked value
    var value = finding.masked_value != null ? finding.masked_value : finding.extracted_value;
    if (value) {
      var vsec = el("div", "bi-dr-sec");
      vsec.appendChild(el("div", "bi-dr-h", "Value"));
      vsec.appendChild(el("div", "bi-dr-value", value));
      bodyWrap.appendChild(vsec);
    }

    // endpoint request contract (enh3)
    if (md.request_contract) {
      var contract = md.request_contract;
      var csec = el("div", "bi-dr-sec");
      csec.appendChild(el("div", "bi-dr-h", "Request contract"));
      var cgrid = el("div", "bi-dr-grid");
      cgrid.appendChild(meta("Method", contract.method || "GET"));
      cgrid.appendChild(meta("Content-Type", contract.content_type || "-"));
      if (contract.body && contract.body.kind) { cgrid.appendChild(meta("Body", contract.body.kind)); }
      if (contract.confidence) { cgrid.appendChild(meta("Confidence", contract.confidence)); }
      csec.appendChild(cgrid);
      bodyWrap.appendChild(csec);
    }
    // replayable PoC (enh3) - curl + fetch with placeholders, never live credentials
    if (fragment.poc) {
      var psec = el("div", "bi-dr-sec");
      psec.appendChild(el("div", "bi-dr-h", "Replayable PoC"));
      ["curl", "fetch"].forEach(function (k) {
        if (!fragment.poc[k]) { return; }
        psec.appendChild(el("div", "bi-dr-poc-label", k));
        var pre = el("pre", "bi-code"); pre.textContent = fragment.poc[k];
        psec.appendChild(pre);
      });
      bodyWrap.appendChild(psec);
    }
    // IDOR parameters (enh4)
    if (md.idor_params && md.idor_params.length) {
      var isec = el("div", "bi-dr-sec");
      isec.appendChild(el("div", "bi-dr-h", "IDOR parameters"));
      var iw = el("div", "bi-dr-tags");
      md.idor_params.forEach(function (p) {
        var t = p.type || p.value_type;
        iw.appendChild(BI.ui.tag((p.segment || "param") + (t ? " (" + t + ")" : ""), "bi-vendor"));
      });
      isec.appendChild(iw);
      bodyWrap.appendChild(isec);
    }
    // HTTP method-flip candidates (enh4)
    if (md.method_flip && md.method_flip.length) {
      var msec = el("div", "bi-dr-sec");
      msec.appendChild(el("div", "bi-dr-h", "Method-flip candidates"));
      var mw = el("div", "bi-dr-tags");
      md.method_flip.forEach(function (m) { mw.appendChild(BI.ui.tag(m, "bi-vendor")); });
      msec.appendChild(mw);
      bodyWrap.appendChild(msec);
    }

    // dangerous value
    if (fragment.danger_value) {
      var dsec = el("div", "bi-dr-sec");
      dsec.appendChild(el("div", "bi-dr-h", "Dangerous value"));
      dsec.appendChild(el("div", "bi-dr-value bi-danger", fragment.danger_value));
      bodyWrap.appendChild(dsec);
    }

    // download surface (path traversal / arbitrary file read) - risk + the dangerous parameter
    if (fragment.download && fragment.download.is_download) {
      var dl = fragment.download;
      var dlsec = el("div", "bi-dr-sec");
      dlsec.appendChild(el("div", "bi-dr-h", "Download surface"));
      if (dl.primary_risk) {
        dlsec.appendChild(el("div", "bi-dr-value bi-danger", "risk: " + dl.primary_risk));
      }
      if (dl.note) { dlsec.appendChild(el("p", "bi-dr-p", dl.note)); }
      bodyWrap.appendChild(dlsec);
    }

    // flow steps
    if (fragment.flow && fragment.flow.length) {
      var fsec = el("div", "bi-dr-sec");
      fsec.appendChild(el("div", "bi-dr-h", "Data flow (source -> sink)"));
      var flow = el("div", "bi-flow");
      fragment.flow.forEach(function (step, i) {
        if (i) { flow.appendChild(el("span", "bi-flow-arrow", "->")); }
        var pill = el("span", "bi-flow-pill bi-flow-" + step.kind);
        pill.appendChild(el("span", "bi-flow-kind", step.kind));
        pill.appendChild(el("span", null, step.label + (step.line ? " @L" + step.line : "")));
        flow.appendChild(pill);
      });
      fsec.appendChild(flow);
      bodyWrap.appendChild(fsec);
    }

    // why / impact / fix
    [["Why it matters", fragment.why], ["Impact", fragment.impact], ["Fix", fragment.fix]]
      .forEach(function (kv) {
        if (!kv[1]) { return; }
        var s = el("div", "bi-dr-sec");
        s.appendChild(el("div", "bi-dr-h", kv[0]));
        s.appendChild(el("p", "bi-dr-p", kv[1]));
        bodyWrap.appendChild(s);
      });

    // original source (source-map)
    if (ev.original_file_url) {
      var osec = el("div", "bi-dr-sec");
      osec.appendChild(el("div", "bi-dr-h", "ORIGINAL SOURCE"));
      osec.appendChild(el("div", "bi-dr-value",
        ev.original_file_url + (ev.original_line ? ":" + ev.original_line : "")));
      if (md.original_snippet) {
        var pre = el("pre", "bi-code");
        pre.textContent = md.original_snippet;
        osec.appendChild(pre);
      }
      bodyWrap.appendChild(osec);
    }

    // highlighted snippet (Python-produced, autoescaped + masked)
    if (fragment.snippet_html) {
      var ssec = el("div", "bi-dr-sec");
      ssec.appendChild(el("div", "bi-dr-h", "Snippet"));
      var code = el("pre", "bi-code");
      code.innerHTML = fragment.snippet_html;
      ssec.appendChild(code);
      bodyWrap.appendChild(ssec);
    }

    // tags + raw metadata inspector
    if ((finding.tags && finding.tags.length) || (md && Object.keys(md).length)) {
      var det = el("details", "bi-dr-meta-inspect");
      det.appendChild(el("summary", null, "Tags & metadata"));
      if (finding.tags && finding.tags.length) {
        var tw = el("div", "bi-dr-tags");
        finding.tags.forEach(function (t) { tw.appendChild(BI.ui.tag(t)); });
        det.appendChild(tw);
      }
      var mpre = el("pre", "bi-code");
      try { mpre.textContent = JSON.stringify(md, null, 2); } catch (e) { mpre.textContent = "{}"; }
      det.appendChild(mpre);
      bodyWrap.appendChild(det);
    }

    panel.appendChild(bodyWrap);
    overlay.appendChild(panel);
    appRoot = document.getElementById("app");
    if (appRoot) { appRoot.inert = true; appRoot.setAttribute("aria-hidden", "true"); }
    document.body.appendChild(overlay);
    current = overlay;
    document.addEventListener("keydown", onKey, true);
    closeBtn.focus();
  };

  D.openAsset = function (asset) {
    asset = asset || {};
    var provenance = (asset.provenance || []).map(function (item) {
      return {
        url: item.url || "",
        initiator: item.initiator || "",
        load_context: item.load_context || "",
        method: item.method || "",
      };
    });
    D.open({
      title: asset.url || "JavaScript asset",
      category: "asset",
      severity: asset.parse_success === false ? "medium" : "info",
      confidence: "high",
      value_type: asset.language_hint || "javascript",
      extracted_value: asset.url || "",
      evidence: {
        file_url: asset.url || "",
        file_hash: asset.content_hash || "",
        line: 0,
      },
      metadata: {
        source: asset.source || "",
        content_hash: asset.content_hash || "",
        size_bytes: asset.size || 0,
        load_method: asset.load_method || "",
        load_context: asset.load_context || "",
        initiator: asset.initiator || "",
        first_party: asset.is_first_party !== false,
        parse_success: asset.parse_success !== false,
        parse_errors: asset.parse_errors || [],
        has_sourcemap: !!asset.has_sourcemap,
        sourcemap_url: asset.sourcemap_url || "",
        provenance: provenance,
      },
    }, {
      confirmed: asset.parse_success !== false,
      why: "Load and provenance details for this collected JavaScript asset.",
      impact: asset.parse_success === false
        ? "Parsing was incomplete; findings from this asset may have reduced coverage."
        : "The asset was parsed and included in this report.",
    });
  };

  D.openInfo = function (title, details) {
    details = details || {};
    D.open({
      title: title || "Details",
      category: details.category || "detail",
      severity: details.severity || "info",
      confidence: details.confidence || "high",
      value_type: details.value_type || "record",
      extracted_value: details.value || "",
      evidence: { file_url: details.file || "", line: details.line || 0 },
      metadata: details.metadata || details,
    }, details.fragment || {});
  };

  D.close = close;
})(window.BI = window.BI || {});
