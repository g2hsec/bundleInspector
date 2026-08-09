/* BundleInspector dashboard - offline application composition root. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el, num = BI.fmt.num, fmt = BI.fmt, ui = BI.ui;
  var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  var SUPPORTED_SCHEMA = 1;
  var BINDING_VERSION = 1;
  var BINDING_KEY = "dashboard_binding";
  var BINDING_MARKER = ', "dashboard_binding": ';
  var BINDING_KEYS = ["binding_revision", "finding_count", "job_id", "join_context_revision",
    "join_context_state", "projection_revision", "report_id", "report_revision", "version"];
  var HASH_PATTERN = /^sha256-[0-9a-f]{64}$/;
  var ANALYSIS_REF_PATTERN = /^dashboard-analysis-[0-9a-f]{32}$/;
  var FINDING_REF_PATTERN = /^dashboard-finding-[0-9a-f]{32}$/;
  var MAX_BINDING_ID_LENGTH = 4096;
  var report, model, root, main, rail, body, state, topControls, searchLookup;

  function prettyNum(value) {
    var text = (typeof value === "number" && isFinite(value)) ? String(Math.trunc(value)) : "0";
    return text.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  }

  function parseIsland(id, label) {
    var node = document.getElementById(id);
    if (!node) { throw new Error(label + " data is missing."); }
    var source = node.textContent;
    node.remove();
    try {
      var value = JSON.parse(source);
      if (!value || typeof value !== "object" || Array.isArray(value)) {
        throw new Error("invalid root");
      }
      return { source: source, value: value };
    } catch (error) {
      throw new Error(label + " data is invalid.");
    }
  }

  function sha256Revision(source) {
    if (!window.crypto || !window.crypto.subtle || typeof window.TextEncoder !== "function") {
      return Promise.reject(new Error("Dashboard snapshot verification is unavailable."));
    }
    return window.crypto.subtle.digest("SHA-256", new window.TextEncoder().encode(source))
      .then(function (digest) {
        return "sha256-" + Array.prototype.map.call(new Uint8Array(digest), function (byte) {
          return byte.toString(16).padStart(2, "0");
        }).join("");
      });
  }

  function snapshotSource(source) {
    var markerIndex = source.lastIndexOf(BINDING_MARKER);
    if (markerIndex <= 0 || source.charAt(source.length - 1) !== "}") {
      throw new Error("Dashboard snapshot binding is invalid.");
    }
    return source.slice(0, markerIndex) + "}";
  }

  function validateBindingShape(binding) {
    if (typeof window.TextEncoder !== "function") {
      throw new Error("Dashboard snapshot verification is unavailable.");
    }
    if (!binding || typeof binding !== "object" || Array.isArray(binding)) {
      throw new Error("Dashboard snapshot binding is missing.");
    }
    var keys = Object.keys(binding).sort();
    if (JSON.stringify(keys) !== JSON.stringify(BINDING_KEYS)) {
      throw new Error("Dashboard snapshot binding is invalid.");
    }
    if (binding.version !== BINDING_VERSION
        || typeof binding.report_id !== "string"
        || typeof binding.job_id !== "string"
        || new window.TextEncoder().encode(binding.report_id).length > MAX_BINDING_ID_LENGTH
        || new window.TextEncoder().encode(binding.job_id).length > MAX_BINDING_ID_LENGTH
        || !Number.isSafeInteger(binding.finding_count)
        || binding.finding_count < 0
        || ["available", "unavailable"].indexOf(binding.join_context_state) < 0
        || !HASH_PATTERN.test(binding.report_revision)
        || !HASH_PATTERN.test(binding.projection_revision)
        || !HASH_PATTERN.test(binding.join_context_revision)
        || !HASH_PATTERN.test(binding.binding_revision)) {
      throw new Error("Dashboard snapshot binding is invalid.");
    }
  }

  function bindingMaterial(binding) {
    return JSON.stringify([binding.version, binding.report_id, binding.job_id,
      binding.report_revision, binding.projection_revision, binding.finding_count,
      binding.join_context_state, binding.join_context_revision]);
  }

  function joinContextMaterial(mod, binding) {
    var meta = mod.meta || {}, fragments = mod.fragments || {}, findingRefs = [], seenRefs = {};
    if (binding.join_context_state === "available") {
      if (typeof meta.ai_analysis_ref !== "string"
          || !ANALYSIS_REF_PATTERN.test(meta.ai_analysis_ref)) {
        throw new Error("Dashboard snapshot join context is invalid.");
      }
      for (var i = 0; i < binding.finding_count; i++) {
        var fragment = fragments[String(i)];
        if (!fragment || typeof fragment.ai_finding_ref !== "string"
            || !FINDING_REF_PATTERN.test(fragment.ai_finding_ref)) {
          throw new Error("Dashboard snapshot join context is invalid.");
        }
        if (Object.prototype.hasOwnProperty.call(seenRefs, fragment.ai_finding_ref)) {
          throw new Error("Dashboard snapshot join context is invalid.");
        }
        seenRefs[fragment.ai_finding_ref] = true;
        findingRefs.push(fragment.ai_finding_ref);
      }
      return JSON.stringify(["available", meta.ai_analysis_ref, findingRefs]);
    }
    if (Object.prototype.hasOwnProperty.call(meta, "ai_analysis_ref")) {
      throw new Error("Dashboard snapshot join context is invalid.");
    }
    Object.keys(fragments).forEach(function (key) {
      if (fragments[key] && Object.prototype.hasOwnProperty.call(fragments[key], "ai_finding_ref")) {
        throw new Error("Dashboard snapshot join context is invalid.");
      }
    });
    return JSON.stringify(["unavailable"]);
  }

  async function validateData(rep, mod, reportSource, modelSource) {
    if (!Array.isArray(rep.findings) || !Array.isArray(rep.assets)
        || !Array.isArray(rep.correlations) || !Array.isArray(rep.clusters)) {
      throw new Error("Report data does not match the dashboard contract.");
    }
    if (mod.schema !== SUPPORTED_SCHEMA) {
      throw new Error("Dashboard schema " + String(mod.schema) + " is not supported.");
    }
    if (!mod.meta || !mod.rollups || !mod.facets || !mod.fragments) {
      throw new Error("Dashboard model is incomplete.");
    }
    var reportBinding = rep[BINDING_KEY], modelBinding = mod[BINDING_KEY];
    validateBindingShape(reportBinding);
    validateBindingShape(modelBinding);
    if (JSON.stringify(reportBinding) !== JSON.stringify(modelBinding)
        || reportBinding.report_id !== rep.id
        || reportBinding.job_id !== rep.job_id
        || reportBinding.report_id !== mod.meta.report_id
        || reportBinding.job_id !== mod.meta.job_id
        || reportBinding.finding_count !== rep.findings.length
        || reportBinding.finding_count !== mod.meta.total_findings
        || reportBinding.finding_count !== Object.keys(mod.fragments).length) {
      throw new Error("Dashboard snapshots do not describe the same report.");
    }
    var revisions = await Promise.all([
      sha256Revision(snapshotSource(reportSource)),
      sha256Revision(snapshotSource(modelSource)),
      sha256Revision(joinContextMaterial(mod, reportBinding)),
      sha256Revision(bindingMaterial(reportBinding))
    ]);
    if (revisions[0] !== reportBinding.report_revision
        || revisions[1] !== reportBinding.projection_revision
        || revisions[2] !== reportBinding.join_context_revision
        || revisions[3] !== reportBinding.binding_revision) {
      throw new Error("Dashboard snapshot integrity verification failed.");
    }
  }

  function showFatal(message) {
    var host = root || document.body;
    host.innerHTML = "";
    var alert = el("div", "bi-fatal");
    alert.setAttribute("role", "alert");
    alert.setAttribute("data-testid", "dashboard-error");
    alert.appendChild(el("h1", "bi-fatal-title", "Dashboard unavailable"));
    alert.appendChild(el("p", null, message));
    host.appendChild(alert);
  }

  function noiseOf(finding) {
    return BI.triage.isNoise(finding);
  }

  function effectiveSeverity(finding) {
    return BI.triage.severity(finding);
  }

  function effectiveRiskScore(finding) {
    return BI.triage.riskScore(finding);
  }

  function focusAllows(finding) {
    return state.printing || !state.firstPartyOnly || !noiseOf(finding);
  }

  function findingText(finding) {
    var evidence = finding.evidence || {}, metadata = finding.metadata || {};
    return [finding.title, finding.description, finding.extracted_value, finding.masked_value,
      finding.value_type, finding.category, finding.severity, effectiveSeverity(finding),
      metadata.effective_risk_tier, evidence.file_url,
      metadata.method, metadata.route, (finding.tags || []).join(" ")]
      .filter(Boolean).join(" ").toLowerCase();
  }

  function buildSearchLookup() {
    searchLookup = { finding: new Array(report.findings.length), asset: new Array(report.assets.length) };
    (model.search_index || []).forEach(function (entry) {
      if (!entry || !searchLookup[entry.kind]) { return; }
      var index = entry.kind === "finding" ? entry.finding_index : entry.asset_index;
      if (typeof index !== "number") { index = entry.index; }
      if (typeof index === "number" && index >= 0) { searchLookup[entry.kind][index] = entry.text || ""; }
    });
  }

  function searchText(kind, index) {
    var cached = searchLookup[kind][index];
    if (cached != null) { return cached; }
    var value = kind === "finding" ? findingText(report.findings[index] || {})
      : [report.assets[index] && report.assets[index].url,
        report.assets[index] && report.assets[index].load_context,
        report.assets[index] && report.assets[index].initiator].filter(Boolean).join(" ").toLowerCase();
    searchLookup[kind][index] = value;
    return value;
  }

  function matchesQuery(kind, index) {
    return !state.query || searchText(kind, index).indexOf(state.query) >= 0;
  }

  function openFinding(index) {
    if (typeof index !== "number" || !report.findings[index]) { return; }
    BI.drawer.open(report.findings[index], (model.fragments || {})[String(index)]);
  }

  function openRecord(record) {
    if (!record) { return; }
    if (typeof record.finding_index === "number") { openFinding(record.finding_index); return; }
    var indexes = record.declared_indexes || record.runtime_indexes || record.finding_indexes || [];
    if (indexes.length) { openFinding(indexes[0]); }
  }

  function downloadLines(name, values) {
    var lines = (values || []).map(function (value) { return String(value); });
    if (!lines.length) { return; }
    var blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.hidden = true;
    link.download = "bundleinspector-" + name.replace(/[^a-z0-9_-]/gi, "-") + ".txt";
    link.href = url;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 0);
  }

  function findingIndexForRoute(route) {
    var indexes = route && route.route && Array.isArray(route.route.finding_indexes)
      ? route.route.finding_indexes : [];
    for (var i = 0; i < indexes.length; i++) {
      var index = indexes[i];
      if (typeof index === "number" && index >= 0 && report.findings[index]) { return index; }
    }
    return -1;
  }

  function findingIndexForChain(chain) {
    if (typeof chain.finding_index === "number") { return chain.finding_index; }
    for (var i = 0; i < report.findings.length; i++) {
      var finding = report.findings[i], evidence = finding.evidence || {}, metadata = finding.metadata || {};
      if (evidence.file_url === chain.file
          && (metadata.sink_line === chain.sink_line || evidence.line === chain.sink_line)) { return i; }
    }
    return -1;
  }

  function updateTopControls() {
    if (!topControls) { return; }
    topControls.focus.setAttribute("aria-pressed", state.firstPartyOnly ? "true" : "false");
    topControls.focus.classList.toggle("on", state.firstPartyOnly);
    topControls.focus.textContent = state.firstPartyOnly ? "First-party focus: on" : "First-party focus: off";
    topControls.rail.setAttribute("aria-expanded", state.railOpen ? "true" : "false");
    topControls.density.setAttribute("aria-pressed", state.compact ? "true" : "false");
    topControls.theme.setAttribute("aria-pressed", state.dark ? "true" : "false");
    root.classList.toggle("bi-rail-collapsed", !state.railOpen);
  }

  function renderTopbar(onStateChange) {
    var meta = model.meta || {};
    var bar = el("header", "bi-topbar");
    var railButton = el("button", "bi-btn bi-rail-toggle", "Menu");
    railButton.type = "button";
    railButton.setAttribute("aria-controls", "bi-dashboard-rail");
    railButton.addEventListener("click", function () {
      state.railOpen = !state.railOpen; updateTopControls();
    });
    bar.appendChild(railButton);
    var brand = el("div", "bi-brand");
    brand.appendChild(el("span", "bi-mark", "o"));
    brand.appendChild(document.createTextNode(" BundleInspector"));
    bar.appendChild(brand);
    if (meta.target) { bar.appendChild(el("span", "bi-target", meta.target)); }

    var search = el("input", "bi-global-search");
    search.type = "search";
    search.value = state.query;
    search.placeholder = "Search report";
    search.setAttribute("aria-label", "Search the full report");
    search.setAttribute("data-testid", "global-search");
    function commitSearch() {
      state.query = search.value.trim().toLowerCase();
      if (state.query && ["findings", "attack", "secrets", "infra", "client"].indexOf(state.active) < 0) {
        state.active = "findings";
      }
      onStateChange();
    }
    search.addEventListener("input", commitSearch);
    search.addEventListener("search", commitSearch);
    bar.appendChild(search);
    bar.appendChild(el("div", "bi-spacer"));

    var status = meta.completeness_status || (model.coverage && model.coverage.status) || "unknown";
    var chip = el("span", "bi-chip");
    chip.setAttribute("data-status", status);
    chip.appendChild(el("span", "bi-dot"));
    chip.appendChild(el("span", null, status));
    bar.appendChild(chip);

    var focus = el("button", "bi-btn bi-focus-toggle");
    focus.type = "button";
    focus.setAttribute("data-testid", "first-party-toggle");
    focus.addEventListener("click", function () {
      state.firstPartyOnly = !state.firstPartyOnly;
      if (BI.graph && BI.graph.setFirstPartyOnly) { BI.graph.setFirstPartyOnly(state.firstPartyOnly); }
      updateTopControls(); onStateChange();
    });
    bar.appendChild(focus);

    var density = el("button", "bi-btn", "Density");
    density.type = "button";
    density.addEventListener("click", function () {
      state.compact = !state.compact;
      document.documentElement.setAttribute("data-density", state.compact ? "compact" : "comfortable");
      document.dispatchEvent(new CustomEvent("bundleinspector:densitychange", { detail: { compact: state.compact } }));
      updateTopControls();
    });
    bar.appendChild(density);

    var theme = el("button", "bi-btn", "Theme");
    theme.type = "button";
    theme.addEventListener("click", function () {
      state.dark = !state.dark;
      document.documentElement.setAttribute("data-theme", state.dark ? "dark" : "light");
      document.dispatchEvent(new CustomEvent("bundleinspector:themechange", { detail: { dark: state.dark } }));
      updateTopControls();
    });
    bar.appendChild(theme);
    topControls = { rail: railButton, focus: focus, density: density, theme: theme, search: search };
    return bar;
  }

  function railCount(id) {
    var counts = model.rollups && model.rollups.counts || {}, summary = report.summary || {};
    switch (id) {
      case "overview": case "findings": return model.meta.total_findings || 0;
      case "attack": return (counts.endpoint || 0) + (counts.debug || 0);
      case "secrets": return counts.secret || 0;
      case "infra": return (counts.domain || 0) + (counts.flag || 0) + (counts.config || 0);
      case "client": return (counts.sink || 0) + (counts.upload || 0);
      case "correlation": return summary.total_correlations || report.correlations.length;
      default: return null;
    }
  }

  var SECTIONS = [
    { id: "overview", label: "Overview" }, { id: "findings", label: "Findings" },
    { id: "attack", label: "Attack Surface" }, { id: "secrets", label: "Secrets" },
    { id: "infra", label: "Infrastructure" }, { id: "client", label: "Client-Side Vulns" },
    { id: "correlation", label: "Correlation & Graph" }, { id: "access", label: "Access-Scoped" },
  ];

  function renderRail(onSelect) {
    var nav = el("nav", "bi-rail");
    nav.id = "bi-dashboard-rail";
    nav.setAttribute("aria-label", "Report sections");
    nav.appendChild(el("div", "bi-rail-group", "Analysis"));
    SECTIONS.forEach(function (section) {
      var item = el("button", "bi-nav");
      item.type = "button";
      item.setAttribute("data-section", section.id);
      item.setAttribute("aria-label", section.label);
      item.appendChild(el("span", "bi-nav-label", section.label));
      var count = railCount(section.id);
      if (count != null) { item.appendChild(el("span", "bi-nav-count", num(count))); }
      item.addEventListener("click", function () { onSelect(section.id); });
      nav.appendChild(item);
    });
    return nav;
  }

  function updateRail() {
    Array.prototype.forEach.call(rail.querySelectorAll(".bi-nav"), function (item) {
      var active = item.getAttribute("data-section") === state.active;
      item.classList.toggle("active", active);
      if (active) { item.setAttribute("aria-current", "page"); }
      else { item.removeAttribute("aria-current"); }
    });
  }

  function openFilter(filter) {
    state.pendingFacets = filter || {};
    var statuses = filter && (filter.status || filter.confirmed) || [];
    if (statuses.indexOf("demoted") >= 0) { state.firstPartyOnly = false; updateTopControls(); }
    state.active = "findings";
    renderSection();
  }

  function renderCompleteness() {
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", "Coverage & completeness"));
    var coverage = model.coverage || report.completeness || {};
    var status = coverage.status || model.meta.completeness_status || "unknown";
    var complete = status === "complete" && coverage.is_complete !== false
      && !(coverage.issues && coverage.issues.length);
    var banner = el("div", "bi-banner " + (complete ? "ok" : "warn"));
    banner.setAttribute("role", complete ? "status" : "alert");
    banner.appendChild(el("span", "bi-banner-dot"));
    banner.appendChild(el("span", null, complete
      ? "Complete - full analysis coverage; no coverage-loss issues recorded."
      : "Coverage is " + status + ". Findings may not be a complete inventory."));
    section.appendChild(banner);
    var correlationQuality = model.correlation_quality || {};
    if (correlationQuality.state === "truncated" || correlationQuality.state === "unavailable") {
      var correlationBanner = el("div", "bi-banner warn");
      correlationBanner.setAttribute("role", "alert");
      correlationBanner.appendChild(el("span", "bi-banner-dot"));
      correlationBanner.appendChild(el("span", null,
        correlationQuality.state === "truncated"
          ? "Correlation coverage is truncated; graph relationships may be incomplete."
          : "Correlation quality telemetry is unavailable for this report."));
      section.appendChild(correlationBanner);
    }
    var issues = coverage.issues || [];
    if (issues.length) {
      section.appendChild(ui.table(["Code", "Stage", "Message", "Affected"], issues.map(function (issue) {
        return [issue.code || "-", issue.stage || "-", issue.message || "-", num(issue.affected_count || 0)];
      }), "", { label: "Coverage issues" }));
    }
    var messages = [];
    (coverage.warnings || report.warnings || []).forEach(function (message) {
      messages.push(["warning", typeof message === "string" ? message : JSON.stringify(message)]);
    });
    (coverage.errors || report.errors || []).forEach(function (message) {
      messages.push(["error", typeof message === "string" ? message : JSON.stringify(message)]);
    });
    if (messages.length) {
      section.appendChild(ui.table(["Level", "Message"], messages, "", { label: "Scan warnings and errors" }));
    }
    var derived = model.derived_errors || [];
    if (derived.length) {
      var derivedAlert = el("div", "bi-derived-errors");
      derivedAlert.setAttribute("role", "alert");
      derivedAlert.appendChild(el("strong", null, "Derived view errors"));
      derivedAlert.appendChild(ui.table(["Component", "Type", "Message"], derived.map(function (item) {
        return [item.component || "-", item.error_type || "-", item.message || "Unavailable"];
      }), "", { label: "Derived view errors" }));
      section.appendChild(derivedAlert);
    }
    return section;
  }

  function renderAssets() {
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", "Identified JS files"));
    var assets = report.assets || [];
    var rows = assets.map(function (asset) {
      var file = el("span", "bi-mono bi-truncate", asset.url || "-");
      file.title = asset.url || "";
      var parse = asset.parse_success ? ui.tag("ok", "bi-ok")
        : ui.tag("failed" + (asset.parse_errors && asset.parse_errors.length
          ? " (" + asset.parse_errors.length + ")" : ""), "bi-fail");
      return [file, ui.partyTag(asset.is_first_party), asset.source || "-", asset.load_method || "-",
        asset.load_context || "-", fmt.bytes(asset.size), parse,
        String((asset.provenance || []).length)];
    });
    section.appendChild(ui.table(["File", "Party", "Source", "Load", "Context", "Size", "Parse", "Provenance"],
      rows, "No JS files were collected.", {
        label: "Collected JavaScript assets",
        rowLabel: function (_, i) { return "Open asset " + (assets[i].url || i + 1); },
        onRowClick: function (_, i) { BI.drawer.openAsset(assets[i]); },
      }));
    return section;
  }

  function renderRiskRanking() {
    var indexes = report.findings.map(function (_, i) { return i; }).filter(function (i) {
      return focusAllows(report.findings[i]);
    }).sort(function (a, b) {
      var score = effectiveRiskScore(report.findings[b]) - effectiveRiskScore(report.findings[a]);
      if (score) { return score; }
      return SEV_ORDER[effectiveSeverity(report.findings[a])]
        - SEV_ORDER[effectiveSeverity(report.findings[b])];
    }).slice(0, 10);
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", "Risk-ranked findings"));
    var rows = indexes.map(function (i) {
      var finding = report.findings[i], evidence = finding.evidence || {};
      return [ui.sevLabel(effectiveSeverity(finding)), finding.title || finding.value_type,
        finding.category, num(effectiveRiskScore(finding)),
        (evidence.file_url || "-") + (evidence.line ? ":" + evidence.line : "")];
    });
    section.appendChild(ui.table(["Severity", "Finding", "Category", "Risk", "Location"], rows,
      "No findings to rank.", {
        label: "Highest risk findings",
        rowLabel: function (_, i) { return "Open finding " + (report.findings[indexes[i]].title || indexes[i]); },
        onRowClick: function (_, i) { openFinding(indexes[i]); },
      }));
    return section;
  }

  function renderOverview() {
    var rollups = model.rollups || {}, meta = model.meta || {}, fragment = document.createDocumentFragment();
    var overview = el("section", "bi-section");
    overview.appendChild(el("h2", "bi-section-title", "Scan Overview"));
    var strip = el("div", "bi-meta");
    [["AI analysis reference", meta.ai_analysis_ref || "-"],
      ["Report", report.id || meta.report_id || "-"], ["Job", report.job_id || "-"],
      ["Target", meta.target || (report.seed_urls && report.seed_urls[0]) || "-"],
      ["Created", fmt.date(report.created_at)], ["Completed", fmt.date(report.completed_at)],
      ["Seeds", (report.seed_urls || []).join(", ") || "-"],
      ["Duration", fmt.dur(report.duration_seconds)], ["JS files", num(meta.total_js_files)],
      ["Findings", num(meta.total_findings)]].forEach(function (pair) {
        var cell = el("div"); cell.appendChild(el("div", "k", pair[0]));
        cell.appendChild(el("div", "v", pair[1])); strip.appendChild(cell);
      });
    overview.appendChild(strip); fragment.appendChild(overview);

    var risk = el("section", "bi-section");
    risk.appendChild(el("h3", "bi-sub", "Risk posture"));
    var tiers = rollups.by_tier || {}, split = rollups.first_party_vs_demoted || {};
    var kpis = el("div", "bi-kpis");
    kpis.appendChild(ui.kpi("Total findings", meta.total_findings, false, function () { openFilter({}); }));
    ["P0", "P1", "P2"].forEach(function (tier, i) {
      kpis.appendChild(ui.kpi((i === 0 ? "Critical" : i === 1 ? "High" : "Medium") + " (" + tier + ")",
        tiers[tier] || 0, i === 0, function () {
          var key = model.facets.risk_tier ? "risk_tier" : "tier", value = {}; value[key] = [tier]; openFilter(value);
        }));
    });
    kpis.appendChild(ui.kpi("Demoted, not dropped", split.demoted || 0, false,
      function () { openFilter({ status: ["demoted"] }); }));
    risk.appendChild(kpis);

    var cols = el("div", "bi-cols"); cols.style.marginTop = "16px";
    var severityBox = el("div"); severityBox.appendChild(el("div", "bi-section-title", "Severity"));
    var severityRows = (rollups.severity_split || []).map(function (row) {
      return [ui.sevLabel(row.sev), num(row.first_party), num(row.demoted), num(row.total)];
    });
    severityBox.appendChild(ui.table(["Severity", "Focused", "Demoted", "Total"], severityRows, "No findings.", {
      label: "Findings by severity",
      onRowClick: function (_, i) { openFilter({ severity: [rollups.severity_split[i].sev] }); },
    }));
    cols.appendChild(severityBox);
    var charts = el("div"); charts.appendChild(el("div", "bi-section-title", "By category"));
    var byCategory = rollups.by_category || {};
    var categoryRows = Object.keys(byCategory).filter(function (key) { return byCategory[key] > 0; })
      .sort(function (a, b) { return byCategory[b] - byCategory[a]; })
      .map(function (key) { return { label: key, value: byCategory[key] }; });
    charts.appendChild(categoryRows.length ? BI.charts.bar(categoryRows, function (row) {
      openFilter({ category: [row.label] });
    }) : el("div", "bi-empty", "No findings."));
    charts.appendChild(el("div", "bi-section-title", "By risk tier"));
    var tierRows = ["P0", "P1", "P2", "P3"].filter(function (tier) { return tiers[tier] > 0; })
      .map(function (tier) { return { label: tier, value: tiers[tier] }; });
    charts.appendChild(tierRows.length ? BI.charts.bar(tierRows, function (row) {
      var key = model.facets.risk_tier ? "risk_tier" : "tier", value = {}; value[key] = [row.label]; openFilter(value);
    }) : el("div", "bi-empty", "No tiered findings."));
    cols.appendChild(charts); risk.appendChild(cols); fragment.appendChild(risk);
    fragment.appendChild(renderCompleteness());
    fragment.appendChild(renderRiskRanking());
    fragment.appendChild(renderAssets());
    return fragment;
  }

  function recordTable(title, records, columns, empty, onOpen) {
    records = records || [];
    var block = el("div", "bi-data-block");
    block.appendChild(el("h3", "bi-sub", title));
    var rows = records.map(function (record) {
      return columns.map(function (column) { return column.value(record); });
    });
    block.appendChild(ui.table(columns.map(function (column) { return column.label; }), rows,
      empty || "No entries.", {
        label: title,
        rowLabel: function (_, i) { return "Open " + title + " entry " + (i + 1); },
        onRowClick: function (_, i) {
          if (onOpen) { onOpen(records[i], i); } else { openRecord(records[i]); }
        },
      }));
    return block;
  }

  function renderFuzzing() {
    var fuzzing = model.fuzzing || {};
    var aliases = [
      { key: "endpoints", label: "Endpoints" }, { key: "paths", label: "Paths" },
      { key: fuzzing.params ? "params" : "parameters", label: "Parameters" },
      { key: "domains", label: "Domains" }, { key: fuzzing.dirs ? "dirs" : "directories", label: "Directories" },
    ];
    var block = el("div", "bi-data-block bi-print-hide");
    block.appendChild(el("h3", "bi-sub", "Wordlists & fuzz exports"));
    var list = el("div", "bi-export-list");
    aliases.forEach(function (item) {
      var values = Array.isArray(fuzzing[item.key]) ? fuzzing[item.key] : [];
      var button = el("button", "bi-btn", item.label + " (" + num(values.length) + ")");
      button.type = "button"; button.disabled = !values.length;
      button.setAttribute("aria-label", "Download " + item.label.toLowerCase() + " wordlist");
      button.addEventListener("click", function () { downloadLines(item.key, values); });
      list.appendChild(button);
    });
    block.appendChild(list); return block;
  }

  function renderAttackExtras() {
    var box = el("div"), catalogs = model.catalogs || {}, realtime = catalogs.realtime || {};
    box.appendChild(el("h3", "bi-sub", "Reconstructed API map"));
    box.appendChild(BI.flow.apiTree(model.api_map || {}, function (route) {
      var index = findingIndexForRoute(route); if (index >= 0) { openFinding(index); }
    }));
    box.appendChild(recordTable("Routes & frameworks", catalogs.routes || [], [
      { label: "Path", value: function (r) { return r.path || r.raw_path || "-"; } },
      { label: "Framework", value: function (r) { return r.framework || "-"; } },
      { label: "Component", value: function (r) { return r.component || r.chunk || "-"; } },
      { label: "Kind", value: function (r) { return r.kind || "route"; } },
    ], "No framework routes identified."));
    box.appendChild(recordTable("GraphQL operations", realtime.graphql || [], [
      { label: "Operation", value: function (r) { return r.operation_name || "anonymous"; } },
      { label: "Type", value: function (r) { return r.operation_type || "-"; } },
      { label: "Fields", value: function (r) { return (r.fields || []).join(", ") || "-"; } },
      { label: "Source", value: function (r) { return r.source || "-"; } },
    ], "No GraphQL operations identified."));
    var websocket = (realtime.websocket_endpoints || []).concat(realtime.websocket_messages || []);
    box.appendChild(recordTable("WebSocket endpoints & messages", websocket, [
      { label: "Endpoint / key", value: function (r) { return r.url || r.message_key || "-"; } },
      { label: "Transport", value: function (r) { return r.transport || "websocket"; } },
      { label: "Protocol", value: function (r) { return r.protocol || "-"; } },
      { label: "Receiver", value: function (r) { return r.receiver || r.method || "-"; } },
    ], "No WebSocket endpoints or messages identified."));
    var reconciliation = model.static_runtime || {};
    var observation = reconciliation.observation || {};
    if (observation.state && observation.state !== "collected") {
      var observationText = {
        not_collected: "Runtime observation was not collected for this scan.",
        partial: "Runtime observation is partial; reconciliation may omit observed activity.",
        unavailable: "Runtime observation status is unavailable."
      }[observation.state];
      if (observationText) {
        var observationBanner = el("div", "bi-banner warn");
        observationBanner.appendChild(el("span", "bi-banner-dot"));
        observationBanner.appendChild(el("span", "", observationText));
        box.appendChild(observationBanner);
      }
    }
    var combined = [];
    ["both", "declared_only", "observed_only", "not_measured"].forEach(function (status) {
      (reconciliation[status] || []).forEach(function (item) {
        var copy = Object.assign({ reconciliation_status: status }, item); combined.push(copy);
      });
    });
    box.appendChild(recordTable("Static / runtime reconciliation", combined, [
      { label: "Identity", value: function (r) { return r.identity || "-"; } },
      { label: "Method", value: function (r) { return r.method || "-"; } },
      { label: "Path", value: function (r) { return r.path || "-"; } },
      { label: "Status", value: function (r) { return r.reconciliation_status.replace(/_/g, " "); } },
    ], "No static/runtime reconciliation entries."));
    var access = catalogs.access_control || {}, accessRows = [];
    ["gated", "dormant", "runtime"].forEach(function (status) {
      (access[status] || []).forEach(function (item) {
        accessRows.push(Object.assign({ access_status: status }, item));
      });
    });
    box.appendChild(recordTable("Access-control & dormant surfaces", accessRows, [
      { label: "Status", value: function (r) { return r.access_status; } },
      { label: "Kind", value: function (r) { return r.kind || "-"; } },
      { label: "Guard", value: function (r) { return r.guard_kind || r.guard_expr || "-"; } },
      { label: "Reason", value: function (r) { return r.dormancy_reason || "-"; } },
    ], "No access-control or dormant surfaces identified."));
    box.appendChild(recordTable("Debug surfaces", catalogs.debug || [], [
      { label: "Type", value: function (r) { return r.value_type || "-"; } },
      { label: "Title", value: function (r) { return r.title || "-"; } },
      { label: "Value", value: function (r) { return r.value || "-"; } },
      { label: "Location", value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], "No debug surfaces identified."));
    box.appendChild(renderFuzzing());
    return box;
  }

  function renderSecretExtras() {
    var data = model.secrets || {}, groups = data.provider_groups || {}, providerRows = [];
    Object.keys(groups).sort().forEach(function (group) {
      (groups[group] || []).forEach(function (item) {
        var copy = Object.assign({ provider_group: group }, item); providerRows.push(copy);
      });
    });
    var box = el("div");
    box.appendChild(recordTable("Provider groups", providerRows, [
      { label: "Provider", value: function (r) { return r.provider_group.replace(/_/g, " "); } },
      { label: "Type", value: function (r) { return r.value_type || "-"; } },
      { label: "Severity", value: function (r) { return r.severity || "-"; } },
      { label: "Masked value", value: function (r) { return r.masked_value || "-"; } },
      { label: "Location", value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], "No provider-specific credentials identified."));
    box.appendChild(recordTable("Generic & contextual", data.generic || [], [
      { label: "Type", value: function (r) { return r.value_type || "-"; } },
      { label: "Severity", value: function (r) { return r.severity || "-"; } },
      { label: "Masked value", value: function (r) { return r.masked_value || "-"; } },
      { label: "Location", value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], "No generic or contextual credentials identified."));
    var entropy = data.entropy || [];
    box.appendChild(recordTable("Entropy candidates", entropy, [
      { label: "Type", value: function (r) { return r.value_type || "-"; } },
      { label: "Entropy", value: function (r) { return r.entropy != null ? String(r.entropy) : "-"; } },
      { label: "Confidence", value: function (r) { return r.confidence || "-"; } },
      { label: "Location", value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], "No entropy-only candidates identified."));
    return box;
  }

  function renderInfraExtras() {
    var infra = model.infrastructure || {}, records = [];
    ["internal", "private", "cloud_metadata", "buckets", "config"].forEach(function (bucket) {
      (infra[bucket] || []).forEach(function (item) {
        var copy = Object.assign({ infra_bucket: bucket }, item); records.push(copy);
      });
    });
    return recordTable("Structured infrastructure inventory", records, [
      { label: "Class", value: function (r) { return r.infra_bucket.replace(/_/g, " "); } },
      { label: "Type", value: function (r) { return r.value_type || "-"; } },
      { label: "Value", value: function (r) { return r.value || "-"; } },
      { label: "Location", value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], "No structured infrastructure entries identified.");
  }

  function renderClientExtras() {
    var box = el("div");
    box.appendChild(el("h3", "bi-sub", "Source -> sink taint flows"));
    box.appendChild(BI.flow.diagram(model.chains || [], function (chain) {
      var index = findingIndexForChain(chain); if (index >= 0) { openFinding(index); }
    }));
    return box;
  }

  function renderAssetSearchMatches(section) {
    if (!state.query) { return; }
    var indexes = report.assets.map(function (_, i) { return i; }).filter(function (i) {
      return matchesQuery("asset", i) && (!state.firstPartyOnly || report.assets[i].is_first_party !== false);
    });
    if (!indexes.length) { return; }
    section.appendChild(recordTable("Matching assets", indexes.map(function (i) {
      return { asset_index: i, url: report.assets[i].url, source: report.assets[i].source,
        load_context: report.assets[i].load_context, size: report.assets[i].size };
    }), [
      { label: "File", value: function (r) { return r.url || "-"; } },
      { label: "Source", value: function (r) { return r.source || "-"; } },
      { label: "Context", value: function (r) { return r.load_context || "-"; } },
      { label: "Size", value: function (r) { return fmt.bytes(r.size); } },
    ], "", function (record) { BI.drawer.openAsset(report.assets[record.asset_index]); }));
  }

  function renderFindingsView(options) {
    options = options || {};
    var findings = report.findings || [], facetMap = model.facets || {}, fragments = model.fragments || {};
    var allIndexes = findings.map(function (_, i) { return i; });
    var rawBase = options.categories ? allIndexes.filter(function (i) {
      return options.categories.indexOf(findings[i].category) >= 0;
    }) : allIndexes;
    var baseIndexes = rawBase.filter(function (i) { return focusAllows(findings[i]); });
    var baseSet = new Set(baseIndexes);
    var fragment = document.createDocumentFragment(), section = el("section", "bi-section bi-findings-section");
    section.appendChild(el("h2", "bi-section-title", options.title || "Findings"));
    if (options.extras) { section.appendChild(options.extras()); }
    if (!options.categories) { renderAssetSearchMatches(section); }

    var toolbar = el("div", "bi-toolbar");
    var countLabel = el("span", "bi-result-count");
    countLabel.setAttribute("role", "status"); countLabel.setAttribute("aria-live", "polite");
    countLabel.setAttribute("aria-atomic", "true"); countLabel.setAttribute("data-testid", "result-count");
    toolbar.appendChild(countLabel);
    if (state.query) {
      var clear = el("button", "bi-btn bi-print-hide", "Clear search"); clear.type = "button";
      clear.addEventListener("click", function () {
        state.query = ""; topControls.search.value = ""; renderSection();
      });
      toolbar.appendChild(clear);
    }
    section.appendChild(toolbar);

    var demotedCount = rawBase.filter(function (i) { return noiseOf(findings[i]); }).length;
    section.appendChild(el("p", "bi-note bi-noise-note",
      "Assessment note: not all listed findings are confirmed vulnerabilities. Demoted, not dropped: "
      + demotedCount + " of " + rawBase.length
      + " findings are lower-confidence third-party or likely false-positive evidence. "
      + "They remain in the report; turn off First-party focus to review them."));

    function defaultSort(a, b) {
      var na = noiseOf(findings[a]) ? 1 : 0, nb = noiseOf(findings[b]) ? 1 : 0;
      if (na !== nb) { return na - nb; }
      var sa = SEV_ORDER[effectiveSeverity(findings[a])];
      var sb = SEV_ORDER[effectiveSeverity(findings[b])];
      return sa !== sb ? sa - sb
        : effectiveRiskScore(findings[b]) - effectiveRiskScore(findings[a]);
    }
    function textNode(cls, value) {
      var node = el("span", cls); node.textContent = value == null ? "" : String(value);
      node.title = node.textContent; return node;
    }
    var columns = [
      { label: "Severity", width: "112px", cell: function (i) {
        return ui.sevLabel(effectiveSeverity(findings[i]));
      }, sort: function (i) { return SEV_ORDER[effectiveSeverity(findings[i])]; } },
      { label: "Category", width: "108px", cell: function (i) { return findings[i].category; },
        sort: function (i) { return findings[i].category || ""; } },
      { label: "Type", width: "150px", cell: function (i) { return textNode("bi-mono bi-truncate", findings[i].value_type); },
        sort: function (i) { return findings[i].value_type || ""; } },
      { label: "Finding", width: "minmax(220px, 2fr)", cell: function (i) {
        return textNode("bi-truncate", findings[i].title || findings[i].masked_value || findings[i].extracted_value);
      }, sort: function (i) { return (findings[i].title || "").toLowerCase(); } },
      { label: "Location", width: "minmax(190px, 1fr)", cell: function (i) {
        var evidence = findings[i].evidence || {};
        return textNode("bi-mono bi-truncate", (evidence.file_url || "") + (evidence.line ? ":" + evidence.line : ""));
      }, sort: function (i) { return (findings[i].evidence || {}).file_url || ""; } },
      { label: "Party", width: "104px", cell: function (i) {
        return ui.partyTag(!(findings[i].metadata || {}).third_party_file);
      }, sort: function (i) { return (findings[i].metadata || {}).third_party_file ? 1 : 0; } },
      { label: "Confirmed", width: "92px", cell: function (i) {
        return (findings[i].metadata || {}).confirmed ? ui.tag("yes", "bi-ok") : "-";
      }, sort: function (i) { return (findings[i].metadata || {}).confirmed ? 0 : 1; } },
    ];
    var vt = BI.vtable.create({
      columns: columns, rowHeight: 42, height: 580, minWidth: "976px", printAll: state.printing,
      label: options.title || "Findings", empty: state.query
        ? "No findings match the current search and filters."
        : "No findings match the current filters.",
      rowLabel: function (i) { return "Open finding " + (findings[i].title || i + 1); },
      onRowClick: function (i) { BI.drawer.open(findings[i], fragments[String(i)]); },
    });
    vt.element._biDestroy = vt.destroy;

    var facetRows = baseIndexes.slice();
    function recompute() {
      var rows = facetRows.filter(function (i) { return matchesQuery("finding", i); });
      rows.sort(defaultSort); vt.setRows(rows);
      countLabel.textContent = "Showing " + prettyNum(rows.length) + " of " + prettyNum(rawBase.length)
        + (state.firstPartyOnly && !state.printing ? " (First-party focus)" : "");
    }
    var dimensionCandidates = [
      ["severity", "Severity"], ["category", "Category"],
      [facetMap.risk_tier ? "risk_tier" : "tier", "Risk tier"],
      [facetMap.first_party ? "first_party" : "party", "Party"],
      [facetMap.confirmed ? "confirmed" : "status", "Status"],
      ["confidence", "Confidence"], ["value_type", "Type"],
      ["static_runtime", "Static / runtime"], ["sensitive_hidden", "Sensitivity"], ["tag", "Tags"],
    ];
    var dimensions = dimensionCandidates.filter(function (pair) { return !!facetMap[pair[0]]; })
      .map(function (pair) { return { key: pair[0], label: pair[1] }; });
    var engine = BI.facets.engine(findings.length, facetMap, baseIndexes);
    var initial = state.pendingFacets || {};
    state.pendingFacets = null;
    if (Object.keys(initial).length) { facetRows = engine.apply(initial); }
    var facetBar = BI.facets.bar(dimensions, facetMap, engine, function (indexes) {
      facetRows = indexes; recompute();
    }, baseSet, { initial: initial, label: (options.title || "Findings") + " filters" });
    section.appendChild(facetBar.element); section.appendChild(vt.element); recompute();
    fragment.appendChild(section); return fragment;
  }

  function mountGraphInto(container, data, options) {
    options = options || {};
    if (BI.graph && BI.graph.stopAll) { BI.graph.stopAll(); }
    container.innerHTML = "";
    if (!data.edges || !data.edges.length) {
      container.appendChild(el("div", "bi-empty", options.empty || "Nothing to graph.")); return;
    }
    var graphOptions = { onNodeClick: options.onNodeClick, legend: options.legend, empty: options.empty };
    function createGraph(mount) {
      var graphData = Object.assign({}, data, { nodes: (data.nodes || []).map(function (node) {
        return node.confirmed && node.first_party === false
          ? Object.assign({}, node, { first_party: true }) : node;
      }) });
      var handle = BI.graph.create(graphData, graphOptions); mount.appendChild(handle.element);
      if (handle.setFirstPartyOnly) { handle.setFirstPartyOnly(state.firstPartyOnly); }
      else if (BI.graph.setFirstPartyOnly) { BI.graph.setFirstPartyOnly(state.firstPartyOnly); }
      var localFocus = Array.prototype.filter.call(handle.element.querySelectorAll(".bi-graph-controls button"),
        function (button) { return button.textContent === "First-party only"; })[0];
      if (localFocus) {
        localFocus.addEventListener("click", function () {
          state.firstPartyOnly = localFocus.getAttribute("aria-pressed") === "true";
          updateTopControls();
        });
      }
    }
    createGraph(container);
  }

  function renderCorrelation() {
    var graph = model.graph || { nodes: [], edges: [], clusters: [] };
    var fileGraph = model.file_graph || { nodes: [], edges: [] };
    var section = el("section", "bi-section");
    section.appendChild(el("h2", "bi-section-title", "Correlation & Graph"));
    var tabs = el("div", "bi-graph-tabs"); tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Graph view");
    var panel = el("div", "bi-graph-panel"); panel.id = "bi-graph-panel";
    panel.setAttribute("role", "tabpanel"); panel.setAttribute("tabindex", "0");
    panel.setAttribute("data-testid", "graph-panel");
    var mode = "correlation";
    var modes = [
      { id: "correlation", label: "Correlation network", data: graph,
        empty: "No correlations between findings were produced.",
        onNodeClick: function (index) { openFinding(index); } },
      { id: "files", label: "File dependencies", data: fileGraph,
        empty: "No cross-file dependencies were derived.", legend: [{ label: "file", color: "#73737d" }],
        onNodeClick: function (index) {
          var node = (fileGraph.nodes || []).filter(function (item) { return item.index === index; })[0];
          var assets = report.assets || [];
          var exact = assets.filter(function (item) {
            return node && item.url === node.file
              && String(item.content_hash || "") === String(node.file_hash || "");
          });
          var assetIndex = node && node.asset_index;
          var validIndex = typeof assetIndex === "number" && isFinite(assetIndex)
            && Math.floor(assetIndex) === assetIndex && assetIndex >= 0 && assetIndex < assets.length;
          var asset = validIndex && exact.length === 1 && assets[assetIndex] === exact[0]
            ? assets[assetIndex] : null;
          if (asset) { BI.drawer.openAsset(asset); }
          else if (node) { BI.drawer.openInfo(node.label || node.file, node); }
        } },
    ];
    function activate(nextMode, focusTab) {
      mode = nextMode;
      var current = modes.filter(function (item) { return item.id === mode; })[0];
      mountGraphInto(panel, current.data, current);
      Array.prototype.forEach.call(tabs.children, function (tab) {
        var selected = tab.getAttribute("data-mode") === mode;
        tab.classList.toggle("active", selected); tab.setAttribute("aria-selected", selected ? "true" : "false");
        tab.tabIndex = selected ? 0 : -1;
        if (selected) { panel.setAttribute("aria-labelledby", tab.id); if (focusTab) { tab.focus(); } }
      });
    }
    modes.forEach(function (item, index) {
      var tab = el("button", "bi-tab", item.label); tab.type = "button";
      tab.id = "bi-graph-tab-" + item.id; tab.setAttribute("role", "tab");
      tab.setAttribute("aria-controls", panel.id); tab.setAttribute("data-mode", item.id);
      tab.addEventListener("click", function () { activate(item.id, false); });
      tab.addEventListener("keydown", function (event) {
        if (["ArrowLeft", "ArrowRight", "Home", "End"].indexOf(event.key) < 0) { return; }
        event.preventDefault(); var next = index;
        if (event.key === "ArrowLeft") { next = (index + modes.length - 1) % modes.length; }
        else if (event.key === "ArrowRight") { next = (index + 1) % modes.length; }
        else if (event.key === "Home") { next = 0; } else { next = modes.length - 1; }
        activate(modes[next].id, true);
      });
      tabs.appendChild(tab);
    });
    section.appendChild(tabs); section.appendChild(panel); activate(mode, false);
    var clusters = (graph.clusters || []).slice().sort(function (a, b) { return (b.size || 0) - (a.size || 0); });
    section.appendChild(el("h3", "bi-sub", "Clusters"));
    section.appendChild(ui.table(["Cluster", "Findings"], clusters.map(function (cluster) {
      return [cluster.name || cluster.id, num(cluster.size || (cluster.finding_indexes || []).length)];
    }), "No endpoint clusters formed.", {
      label: "Finding clusters",
      onRowClick: function (_, i) {
        var indexes = clusters[i].finding_indexes || [];
        if (indexes.length) { openFinding(indexes[0]); }
        else { BI.drawer.openInfo(clusters[i].name || "Cluster", clusters[i]); }
      },
    }));
    return section;
  }

  function renderAccess() {
    var access = model.access_scope || { available: false, kinds: [], transforms: [], withheld_classes: [] };
    var fragment = document.createDocumentFragment(), section = el("section", "bi-section");
    section.appendChild(el("h2", "bi-section-title", "Access-Scoped Views"));
    if (!access.available || !access.kinds || !access.kinds.length) {
      section.appendChild(el("div", "bi-empty", "Projection boundary unavailable."));
      fragment.appendChild(section); return fragment;
    }
    var kpis = el("div", "bi-kpis");
    access.kinds.forEach(function (kind) { kpis.appendChild(ui.kpi(kind.kind, kind.count)); });
    section.appendChild(kpis);
    var grid = el("div", "bi-cols"); grid.style.marginTop = "16px";
    function tagList(fields, cls) {
      var list = el("div", "bi-taglist");
      (fields || []).forEach(function (field) {
        var text = typeof field === "string" ? field : field.field + " -> " + field.exposed_as;
        list.appendChild(ui.tag(text, cls + " bi-mono"));
      });
      if (!list.childNodes.length) { list.appendChild(el("span", "bi-empty-inline", "none")); }
      return list;
    }
    access.kinds.forEach(function (kind) {
      var card = el("div", "bi-access-card"), head = el("div", "bi-access-head");
      head.appendChild(el("span", "bi-access-kind", kind.kind)); head.appendChild(el("span", "bi-num", num(kind.count)));
      card.appendChild(head);
      card.appendChild(el("div", "bi-access-legend bi-access-ok", "Exposed"));
      card.appendChild(tagList(kind.public_fields, "bi-ok"));
      card.appendChild(el("div", "bi-access-legend bi-access-warn", "Transformed"));
      card.appendChild(tagList(kind.transformed_fields, "bi-warn"));
      card.appendChild(el("div", "bi-access-legend bi-access-no", "Withheld"));
      card.appendChild(tagList(kind.withheld_fields, "bi-fail"));
      (kind.nested || []).forEach(function (nested) {
        card.appendChild(el("div", "bi-access-subhead", nested.field));
        card.appendChild(el("div", "bi-access-legend bi-access-ok", "Exposed"));
        card.appendChild(tagList(nested.public_fields, "bi-ok"));
        card.appendChild(el("div", "bi-access-legend bi-access-warn", "Transformed"));
        card.appendChild(tagList(nested.transformed_fields, "bi-warn"));
        card.appendChild(el("div", "bi-access-legend bi-access-no", "Withheld"));
        card.appendChild(tagList(nested.withheld_fields, "bi-fail"));
      });
      grid.appendChild(card);
    });
    section.appendChild(grid); fragment.appendChild(section);
    var rules = el("section", "bi-section");
    rules.appendChild(el("h3", "bi-sub", "Projection transforms"));
    var transforms = el("ul", "bi-list");
    (access.transforms || []).forEach(function (item) { transforms.appendChild(el("li", null, item)); });
    if (!transforms.childNodes.length) { transforms.appendChild(el("li", null, "none")); }
    rules.appendChild(transforms);
    rules.appendChild(el("h3", "bi-sub", "Withheld classes"));
    var withheld = el("ul", "bi-list");
    (access.withheld_classes || []).forEach(function (item) { withheld.appendChild(el("li", null, item)); });
    if (!withheld.childNodes.length) { withheld.appendChild(el("li", null, "none")); }
    rules.appendChild(withheld); fragment.appendChild(rules); return fragment;
  }

  function destroyMain() {
    Array.prototype.forEach.call(main.querySelectorAll(".bi-vt-wrap"), function (table) {
      if (table._biDestroy) { table._biDestroy(); }
    });
    if (BI.graph && BI.graph.stopAll) { BI.graph.stopAll(); }
  }

  function sectionContent() {
    if (state.active === "overview") { return renderOverview(); }
    if (state.active === "findings") { return renderFindingsView({ title: "Findings" }); }
    if (state.active === "attack") {
      return renderFindingsView({ title: "Attack Surface", categories: ["endpoint", "debug"], extras: renderAttackExtras });
    }
    if (state.active === "secrets") {
      return renderFindingsView({ title: "Secrets & Credentials", categories: ["secret"], extras: renderSecretExtras });
    }
    if (state.active === "infra") {
      return renderFindingsView({ title: "Infrastructure & Data Egress", categories: ["domain", "flag", "config"], extras: renderInfraExtras });
    }
    if (state.active === "client") {
      return renderFindingsView({ title: "Client-Side Vulnerabilities", categories: ["sink", "upload"], extras: renderClientExtras });
    }
    if (state.active === "correlation") { return renderCorrelation(); }
    return renderAccess();
  }

  function renderSection() {
    if (!main) { return; }
    if (BI.drawer && BI.drawer.close) { BI.drawer.close(); }
    destroyMain(); main.innerHTML = ""; main.appendChild(sectionContent());
    updateRail(); updateTopControls();
  }

  async function boot() {
    root = document.getElementById("app");
    if (!root) { return; }
    var parseError = null;
    try {
      report = parseIsland("bundleInspector-report-data", "Report");
    } catch (reportError) { parseError = reportError; }
    try {
      model = parseIsland("bundleInspector-dashboard-model", "Dashboard model");
    } catch (modelError) { if (!parseError) { parseError = modelError; } }
    if (parseError) { showFatal(parseError.message || "Embedded report data could not be read."); return; }
    try { await validateData(report.value, model.value, report.source, model.source); }
    catch (contractError) { showFatal(contractError.message || "Dashboard data is incompatible."); return; }
    report = report.value; model = model.value;
    BI.report = report; BI.model = model;
    buildSearchLookup();
    var dark = !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    state = { active: "overview", query: "", firstPartyOnly: true, railOpen: true,
      compact: false, dark: dark, printing: false, pendingFacets: null };
    document.documentElement.setAttribute("data-theme", dark ? "dark" : "light");
    document.documentElement.setAttribute("data-density", "comfortable");
    root.innerHTML = "";
    root.appendChild(renderTopbar(function () { renderSection(); }));
    body = el("div", "bi-body");
    rail = renderRail(function (id) { state.active = id; renderSection(); });
    body.appendChild(rail);
    main = el("main", "bi-main"); main.tabIndex = -1; main.setAttribute("data-testid", "dashboard-main");
    body.appendChild(main); root.appendChild(body);
    window.addEventListener("beforeprint", function () {
      state.printing = true;
      if (!document.querySelector(".bi-drawer")) { renderSection(); }
    });
    window.addEventListener("afterprint", function () { state.printing = false; renderSection(); });
    renderSection();
  }

  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", boot); }
  else { boot(); }
})(window.BI = window.BI || {});
