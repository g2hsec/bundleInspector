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
  var UNATTRIBUTED = "__unattributed__";
  var TARGET_PAGE_VIRTUAL_ROWS = 200;
  var TARGET_SEARCH_THRESHOLD = 20;
  var TARGET_CHIP_LIMIT = 3;
  var report, model, root, main, rail, body, state, topControls, searchLookup, scopeData;

  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }

  function enumMsg(namespace, value, fallback) {
    return BI.i18n ? BI.i18n.enumMessage(namespace, value, fallback) : fallback;
  }

  function enumAliases(namespace, value, fallback) {
    return BI.i18n ? BI.i18n.enumAliases(namespace, value, fallback) : "";
  }

  function findingTitle(finding) {
    return finding.title || finding.value_type;
  }

  function findingType(finding) {
    var raw = finding.value_type || "";
    return raw && (finding.tags || []).indexOf("custom_rule") < 0
      ? enumMsg("finding.type", raw, raw) : raw;
  }

  function bindMessage(node, message) {
    if (BI.i18n && BI.i18n.bindMessage) { BI.i18n.bindMessage(node, message); }
    else { node.textContent = String(message == null ? "" : message); }
    return node;
  }

  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message == null ? "" : message)); }
    return node;
  }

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
    var attributed = Array.isArray(rep.targets) && rep.targets.length > 0;
    if (mod.schema !== (attributed ? 2 : SUPPORTED_SCHEMA)) {
      throw new Error("Dashboard schema " + String(mod.schema) + " is not supported.");
    }
    if (attributed && (!Array.isArray(mod.targets) || !mod.rollups_by_target
        || !mod.rollups_by_group || !mod.coverage_by_target || !mod.facets || !mod.facets.target)) {
      throw new Error("Dashboard target summary is incomplete.");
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
    var builtin = (finding.tags || []).indexOf("custom_rule") < 0;
    return [finding.title, finding.description, finding.extracted_value, finding.masked_value,
      finding.value_type, finding.category, finding.severity, effectiveSeverity(finding),
      metadata.effective_risk_tier, evidence.file_url,
      metadata.method, metadata.route, (finding.tags || []).join(" "),
      builtin ? enumAliases("finding.type", finding.value_type, finding.title) : "",
      enumAliases("category", finding.category),
      enumAliases("severity", finding.severity),
      enumAliases("severity", effectiveSeverity(finding)),
      enumAliases("confidence", finding.confidence),
      enumAliases("party", metadata.party),
      enumAliases("status", metadata.review_state)]
      .filter(Boolean).join(" ").toLowerCase();
  }

  function buildSearchLookup() {
    searchLookup = { finding: new Array(report.findings.length), asset: new Array(report.assets.length) };
    (model.search_index || []).forEach(function (entry) {
      if (!entry || !searchLookup[entry.kind]) { return; }
      var index = entry.kind === "finding" ? entry.finding_index : entry.asset_index;
      if (typeof index !== "number") { index = entry.index; }
      if (typeof index === "number" && index >= 0) {
        var aliases = entry.kind === "finding" ? findingText(report.findings[index] || {}) : "";
        searchLookup[entry.kind][index] = [entry.text || "", aliases]
          .filter(Boolean).join(" ").toLowerCase();
      }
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
    ui.download("bundleinspector-" + name.replace(/[^a-z0-9_-]/gi, "-") + ".txt",
      lines.join("\n") + "\n", "text/plain;charset=utf-8");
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

  /* ---- multi-target scope (F01-6): all -> group -> target ---------------------------------- */
  // Built only for a report that records two or more targets; a legacy or single-target report
  // keeps scopeData null and therefore the single-target dashboard unchanged.
  function buildScopeData() {
    var targets = Array.isArray(model.targets) ? model.targets : [];
    if (targets.length < 2 || !model.facets || !model.facets.target) { return null; }
    var byId = new Map(), groups = new Map();
    targets.forEach(function (target) {
      byId.set(target.id, target);
      if (target.group) {
        if (!groups.has(target.group)) { groups.set(target.group, []); }
        groups.get(target.group).push(target.id);
      }
    });
    var unattributed = (model.rollups_by_target || {})[UNATTRIBUTED];
    var findingIds = new Map();
    report.findings.forEach(function (finding, index) {
      if (finding && typeof finding.id === "string" && !findingIds.has(finding.id)) {
        findingIds.set(finding.id, index);
      }
    });
    return { targets: targets, byId: byId, groups: groups, findingIds: findingIds,
      hasUnattributed: !!unattributed
        && ((unattributed.findings_total || 0) + (unattributed.assets_total || 0)) > 0,
      key: null, mask: null, assetMask: null };
  }

  function allScope() { return { kind: "all", id: null }; }

  function validScope(scope) {
    if (!scopeData || !scope) { return false; }
    if (scope.kind === "all") { return true; }
    if (scope.kind === "group") { return scopeData.groups.has(scope.id); }
    return scope.kind === "target" && (scopeData.byId.has(scope.id)
      || (scope.id === UNATTRIBUTED && scopeData.hasUnattributed));
  }

  function scopeActive() { return !!scopeData && !!state.scope && state.scope.kind !== "all"; }

  // Target ids the scope covers; null means every finding and asset (no restriction).
  function scopeTargetIds(scope) {
    scope = scope || (state && state.scope);
    if (!scopeData || !scope || scope.kind === "all") { return null; }
    if (scope.kind === "group") { return (scopeData.groups.get(scope.id) || []).slice(); }
    return [scope.id];
  }

  function knownTargets(ids) {
    return (Array.isArray(ids) ? ids : []).filter(function (id) {
      return scopeData.byId.has(id);
    });
  }

  // scopedBase = rawBase AND scopeBits. The finding bits come from facets.target, the asset bits from
  // asset.target_ids (an asset no known target claims is unattributed, as in the Python rollups).
  function scopeMasks() {
    var key = state.scope.kind + ":" + String(state.scope.id);
    if (scopeData.key === key) { return scopeData; }
    var ids = scopeTargetIds(), findingMask = null, assetMask = null;
    if (ids) {
      var wanted = new Set(ids);
      findingMask = new Uint8Array(report.findings.length);
      ids.forEach(function (id) {
        (model.facets.target[id] || []).forEach(function (index) {
          if (index >= 0 && index < findingMask.length) { findingMask[index] = 1; }
        });
      });
      assetMask = new Uint8Array(report.assets.length);
      report.assets.forEach(function (asset, index) {
        var owners = knownTargets(asset && asset.target_ids);
        if (owners.length ? owners.some(function (id) { return wanted.has(id); })
          : wanted.has(UNATTRIBUTED)) { assetMask[index] = 1; }
      });
    }
    scopeData.key = key; scopeData.mask = findingMask; scopeData.assetMask = assetMask;
    return scopeData;
  }

  function inScope(index) {
    if (!scopeData) { return true; }
    var mask = scopeMasks().mask;
    return !mask || mask[index] === 1;
  }

  function assetInScope(index) {
    if (!scopeData) { return true; }
    var mask = scopeMasks().assetMask;
    return !mask || mask[index] === 1;
  }

  function recordInScope(record) {
    return !scopeActive() || !record || typeof record.finding_index !== "number"
      || inScope(record.finding_index);
  }

  // An asset's party as the targets in scope judged it (first_party_target_ids), not run-wide.
  function assetFirstParty(asset) {
    var ids = scopeTargetIds(), owners = asset && asset.first_party_target_ids;
    if (!ids || !Array.isArray(owners) || ids.indexOf(UNATTRIBUTED) >= 0) { return asset.is_first_party; }
    return ids.some(function (id) { return owners.indexOf(id) >= 0; });
  }

  function scopeRollup() {
    if (!scopeActive()) { return null; }
    var rows = state.scope.kind === "group" ? model.rollups_by_group : model.rollups_by_target;
    return (rows || {})[state.scope.id] || null;
  }

  function targetLabel(id) {
    if (id === UNATTRIBUTED) { return msg("targets.unattributed", "Unattributed"); }
    var target = scopeData && scopeData.byId.get(id);
    return target ? (target.label || target.origin || id) : id;
  }

  function scopeLabel(scope) {
    if (scope.kind === "group") {
      return msg("targets.scope.group", "Group: {name} ({count})", {
        name: scope.id, count: (scopeData.groups.get(scope.id) || []).length,
      });
    }
    if (scope.kind === "target") { return targetLabel(scope.id); }
    return msg("targets.scope.all", "All targets ({count})", { count: scopeData.targets.length });
  }

  function targetStatus(value) {
    var known = ["complete", "partial", "failed", "blocked", "skipped"];
    return known.indexOf(value) >= 0
      ? msg("targets.status." + value, value.charAt(0).toUpperCase() + value.slice(1))
      : String(value == null ? "-" : value);
  }

  function statusDot(value) {
    var dot = el("span", "bi-status-dot");
    dot.setAttribute("data-status", String(value || "unknown"));
    dot.setAttribute("aria-hidden", "true");
    return dot;
  }

  // The targets a record belongs to as chips: at most three labels, then "+N" for the rest.
  function targetChips(ids) {
    var box = el("span", "bi-target-chips"), known = Array.isArray(ids) ? ids : [];
    if (!known.length) {
      box.appendChild(ui.tag(targetLabel(UNATTRIBUTED), "bi-target-chip"));
      return box;
    }
    known.slice(0, TARGET_CHIP_LIMIT).forEach(function (id) {
      box.appendChild(ui.tag(targetLabel(id), "bi-target-chip"));
    });
    if (known.length > TARGET_CHIP_LIMIT) {
      box.appendChild(ui.tag("+" + String(known.length - TARGET_CHIP_LIMIT), "bi-target-chip bi-target-more"));
    }
    box.title = known.map(function (id) { return BI.i18n.value(targetLabel(id)); }).join(", ");
    return box;
  }

  function scopedRecords(records) {
    return scopeActive() ? (records || []).filter(recordInScope) : (records || []);
  }

  // A route-tree node or reconciliation row is in scope through the target(s) it was placed
  // under; one placed under no recorded target is in scope through its findings.
  function placedInScope(targetIds, indexes) {
    if (!scopeActive()) { return true; }
    var known = knownTargets(targetIds);
    if (known.length) {
      return known.some(function (id) { return scopeTargetIds().indexOf(id) >= 0; });
    }
    return (indexes || []).some(function (index) { return typeof index === "number" && inScope(index); });
  }

  // The API route tree reduced to the routes placed under the targets in scope.
  function scopedApiMap(apiMap) {
    if (!scopeActive()) { return apiMap || {}; }
    function prune(routes) {
      var kept = {}, total = 0;
      Object.keys(routes || {}).forEach(function (segment) {
        var route = routes[segment] || {}, children = prune(route.children);
        var own = Array.isArray(route.methods) && route.methods.length
          && placedInScope(route.target_ids, route.finding_indexes);
        if (!own && !children.total) { return; }
        var copy = own ? Object.assign({}, route) : {};
        delete copy.children;
        if (children.total) { copy.children = children.routes; }
        kept[segment] = copy;
        total += children.total + (own ? 1 : 0);
      });
      return { routes: kept, total: total };
    }
    var result = {};
    Object.keys(apiMap || {}).forEach(function (key) {
      var domain = apiMap[key] || {}, pruned = prune(domain.routes);
      if (pruned.total) {
        result[key] = Object.assign({}, domain, { routes: pruned.routes, total_endpoints: pruned.total });
      }
    });
    return result;
  }

  // Reconciliation rows in scope. With one target in scope its own hosts drop out of the identity,
  // as the single-site dashboard shows them.
  function scopedRuntimeItems(reconciliation, status) {
    var items = reconciliation[status] || [];
    if (!scopeActive()) { return items; }
    var ownHosts = state.scope.kind === "target"
      ? ((reconciliation.target_hosts || {})[state.scope.id] || []) : [];
    return items.filter(function (item) {
      return placedInScope(item.target_ids, [].concat(item.declared_indexes || [],
        item.runtime_indexes || [], item.not_measured_indexes || []));
    }).map(function (item) {
      if (!item.host || ownHosts.indexOf(item.host) < 0) { return item; }
      return Object.assign({}, item, { host: "", identity: item.method + " " + item.path });
    });
  }

  function correlationInScope(correlation) {
    var source = scopeData.findingIds.get(correlation && correlation.source_finding_id);
    var target = scopeData.findingIds.get(correlation && correlation.target_finding_id);
    return source != null && target != null && inScope(source) && inScope(target);
  }

  // URL hash state (#scope=t-...&view=findings) so a scoped view can be shared as a link.
  function scopeToken(scope) {
    return scope.kind === "all" ? "all" : scope.kind === "group" ? "group:" + scope.id : scope.id;
  }

  function scopeFromToken(token) {
    if (!token || token === "all") { return allScope(); }
    if (token.indexOf("group:") === 0) { return { kind: "group", id: token.slice(6) }; }
    return { kind: "target", id: token };
  }

  function readHash() {
    var values = {};
    String(window.location.hash || "").replace(/^#/, "").split("&").forEach(function (pair) {
      if (!pair) { return; }
      var at = pair.indexOf("=");
      try {
        values[decodeURIComponent(at < 0 ? pair : pair.slice(0, at))] =
          decodeURIComponent(at < 0 ? "" : pair.slice(at + 1));
      } catch (error) { /* a malformed escape leaves that pair out */ }
    });
    return values;
  }

  function sectionAvailable(id) {
    return SECTIONS.some(function (section) {
      return section.id === id && (!section.multiTarget || !!scopeData);
    });
  }

  function stateFromHash() {
    var values = readHash(), scope = scopeFromToken(values.scope);
    return {
      scope: validScope(scope) ? scope : allScope(),
      view: sectionAvailable(values.view) ? values.view : null,
    };
  }

  function writeHash() {
    if (!scopeData) { return; }
    var next = "#scope=" + encodeURIComponent(scopeToken(state.scope))
      + "&view=" + encodeURIComponent(state.active);
    if (window.location.hash === next) { return; }
    try { window.history.replaceState(window.history.state, "", next); }
    catch (error) { window.location.hash = next; }
  }

  function setScope(scope, view) {
    if (!validScope(scope)) { return; }
    var changed = state.scope.kind !== scope.kind || state.scope.id !== scope.id;
    state.scope = { kind: scope.kind, id: scope.kind === "all" ? null : scope.id };
    if (view) { state.active = view; }
    if (changed) {
      state.pendingFacets = null;
      if (topControls && topControls.scope) { topControls.scope.update(); }
      document.dispatchEvent(new CustomEvent("bundleinspector:scopechange", {
        detail: BI.scope.current(),
      }));
    }
    renderSection();
  }

  // Read-only accessor other dashboard modules use to order scope-specific data (for example the
  // request URL selection) by the targets in view. targetIds() lists the recorded target ids in
  // scope; an empty list means no narrower set is selected (all targets, the unattributed bucket,
  // or a single-target report). A "bundleinspector:scopechange" event follows every change.
  BI.scope = {
    current: function () {
      return state && state.scope ? { kind: state.scope.kind, id: state.scope.id }
        : { kind: "all", id: null };
    },
    targetIds: function () {
      return ((state && scopeTargetIds()) || []).filter(function (id) { return id !== UNATTRIBUTED; });
    },
  };
  // F02 §14.3 / F01 §12.3 item 6: the request section selects the first URL of a target in view.
  if (BI.request) BI.request.preferredTargets = BI.scope.targetIds;

  function renderScopeSelector() {
    var wrap = el("div", "bi-scope"), options = [], active = -1, open = false;
    var listId = "bi-scope-listbox";
    var combo = el("div", "bi-btn bi-scope-combo");
    combo.tabIndex = 0;
    combo.setAttribute("role", "combobox");
    combo.setAttribute("aria-haspopup", "listbox");
    combo.setAttribute("aria-expanded", "false");
    combo.setAttribute("aria-controls", listId);
    combo.setAttribute("data-testid", "scope-selector");
    bindAttr(combo, "aria-label", msg("targets.scope.label", "Scope"));
    var current = el("span", "bi-scope-value");
    combo.appendChild(current);
    var caret = el("span", "bi-scope-caret", "v");
    caret.setAttribute("aria-hidden", "true");
    combo.appendChild(caret);
    wrap.appendChild(combo);
    var popup = el("div", "bi-scope-pop");
    popup.hidden = true;
    var search = null;
    if (scopeData.targets.length > TARGET_SEARCH_THRESHOLD) {
      search = el("input", "bi-scope-search");
      search.type = "search";
      search.setAttribute("aria-controls", listId);
      search.setAttribute("aria-autocomplete", "list");
      search.setAttribute("data-testid", "scope-search");
      bindAttr(search, "placeholder", msg("targets.search", "Search targets"));
      bindAttr(search, "aria-label", msg("targets.search", "Search targets"));
      popup.appendChild(search);
    }
    var list = el("ul", "bi-scope-list");
    list.id = listId;
    list.setAttribute("role", "listbox");
    bindAttr(list, "aria-label", msg("targets.scope.label", "Scope"));
    popup.appendChild(list);
    var empty = el("div", "bi-scope-empty", msg("targets.search_empty", "No targets match."));
    empty.hidden = true;
    popup.appendChild(empty);
    wrap.appendChild(popup);

    function addOption(scope, label, extra, cls) {
      var option = el("li", "bi-scope-option" + (cls ? " " + cls : ""));
      option.id = "bi-scope-option-" + options.length;
      option.setAttribute("role", "option");
      option.setAttribute("aria-selected", "false");
      option.setAttribute("data-scope", scopeToken(scope));
      if (extra) { option.appendChild(extra); }
      option.appendChild(el("span", "bi-scope-option-label", label));
      option.addEventListener("mousedown", function (event) { event.preventDefault(); });
      option.addEventListener("click", function () { choose(options.indexOf(entry)); });
      list.appendChild(option);
      var entry = { scope: scope, node: option };
      options.push(entry);
    }
    addOption(allScope(), scopeLabel(allScope()), null, "bi-scope-all");
    scopeData.groups.forEach(function (_, name) {
      var scope = { kind: "group", id: name };
      addOption(scope, scopeLabel(scope), null, "bi-scope-group");
    });
    scopeData.targets.forEach(function (target) {
      addOption({ kind: "target", id: target.id }, targetLabel(target.id), statusDot(target.status),
        "bi-scope-target");
    });
    if (scopeData.hasUnattributed) {
      addOption({ kind: "target", id: UNATTRIBUTED }, targetLabel(UNATTRIBUTED), statusDot("unknown"),
        "bi-scope-target");
    }

    function visible(index) { return index >= 0 && index < options.length && !options[index].node.hidden; }
    function selectedIndex() {
      for (var i = 0; i < options.length; i++) {
        var scope = options[i].scope;
        if (scope.kind === state.scope.kind && (scope.id || null) === (state.scope.id || null)) { return i; }
      }
      return 0;
    }
    function focusTarget() { return search || combo; }
    function setActive(index) {
      if (active >= 0 && options[active]) { options[active].node.classList.remove("active"); }
      active = visible(index) ? index : -1;
      if (active >= 0) {
        options[active].node.classList.add("active");
        focusTarget().setAttribute("aria-activedescendant", options[active].node.id);
        options[active].node.scrollIntoView({ block: "nearest" });
      } else { focusTarget().removeAttribute("aria-activedescendant"); }
    }
    function move(step) {
      var index = active;
      for (var count = 0; count < options.length; count++) {
        index = (index + step + options.length) % options.length;
        if (visible(index)) { setActive(index); return; }
      }
    }
    function edge(last) {
      var order = options.map(function (_, i) { return i; });
      if (last) { order.reverse(); }
      for (var i = 0; i < order.length; i++) { if (visible(order[i])) { setActive(order[i]); return; } }
    }
    function filter() {
      var query = search ? search.value.trim().toLowerCase() : "", shown = 0;
      options.forEach(function (option) {
        var text = (option.node.textContent + " " + (option.scope.id || "")).toLowerCase();
        option.node.hidden = !!query && text.indexOf(query) < 0;
        if (!option.node.hidden) { shown++; }
      });
      empty.hidden = shown > 0;
      if (!visible(active)) { edge(false); }
    }
    function onOutside(event) { if (!wrap.contains(event.target)) { close(false); } }
    function openPopup() {
      if (open) { return; }
      open = true; popup.hidden = false;
      combo.setAttribute("aria-expanded", "true");
      if (search) { search.value = ""; filter(); search.focus(); }
      setActive(selectedIndex());
      document.addEventListener("mousedown", onOutside, true);
    }
    function close(restoreFocus) {
      if (!open) { return; }
      open = false; popup.hidden = true;
      combo.setAttribute("aria-expanded", "false");
      setActive(-1);
      document.removeEventListener("mousedown", onOutside, true);
      if (restoreFocus) { combo.focus(); }
    }
    function choose(index) {
      if (!visible(index)) { return; }
      var scope = options[index].scope;
      close(true);
      setScope(scope, null);
    }
    function onKey(event) {
      var key = event.key;
      if (!open) {
        if (key === "ArrowDown" || key === "ArrowUp" || key === "Enter" || key === " ") {
          event.preventDefault(); openPopup();
        }
        return;
      }
      if (key === "ArrowDown") { event.preventDefault(); move(1); }
      else if (key === "ArrowUp") { event.preventDefault(); move(-1); }
      else if ((key === "Home" || key === "End") && event.target === combo) {
        event.preventDefault(); edge(key === "End");
      } else if (key === "Enter") { event.preventDefault(); choose(active); }
      else if (key === "Escape") { event.preventDefault(); close(true); }
      else if (key === "Tab") { close(false); }
    }
    combo.addEventListener("click", function () { if (open) { close(true); } else { openPopup(); } });
    combo.addEventListener("keydown", onKey);
    if (search) {
      search.addEventListener("keydown", onKey);
      search.addEventListener("input", filter);
    }
    function update() {
      var label = scopeLabel(state.scope);
      bindMessage(current, label);
      options.forEach(function (option, index) {
        option.node.setAttribute("aria-selected", index === selectedIndex() ? "true" : "false");
      });
    }
    update();
    return { element: wrap, update: update };
  }

  function updateTopControls() {
    if (!topControls) { return; }
    topControls.focus.setAttribute("aria-pressed", state.firstPartyOnly ? "true" : "false");
    topControls.focus.classList.toggle("on", state.firstPartyOnly);
    bindMessage(topControls.focus, state.firstPartyOnly
      ? msg("topbar.first_party_focus_on", "First-party focus: on")
      : msg("topbar.first_party_focus_off", "First-party focus: off"));
    topControls.rail.setAttribute("aria-expanded", state.railOpen ? "true" : "false");
    topControls.density.setAttribute("aria-pressed", state.compact ? "true" : "false");
    topControls.theme.setAttribute("aria-pressed", state.dark ? "true" : "false");
    root.classList.toggle("bi-rail-collapsed", !state.railOpen);
  }

  function renderTopbar(onStateChange) {
    var meta = model.meta || {};
    var bar = el("header", "bi-topbar");
    var railButton = el("button", "bi-btn bi-rail-toggle", msg("topbar.menu", "Menu"));
    railButton.type = "button";
    railButton.setAttribute("aria-controls", "bi-dashboard-rail");
    bindAttr(railButton, "aria-label", msg("aria.toggle_report_sections", "Toggle report sections"));
    railButton.addEventListener("click", function () {
      state.railOpen = !state.railOpen; updateTopControls();
    });
    bar.appendChild(railButton);
    var brand = el("div", "bi-brand");
    brand.appendChild(el("span", "bi-mark", "o"));
    brand.appendChild(document.createTextNode(" BundleInspector"));
    bar.appendChild(brand);
    var scopeSelector = null;
    if (scopeData) {
      scopeSelector = renderScopeSelector();
      bar.appendChild(scopeSelector.element);
    } else if (meta.target) { bar.appendChild(el("span", "bi-target", meta.target)); }

    var search = el("input", "bi-global-search");
    search.type = "search";
    search.value = state.query;
    bindAttr(search, "placeholder", msg("topbar.search_placeholder", "Search report"));
    bindAttr(search, "aria-label", msg("aria.search_report", "Search the full report"));
    search.setAttribute("data-testid", "global-search");
    function commitSearch() {
      state.query = search.value.trim().toLowerCase();
      if (state.query && ["server", "findings", "attack", "secrets", "infra", "client"].indexOf(state.active) < 0) {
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

    var density = el("button", "bi-btn", msg("topbar.density", "Density"));
    density.type = "button";
    bindAttr(density, "aria-label", msg("aria.toggle_density", "Toggle display density"));
    density.addEventListener("click", function () {
      state.compact = !state.compact;
      document.documentElement.setAttribute("data-density", state.compact ? "compact" : "comfortable");
      document.dispatchEvent(new CustomEvent("bundleinspector:densitychange", { detail: { compact: state.compact } }));
      updateTopControls();
    });
    bar.appendChild(density);

    var theme = el("button", "bi-btn", msg("topbar.theme", "Theme"));
    theme.type = "button";
    bindAttr(theme, "aria-label", msg("aria.toggle_theme", "Toggle color theme"));
    theme.addEventListener("click", function () {
      state.dark = !state.dark;
      document.documentElement.setAttribute("data-theme", state.dark ? "dark" : "light");
      document.dispatchEvent(new CustomEvent("bundleinspector:themechange", { detail: { dark: state.dark } }));
      updateTopControls();
    });
    bar.appendChild(theme);
    var localeSelect = null;
    if (BI.i18n && BI.i18n.hasCatalogs && BI.i18n.hasCatalogs()) {
      localeSelect = el("select", "bi-btn bi-locale-select");
      localeSelect.setAttribute("data-testid", "locale-selector");
      bindAttr(localeSelect, "aria-label", msg("aria.locale_selector", "Dashboard language"));
      [
        { value: "auto", label: msg("locale.auto", "Auto") },
        { value: "en", label: msg("locale.en", "English") },
        { value: "ko", label: msg("locale.ko", "한국어") },
      ].forEach(function (optionData) {
        var option = el("option", null, optionData.label);
        option.value = optionData.value; localeSelect.appendChild(option);
      });
      localeSelect.value = BI.i18n.selection();
      localeSelect.addEventListener("change", function () {
        if (!BI.i18n.setLocale(localeSelect.value)) {
          localeSelect.value = BI.i18n.selection();
        }
      });
      window.addEventListener("bundleinspector:localechange", function () {
        localeSelect.value = BI.i18n.selection();
      });
      bar.appendChild(localeSelect);
    }
    topControls = { rail: railButton, focus: focus, density: density, theme: theme,
      search: search, locale: localeSelect, scope: scopeSelector };
    return bar;
  }

  // The server panel reads the scope through host indexes; null means every host.
  function serverContext() {
    var ids = scopeTargetIds(), byTarget = (model.server_info || {}).by_target || {}, wanted = null;
    if (ids) {
      wanted = [];
      if (ids.indexOf(UNATTRIBUTED) >= 0) {
        (((report.server_info || {}).hosts) || []).forEach(function (host, index) {
          if (!knownTargets(host.target_ids).length) { wanted.push(index); }
        });
      }
      ids.forEach(function (id) {
        (byTarget[id] || []).forEach(function (index) { if (wanted.indexOf(index) < 0) { wanted.push(index); } });
      });
      wanted.sort(function (a, b) { return a - b; });
    }
    var target = ids && ids.length === 1 && scopeData.byId.get(ids[0]);
    return { report: report, model: model, state: state.server, query: state.query, printing: state.printing,
      hostIndexes: wanted, targetIds: ids, seedUrl: target ? (target.entry_urls || [])[0] : (report.seed_urls || [])[0],
      targetChips: scopeData ? targetChips : null, openFinding: openFinding,
      show: function () { state.active = "server"; renderSection(); } };
  }

  function scopedRailCount(id) {
    var rollup = scopeRollup() || {}, byCategory = rollup.findings_by_category || {};
    switch (id) {
      case "targets": return (scopeTargetIds() || []).filter(function (tid) {
        return tid !== UNATTRIBUTED;
      }).length;
      case "overview": return rollup.findings_total || 0;
      case "server": return BI.server.count(serverContext());
      case "findings": return Math.max(0, (rollup.findings_total || 0) - (rollup.demoted || 0));
      case "attack": return (byCategory.endpoint || 0) + (byCategory.debug || 0);
      case "secrets": return byCategory.secret || 0;
      case "infra": return (byCategory.domain || 0) + (byCategory.flag || 0) + (byCategory.config || 0);
      case "client": return (byCategory.sink || 0) + (byCategory.upload || 0);
      case "correlation": return report.correlations.filter(correlationInScope).length;
      default: return null;
    }
  }

  function railCount(id) {
    if (scopeActive()) { return scopedRailCount(id); }
    var counts = model.rollups && model.rollups.counts || {}, summary = report.summary || {};
    switch (id) {
      case "targets": return scopeData ? scopeData.targets.length : null;
      case "overview": return model.meta.total_findings || 0;
      case "server": return BI.server.count(serverContext());
      case "findings": return (report.findings || []).filter(function (finding) {
        return !noiseOf(finding);
      }).length;
      case "attack": return (counts.endpoint || 0) + (counts.debug || 0);
      case "secrets": return counts.secret || 0;
      case "infra": return (counts.domain || 0) + (counts.flag || 0) + (counts.config || 0);
      case "client": return (counts.sink || 0) + (counts.upload || 0);
      case "correlation": return summary.total_correlations || report.correlations.length;
      default: return null;
    }
  }

  var SECTIONS = [
    { id: "targets", key: "nav.targets", label: "Targets", multiTarget: true },
    { id: "overview", key: "nav.overview", label: "Overview" },
    { id: "server", key: "nav.server", label: "Server Info" },
    { id: "findings", key: "nav.findings", label: "Findings" },
    { id: "attack", key: "nav.attack_surface", label: "Attack Surface" },
    { id: "secrets", key: "nav.secrets", label: "Secrets" },
    { id: "infra", key: "nav.infrastructure", label: "Infrastructure" },
    { id: "client", key: "nav.client_vulnerabilities", label: "Client-Side Vulns" },
    { id: "correlation", key: "nav.correlation", label: "Correlation & Graph" },
    { id: "access", key: "nav.access_scoped", label: "Access-Scoped" },
  ];

  function renderRail(onSelect) {
    var nav = el("nav", "bi-rail");
    nav.id = "bi-dashboard-rail";
    bindAttr(nav, "aria-label", msg("aria.report_sections", "Report sections"));
    nav.appendChild(el("div", "bi-rail-group", msg("nav.analysis", "Analysis")));
    SECTIONS.forEach(function (section) {
      if (section.multiTarget && !scopeData) { return; }
      var sectionLabel = msg(section.key, section.label);
      var item = el("button", "bi-nav");
      item.type = "button";
      item.setAttribute("data-section", section.id);
      bindAttr(item, "aria-label", sectionLabel);
      item.appendChild(el("span", "bi-nav-label", sectionLabel));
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
      var countNode = scopeData && item.querySelector(".bi-nav-count");
      if (countNode) { countNode.textContent = num(railCount(item.getAttribute("data-section"))); }
    });
  }

  function openFilter(filter) {
    state.pendingFacets = filter || {};
    var statuses = filter && (filter.status || filter.confirmed) || [];
    if (statuses.indexOf("demoted") >= 0) {
      state.firstPartyOnly = false; updateTopControls();
    }
    state.active = "findings";
    renderSection();
  }

  // Issues a multi-target report could not attribute to one recorded target (the run-wide issues):
  // an explicit `coverage_run_wide` list when the model carries one, else the issues the target
  // rollups placed under "__unattributed__".
  function runWideIssueIndexes(issues) {
    var listed = Array.isArray(model.coverage_run_wide) ? model.coverage_run_wide
      : ((model.coverage_by_target || {})[UNATTRIBUTED] || []);
    var seen = new Set();
    return listed.filter(function (index) {
      if (typeof index !== "number" || index < 0 || index >= issues.length || seen.has(index)) {
        return false;
      }
      seen.add(index);
      return true;
    }).sort(function (a, b) { return a - b; });
  }

  function scopeIssueIndexes(issues, runWide) {
    var seen = new Set(), excluded = new Set(runWide);
    (scopeTargetIds() || []).forEach(function (id) {
      ((model.coverage_by_target || {})[id] || []).forEach(function (index) {
        if (typeof index === "number" && index >= 0 && index < issues.length && !excluded.has(index)) {
          seen.add(index);
        }
      });
    });
    return Array.from(seen).sort(function (a, b) { return a - b; });
  }

  // Coverage issue index -> the recorded targets coverage_by_target lists it under.
  function issueOwners() {
    var owners = new Map();
    scopeData.targets.forEach(function (target) {
      ((model.coverage_by_target || {})[target.id] || []).forEach(function (index) {
        if (!owners.has(index)) { owners.set(index, []); }
        owners.get(index).push(target.id);
      });
    });
    return owners;
  }

  function renderCompleteness() {
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", msg("completeness.heading", "Coverage & completeness")));
    var coverage = model.coverage || report.completeness || {};
    var status = coverage.status || model.meta.completeness_status || "unknown";
    // CMP-03: the Python view model classifies every issue as coverage loss or analysis note.
    // `status` keeps its report contract; the signal decides whether coverage was actually lost.
    var signal = coverage.signal && (coverage.signal.state === "complete"
      || coverage.signal.state === "loss") ? coverage.signal : null;
    var complete = signal ? signal.state === "complete"
      : status === "complete" && coverage.is_complete !== false
        && !(coverage.issues && coverage.issues.length);
    // R3-06: findings the configured minimum confidence removed are not "still reported";
    // their notes get a banner of their own below.
    var threshold = coverage.confidence_threshold || null;
    var thresholdNotes = threshold ? (threshold.issue_count || 0) : 0;
    var notes = signal ? Math.max(0, (signal.note_issue_count || 0) - thresholdNotes) : 0;
    var losses = signal ? (signal.loss_issue_count || 0) : 0;
    var allIssues = coverage.issues || [], runWide = scopeData ? runWideIssueIndexes(allIssues) : [];
    var scopedIssues = scopeActive() ? scopeIssueIndexes(allIssues, runWide) : null;
    if (scopedIssues) {
      // A target's coverage is its own: the target's status and the issues recorded for it.
      var rollup = scopeRollup() || {};
      status = rollup.coverage_status || "unknown";
      complete = status === "complete";
      losses = scopedIssues.filter(function (index) {
        return (coverage.issue_classes || [])[index] === "coverage_loss";
      }).length;
      notes = scopedIssues.filter(function (index) {
        return (coverage.issue_classes || [])[index] === "analysis_note";
      }).length;
    }
    var bannerText;
    if (complete && notes) {
      bannerText = msg("completeness.complete_with_notes",
        "Coverage: complete - {count} analysis note(s) recorded; every affected item is still reported.",
        { count: num(notes) });
    } else if (complete) {
      bannerText = msg("completeness.complete",
        "Complete - full analysis coverage; no coverage-loss issues recorded.");
    } else if (losses) {
      bannerText = msg("completeness.coverage_loss",
        "Coverage loss: {count} issue(s) may have dropped findings (status: {status}). Findings may not be a complete inventory.",
        { count: num(losses), status: status });
    } else {
      bannerText = msg("completeness.incomplete",
        "Coverage is {status}. Findings may not be a complete inventory.", { status: status });
    }
    var banner = el("div", "bi-banner " + (complete ? "ok" : "warn"));
    banner.setAttribute("role", complete ? "status" : "alert");
    banner.setAttribute("data-coverage", complete ? "complete" : "loss");
    banner.appendChild(el("span", "bi-banner-dot"));
    banner.appendChild(el("span", null, bannerText));
    section.appendChild(banner);
    if (threshold && threshold.filtered_count) {
      var lanes = threshold.by_lane || {};
      var laneLabels = {
        lane_a: msg("completeness.threshold_lane_a", "Lane A (requests)"),
        lane_b: msg("completeness.threshold_lane_b", "Lane B (request-site candidates)"),
        lane_c: msg("completeness.threshold_lane_c", "Lane C (literal clues)"),
        other: msg("completeness.threshold_other", "other findings")
      };
      var laneParts = [];
      ["lane_a", "lane_b", "lane_c", "other"].forEach(function (lane) {
        if (lanes[lane]) {
          laneParts.push(laneLabels[lane] + " " + num(lanes[lane]));
        }
      });
      var thresholdBanner = el("div", "bi-banner warn");
      thresholdBanner.setAttribute("role", "status");
      thresholdBanner.setAttribute("data-threshold", "filtered");
      thresholdBanner.appendChild(el("span", "bi-banner-dot"));
      thresholdBanner.appendChild(el("span", null, msg("completeness.threshold_filtered",
        "{count} finding(s) below the configured minimum confidence ({threshold}) were not reported: {lanes}.",
        { count: num(threshold.filtered_count),
          threshold: (threshold.min_confidence || []).join("/") || "-",
          lanes: laneParts.join(", ") || "-" })));
      section.appendChild(thresholdBanner);
    }
    var correlationQuality = model.correlation_quality || {};
    if (correlationQuality.state === "truncated" || correlationQuality.state === "unavailable") {
      var correlationBanner = el("div", "bi-banner warn");
      correlationBanner.setAttribute("role", "alert");
      correlationBanner.appendChild(el("span", "bi-banner-dot"));
      correlationBanner.appendChild(el("span", null,
        correlationQuality.state === "truncated"
          ? msg("completeness.correlation_truncated",
            "Correlation coverage is truncated; graph relationships may be incomplete.")
          : msg("completeness.correlation_unavailable",
            "Correlation quality telemetry is unavailable for this report.")));
      section.appendChild(correlationBanner);
    }
    var issues = coverage.issues || [];
    var issueClasses = coverage.issue_classes || [];
    var issueHeaders = [
      msg("table.code", "Code"), msg("table.stage", "Stage"),
      msg("table.coverage_class", "Coverage effect"),
      msg("table.message", "Message"), msg("table.affected", "Affected")];
    function issueRow(index) {
      var issue = issues[index], code = issue.code || "-";
      var kind = issueClasses[index];
      var effect = kind === "analysis_note" ? msg("coverage.class_note", "Analysis note")
        : kind === "coverage_loss" ? msg("coverage.class_loss", "Coverage loss") : "-";
      return [code, issue.stage || "-", effect, enumMsg("issue.code", code, issue.message || "-"),
        num(issue.affected_count || 0)];
    }
    if (scopedIssues) {
      section.appendChild(el("h4", "bi-sub bi-sub-minor", msg("targets.issues_scope", "Issues for this scope")));
      section.appendChild(ui.table(issueHeaders, scopedIssues.map(issueRow),
        msg("targets.no_scope_issues", "No issues were recorded for this scope."),
        { label: msg("targets.issues_scope", "Issues for this scope") }));
      if (runWide.length) {
        section.appendChild(el("h4", "bi-sub bi-sub-minor", msg("targets.issues_run_wide", "Run-wide issues")));
        section.appendChild(ui.table(issueHeaders, runWide.map(issueRow), "",
          { label: msg("targets.issues_run_wide", "Run-wide issues") }));
      }
    } else if (issues.length && scopeData) {
      var owners = issueOwners(), runWideSet = new Set(runWide);
      section.appendChild(ui.table([msg("field.targets", "Targets")].concat(issueHeaders),
        issues.map(function (_, index) {
          var ids = runWideSet.has(index) ? [] : (owners.get(index) || []);
          return [ids.length ? targetChips(ids) : msg("targets.run_wide", "Run-wide")]
            .concat(issueRow(index));
        }), "", { label: msg("aria.coverage_issues", "Coverage issues") }));
    } else if (issues.length) {
      section.appendChild(ui.table(issueHeaders, issues.map(function (_, index) {
        return issueRow(index);
      }), "", { label: msg("aria.coverage_issues", "Coverage issues") }));
    }
    var messages = [];
    (coverage.warnings || report.warnings || []).forEach(function (message) {
      messages.push(["warning", typeof message === "string" ? message : JSON.stringify(message)]);
    });
    (coverage.errors || report.errors || []).forEach(function (message) {
      messages.push(["error", typeof message === "string" ? message : JSON.stringify(message)]);
    });
    if (messages.length) {
      section.appendChild(ui.table([msg("table.level", "Level"), msg("table.message", "Message")],
        messages, "", { label: msg("aria.scan_warnings_errors", "Scan warnings and errors") }));
    }
    var derived = model.derived_errors || [];
    if (derived.length) {
      var derivedAlert = el("div", "bi-derived-errors");
      derivedAlert.setAttribute("role", "alert");
      derivedAlert.appendChild(el("strong", null, msg("completeness.derived_errors", "Derived view errors")));
      derivedAlert.appendChild(ui.table([
        msg("table.component", "Component"), msg("table.type", "Type"),
        msg("table.message", "Message")], derived.map(function (item) {
        return [item.component || "-", item.error_type || "-", item.message || "Unavailable"];
      }), "", { label: msg("aria.derived_view_errors", "Derived view errors") }));
      section.appendChild(derivedAlert);
    }
    return section;
  }

  function renderAssets() {
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", msg("assets.heading", "Identified JS files")));
    var assets = (report.assets || []).filter(function (_, index) { return assetInScope(index); });
    var rows = assets.map(function (asset) {
      var file = el("span", "bi-mono bi-truncate", asset.url || "-");
      file.title = asset.url || "";
      var parse = asset.parse_success ? ui.tag("ok", "bi-ok")
        : ui.tag("failed" + (asset.parse_errors && asset.parse_errors.length
          ? " (" + asset.parse_errors.length + ")" : ""), "bi-fail");
      return [file, ui.partyTag(assetFirstParty(asset)), asset.source || "-", asset.load_method || "-",
        asset.load_context || "-", fmt.bytes(asset.size), parse,
        String((asset.provenance || []).length)];
    });
    section.appendChild(ui.table([
      msg("table.file", "File"), msg("table.party", "Party"), msg("table.source", "Source"),
      msg("table.load", "Load"), msg("table.context", "Context"), msg("table.size", "Size"),
      msg("table.parse", "Parse"), msg("table.provenance", "Provenance")],
      rows, msg("empty.no_js_files", "No JS files were collected."), {
        label: msg("aria.collected_js_assets", "Collected JavaScript assets"),
        rowLabel: function (_, i) {
          return BI.i18n.value(msg("aria.open_asset", "Open asset {asset}",
            { asset: assets[i].url || i + 1 }));
        },
        onRowClick: function (_, i) { BI.drawer.openAsset(assets[i]); },
      }));
    return section;
  }

  function renderRiskRanking() {
    var indexes = report.findings.map(function (_, i) { return i; }).filter(function (i) {
      return inScope(i) && focusAllows(report.findings[i]);
    }).sort(function (a, b) {
      var score = effectiveRiskScore(report.findings[b]) - effectiveRiskScore(report.findings[a]);
      if (score) { return score; }
      return SEV_ORDER[effectiveSeverity(report.findings[a])]
        - SEV_ORDER[effectiveSeverity(report.findings[b])];
    }).slice(0, 10);
    var section = el("section", "bi-section");
    section.appendChild(el("h3", "bi-sub", msg("overview.risk_ranked_findings", "Risk-ranked findings")));
    var rows = indexes.map(function (i) {
      var finding = report.findings[i], evidence = finding.evidence || {};
      return [ui.sevLabel(effectiveSeverity(finding)), findingTitle(finding),
        enumMsg("category", finding.category, finding.category), num(effectiveRiskScore(finding)),
        (evidence.file_url || "-") + (evidence.line ? ":" + evidence.line : "")];
    });
    section.appendChild(ui.table([
      msg("table.severity", "Severity"), msg("table.finding", "Finding"),
      msg("table.category", "Category"), msg("table.risk", "Risk"),
      msg("table.location", "Location")], rows,
      msg("empty.no_ranked_findings", "No findings to rank."), {
        label: msg("aria.highest_risk_findings", "Highest risk findings"),
        rowLabel: function (_, i) {
          return BI.i18n.value(msg("aria.open_finding", "Open finding {finding}",
        { finding: findingTitle(report.findings[indexes[i]]) || indexes[i] }));
        },
        onRowClick: function (_, i) { openFinding(indexes[i]); },
      }));
    return section;
  }

  // Targets page (F01-6): one row per recorded target, grouped under collapsible group headers.
  // Group rows carry the group rollup, which counts a record shared by several members once.
  function renderTargetsPage() {
    var section = el("section", "bi-section bi-targets-section");
    section.appendChild(el("h2", "bi-section-title", msg("targets.title", "Targets")));
    var ids = scopeTargetIds(), wanted = ids ? new Set(ids) : null;
    var byTarget = model.rollups_by_target || {}, byGroup = model.rollups_by_group || {};
    var grouped = scopeData.groups.size > 0, sections = new Map(), entries = [];
    scopeData.targets.forEach(function (target) {
      if (wanted && !wanted.has(target.id)) { return; }
      var key = grouped ? (target.group || "") : "";
      if (!sections.has(key)) { sections.set(key, []); }
      sections.get(key).push(target);
    });
    var order = Array.from(scopeData.groups.keys()).filter(function (name) { return sections.has(name); });
    if (sections.has("")) { order.push(""); }
    order.forEach(function (key) {
      var members = sections.get(key);
      if (grouped) {
        entries.push({ kind: "group", section: key, name: key, count: members.length,
          row: key ? (byGroup[key] || {}) : null });
      }
      members.forEach(function (target) {
        entries.push({ kind: "target", section: key, id: target.id, target: target,
          row: byTarget[target.id] || {} });
      });
    });
    if (scopeData.hasUnattributed && (!wanted || wanted.has(UNATTRIBUTED))) {
      entries.push({ kind: "unattributed", section: null, id: UNATTRIBUTED, target: null,
        row: byTarget[UNATTRIBUTED] || {} });
    }

    function rowOf(i) { return entries[i].row || {}; }
    function count(field) {
      return function (i) { return entries[i].row ? num(rowOf(i)[field] || 0) : "-"; };
    }
    function numeric(field) { return function (i) { return rowOf(i)[field] || 0; }; }
    function tiers(i) {
      var byTier = rowOf(i).findings_by_tier || {};
      return ["P0", "P1", "P2"].map(function (tier) { return byTier[tier] || 0; });
    }
    function padded(value) { return ("000000000000" + String(value)).slice(-12); }
    var statusRank = { complete: 0, partial: 1, failed: 2, blocked: 3, skipped: 4 };
    function labelCell(i) {
      var entry = entries[i], cell = el("span", "bi-target-cell");
      if (entry.kind === "group") {
        var caret = el("span", "bi-group-caret", state.collapsedGroups.has(entry.section) ? ">" : "v");
        caret.setAttribute("aria-hidden", "true");
        cell.appendChild(caret);
        cell.appendChild(el("span", "bi-target-label", entry.name ? entry.name
          : msg("targets.ungrouped", "No group")));
        cell.appendChild(el("span", "bi-target-count", msg("targets.group_count", "{count} targets",
          null, entry.count)));
        return cell;
      }
      var name = el("span", "bi-target-label bi-truncate", targetLabel(entry.id));
      cell.appendChild(name);
      if (entry.target) {
        var origin = el("span", "bi-target-url bi-mono bi-truncate", entry.target.origin || "");
        origin.title = (entry.target.entry_urls || [entry.target.origin]).join("\n");
        cell.appendChild(origin);
        name.title = entry.target.label || entry.target.origin || entry.id;
      }
      return cell;
    }
    var columns = [
      { label: msg("targets.column.target", "Target / URL"), width: "minmax(240px, 2fr)", cell: labelCell,
        sort: function (i) { return BI.i18n.value(targetLabel(entries[i].id)).toLowerCase(); } },
      { label: msg("targets.column.group", "Group"), width: "120px", cell: function (i) {
        var entry = entries[i];
        return entry.kind === "group" ? (entry.name || "-") : ((entry.target && entry.target.group) || "-");
      }, sort: function (i) { return (entries[i].target && entries[i].target.group) || ""; } },
      { label: msg("table.status", "Status"), width: "118px", cell: function (i) {
        var target = entries[i].target;
        if (!target) { return "-"; }
        var box = el("span", "bi-target-status");
        box.appendChild(statusDot(target.status));
        box.appendChild(el("span", null, targetStatus(target.status)));
        if (target.status_reason) { box.title = target.status_reason; }
        return box;
      }, sort: function (i) {
        var target = entries[i].target;
        return target && target.status in statusRank ? statusRank[target.status] : 9;
      } },
      { label: msg("targets.column.coverage", "Coverage"), width: "110px", cell: function (i) {
        return entries[i].row ? targetStatus(rowOf(i).coverage_status) : "-";
      }, sort: function (i) { return rowOf(i).coverage_status || ""; } },
      { label: msg("targets.column.assets", "Assets (1P/3P)"), width: "118px", cell: function (i) {
        return entries[i].row ? num(rowOf(i).assets_first_party || 0) + " / "
          + num(rowOf(i).assets_third_party || 0) : "-";
      }, sort: numeric("assets_total") },
      { label: msg("targets.column.tiers", "P0 / P1 / P2"), width: "118px", cell: function (i) {
        return entries[i].row ? tiers(i).map(num).join(" / ") : "-";
      }, sort: function (i) { return tiers(i).map(padded).join(""); } },
      { label: msg("kpi.review_needed", "Review needed"), width: "104px",
        cell: count("effective_candidates"), sort: numeric("effective_candidates") },
      { label: msg("targets.column.endpoints", "Endpoints"), width: "96px",
        cell: count("endpoints_unique"), sort: numeric("endpoints_unique") },
      { label: msg("targets.column.secret_groups", "Secret groups"), width: "104px",
        cell: count("secrets_groups"), sort: numeric("secrets_groups") },
      { label: msg("targets.column.shared", "Shared findings"), width: "110px",
        cell: count("shared_findings"), sort: numeric("shared_findings") },
      { label: msg("overview.duration", "Duration"), width: "96px", cell: function (i) {
        var target = entries[i].target;
        return target && typeof target.duration_seconds === "number" ? fmt.dur(target.duration_seconds) : "-";
      }, sort: function (i) {
        var target = entries[i].target;
        return target && typeof target.duration_seconds === "number" ? target.duration_seconds : -1;
      } },
    ];
    // Sorting reorders the targets inside each group; headers and the unattributed row stay put.
    function sortRows(rows, keyOf, direction) {
      var bySection = new Map(), tail = [], ordered = [];
      rows.forEach(function (i) {
        var entry = entries[i];
        if (entry.kind === "unattributed") { tail.push(i); return; }
        if (!bySection.has(entry.section)) { bySection.set(entry.section, { header: null, items: [] }); }
        if (entry.kind === "group") { bySection.get(entry.section).header = i; }
        else { bySection.get(entry.section).items.push(i); }
      });
      bySection.forEach(function (part) {
        if (part.header != null) { ordered.push(part.header); }
        part.items.sort(function (a, b) {
          var ka = keyOf(a), kb = keyOf(b);
          return ka < kb ? -direction : ka > kb ? direction : a - b;
        });
        Array.prototype.push.apply(ordered, part.items);
      });
      return ordered.concat(tail);
    }
    function visibleRows() {
      return entries.map(function (_, i) { return i; }).filter(function (i) {
        return entries[i].kind !== "target" || !state.collapsedGroups.has(entries[i].section);
      });
    }
    var vt = BI.vtable.create({
      columns: columns, rowHeight: 48, height: 580, minWidth: "1330px", printAll: state.printing,
      virtualizeAbove: TARGET_PAGE_VIRTUAL_ROWS, sortRows: sortRows,
      label: msg("targets.title", "Targets"),
      empty: msg("targets.search_empty", "No targets match."),
      rowLabel: function (i) {
        var entry = entries[i];
        return BI.i18n.value(entry.kind === "group"
          ? msg("aria.toggle_target_group", "Show or hide group {group}",
            { group: entry.name || BI.i18n.value(msg("targets.ungrouped", "No group")) })
          : msg("aria.open_target", "Show target {target}", { target: targetLabel(entry.id) }));
      },
      decorateRow: function (row, i) {
        var entry = entries[i];
        row.classList.add("bi-target-row");
        row.setAttribute("data-target-row", entry.kind === "group" ? "group" : entry.id);
        if (entry.kind === "group") {
          row.classList.add("bi-target-group-row");
          row.setAttribute("aria-expanded", state.collapsedGroups.has(entry.section) ? "false" : "true");
        }
      },
      onRowClick: function (i) {
        var entry = entries[i];
        if (entry.kind !== "group") { setScope({ kind: "target", id: entry.id }, "overview"); return; }
        if (state.collapsedGroups.has(entry.section)) { state.collapsedGroups.delete(entry.section); }
        else { state.collapsedGroups.add(entry.section); }
        vt.setRows(visibleRows(), true);
      },
    });
    vt.element._biDestroy = vt.destroy;
    vt.element.classList.add("bi-targets-grid");
    vt.element.setAttribute("data-testid", "targets-table");
    section.appendChild(vt.element);
    vt.setRows(visibleRows());
    var note = el("p", "bi-note bi-targets-note", msg("targets.shared_note",
      "Per-target totals can add up to more than the whole run: a finding or asset shared by several targets counts toward each of them."));
    note.setAttribute("data-testid", "targets-shared-note");
    section.appendChild(note);
    return section;
  }

  // Information line for a scoped Overview: the target (or group) the page is showing.
  function renderScopeInfo() {
    var strip = el("div", "bi-meta bi-scope-info"), rollup = scopeRollup() || {}, pairs;
    strip.setAttribute("data-testid", "scope-info");
    if (state.scope.kind === "group") {
      pairs = [[msg("targets.column.group", "Group"), state.scope.id],
        [msg("targets.title", "Targets"), (scopeData.groups.get(state.scope.id) || []).map(function (id) {
          return BI.i18n.value(targetLabel(id));
        }).join(", ")],
        [msg("targets.column.coverage", "Coverage"), targetStatus(rollup.coverage_status)]];
    } else {
      var target = scopeData.byId.get(state.scope.id) || {};
      pairs = [[msg("overview.target", "Target"), targetLabel(state.scope.id)],
        [msg("targets.entry_urls", "Entry URLs"), (target.entry_urls || []).join(", ") || "-"],
        [msg("targets.final_urls", "Final URLs"), (target.final_urls || []).join(", ") || "-"],
        [msg("table.status", "Status"), target.status ? targetStatus(target.status) : "-"],
        [msg("overview.duration", "Duration"), typeof target.duration_seconds === "number"
          ? fmt.dur(target.duration_seconds) : "-"]];
    }
    pairs.push([msg("overview.js_files", "JS files"), num(rollup.assets_total || 0)]);
    pairs.forEach(function (pair) {
      var cell = el("div"); cell.appendChild(el("div", "k", pair[0]));
      cell.appendChild(el("div", "v", pair[1])); strip.appendChild(cell);
    });
    return strip;
  }

  // Severity split of the findings in scope, computed like the run-wide rollups.severity_split.
  function scopedSeveritySplit() {
    var rows = {};
    report.findings.forEach(function (finding, index) {
      if (!inScope(index)) { return; }
      var sev = effectiveSeverity(finding);
      var row = rows[sev] || (rows[sev] = { sev: sev, primary: 0, demoted: 0, total: 0 });
      if (noiseOf(finding)) { row.demoted += 1; } else { row.primary += 1; }
      row.total += 1;
    });
    return Object.keys(SEV_ORDER).filter(function (sev) { return rows[sev]; })
      .map(function (sev) { return rows[sev]; });
  }

  // Effective-tier counts of the findings in scope, read from the same facet the findings filter
  // uses, so a tier KPI opens exactly the findings it counts.
  function scopedFacetCounts(name) {
    var facet = (model.facets || {})[name] || {}, counts = {};
    Object.keys(facet).forEach(function (value) {
      counts[value] = (facet[value] || []).filter(inScope).length;
    });
    return counts;
  }

  function renderOverview() {
    var rollups = model.rollups || {}, meta = model.meta || {}, fragment = document.createDocumentFragment();
    var occurrences = model.occurrences || {}, split = rollups.first_party_vs_demoted || {};
    var rawOccurrences = typeof occurrences.raw_occurrences === "number"
      ? occurrences.raw_occurrences
      : (typeof occurrences.candidate_occurrences === "number"
        ? occurrences.candidate_occurrences : (meta.total_findings || 0));
    var confirmedOccurrences = typeof occurrences.confirmed_occurrences === "number"
      ? occurrences.confirmed_occurrences : 0;
    var demotedOccurrences = typeof occurrences.demoted_occurrences === "number"
      ? occurrences.demoted_occurrences : (split.demoted || 0);
    var effectiveCandidateOccurrences = typeof occurrences.effective_candidate_occurrences === "number"
      ? occurrences.effective_candidate_occurrences
      : (typeof occurrences.review_needed_occurrences === "number"
        ? occurrences.review_needed_occurrences
        : Math.max(0, rawOccurrences - confirmedOccurrences - demotedOccurrences));
    var scoped = scopeActive(), scopeRow = scopeRollup() || {};
    if (scoped) {
      rawOccurrences = scopeRow.findings_total || 0;
      confirmedOccurrences = scopeRow.confirmed || 0;
      demotedOccurrences = scopeRow.demoted || 0;
      effectiveCandidateOccurrences = scopeRow.effective_candidates || 0;
    }
    var overview = el("section", "bi-section");
    overview.appendChild(el("h2", "bi-section-title", msg("overview.heading", "Scan Overview")));
    if (scoped) { overview.appendChild(renderScopeInfo()); }
    var strip = el("div", "bi-meta");
    [[msg("overview.ai_analysis_reference", "AI analysis reference"), meta.ai_analysis_ref || "-"],
      [msg("overview.report", "Report"), report.id || meta.report_id || "-"],
      [msg("overview.job", "Job"), report.job_id || "-"],
      [msg("overview.target", "Target"), scopeData ? scopeLabel(allScope())
        : meta.target || (report.seed_urls && report.seed_urls[0]) || "-"],
      [msg("overview.created", "Created"), fmt.date(report.created_at)],
      [msg("overview.completed", "Completed"), fmt.date(report.completed_at)],
      [msg("overview.seeds", "Seeds"), (report.seed_urls || []).join(", ") || "-"],
      [msg("overview.duration", "Duration"), fmt.dur(report.duration_seconds)],
      [msg("overview.js_files", "JS files"), num(meta.total_js_files)],
      [msg("kpi.raw_detector_inventory", "Raw detector inventory"), num(rawOccurrences)]].forEach(function (pair) {
        var cell = el("div"); cell.appendChild(el("div", "k", pair[0]));
        cell.appendChild(el("div", "v", pair[1])); strip.appendChild(cell);
      });
    overview.appendChild(strip);
    var serverLine = BI.server.overviewLine(serverContext());
    if (serverLine) { overview.appendChild(serverLine); }
    fragment.appendChild(overview);

    var risk = el("section", "bi-section");
    risk.appendChild(el("h3", "bi-sub", msg("overview.risk_posture", "Risk posture")));
    var tiers = scoped ? scopedFacetCounts(model.facets.risk_tier ? "risk_tier" : "tier")
      : (rollups.by_tier || {});
    var kpis = el("div", "bi-kpis");
    kpis.appendChild(ui.kpi(msg("kpi.review_needed", "Review needed"),
      effectiveCandidateOccurrences, false,
      function () { openFilter({ review_state: ["needs_review"] }); }));
    kpis.appendChild(ui.kpi(msg("table.confirmed", "Static flow"),
      confirmedOccurrences, false,
      function () { openFilter({ review_state: ["confirmed_signal"] }); }));
    if (scoped) {
      kpis.appendChild(ui.kpi(msg("targets.kpi.endpoints", "Unique endpoints"),
        scopeRow.endpoints_unique || 0));
      kpis.appendChild(ui.kpi(msg("kpi.secret_value_groups", "Secret value groups"),
        scopeRow.secrets_groups || 0));
    } else if (typeof occurrences.unique_public_values === "number") {
      kpis.appendChild(ui.kpi(msg("kpi.unique_public_values", "Unique public values"),
        occurrences.unique_public_values));
    }
    if (!scoped && typeof occurrences.secret_value_groups === "number") {
      kpis.appendChild(ui.kpi(msg("kpi.secret_value_groups", "Secret value groups"),
        occurrences.secret_value_groups));
    }
    ["P0", "P1", "P2"].forEach(function (tier, i) {
      var severity = i === 0 ? "critical" : i === 1 ? "high" : "medium";
      kpis.appendChild(ui.kpi(msg("overview.severity_tier", "{severity} ({tier})", {
        severity: msg("severity." + severity,
          severity.charAt(0).toUpperCase() + severity.slice(1)), tier: tier,
      }),
        tiers[tier] || 0, i === 0, function () {
          var key = model.facets.risk_tier ? "risk_tier" : "tier", value = {}; value[key] = [tier]; openFilter(value);
        }));
    });
    kpis.appendChild(ui.kpi(msg("kpi.demoted_not_dropped", "Demoted, not dropped"), demotedOccurrences, false,
      function () { openFilter({ status: ["demoted"] }); }));
    risk.appendChild(kpis);

    var cols = el("div", "bi-cols"); cols.style.marginTop = "16px";
    var severityBox = el("div");
    severityBox.appendChild(el("div", "bi-section-title", msg("overview.severity", "Severity")));
    var severitySplit = scoped ? scopedSeveritySplit() : (rollups.severity_split || []);
    var severityRows = severitySplit.map(function (row) {
      var focused = typeof row.primary === "number" ? row.primary : row.first_party;
      return [ui.sevLabel(row.sev), num(focused), num(row.demoted), num(row.total)];
    });
    severityBox.appendChild(ui.table([
      msg("table.severity", "Severity"), msg("table.focused", "Focused"),
      msg("table.demoted", "Demoted"), msg("table.total", "Total")], severityRows,
    msg("empty.no_findings", "No findings."), {
      label: msg("aria.findings_by_severity", "Findings by severity"),
      onRowClick: function (_, i) { openFilter({ severity: [severitySplit[i].sev] }); },
    }));
    cols.appendChild(severityBox);
    var charts = el("div");
    charts.appendChild(el("div", "bi-section-title", msg("overview.by_category", "By category")));
    var byCategory = scoped ? (scopeRow.findings_by_category || {}) : (rollups.by_category || {});
    var categoryRows = Object.keys(byCategory).filter(function (key) { return byCategory[key] > 0; })
      .sort(function (a, b) { return byCategory[b] - byCategory[a]; })
      .map(function (key) { return { label: key, value: byCategory[key] }; });
    charts.appendChild(categoryRows.length ? BI.charts.bar(categoryRows, function (row) {
      openFilter({ category: [row.label] });
    }) : el("div", "bi-empty", msg("empty.no_findings", "No findings.")));
    charts.appendChild(el("div", "bi-section-title", msg("overview.by_risk_tier", "By risk tier")));
    var tierRows = ["P0", "P1", "P2", "P3"].filter(function (tier) { return tiers[tier] > 0; })
      .map(function (tier) { return { label: tier, value: tiers[tier] }; });
    charts.appendChild(tierRows.length ? BI.charts.bar(tierRows, function (row) {
      var key = model.facets.risk_tier ? "risk_tier" : "tier", value = {}; value[key] = [row.label]; openFilter(value);
    }) : el("div", "bi-empty", msg("empty.no_tiered_findings", "No tiered findings.")));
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
      empty || msg("empty.no_entries", "No entries."), {
        label: title,
        rowLabel: function (_, i) {
          return BI.i18n.value(msg("aria.open_table_entry", "Open {title} entry {index}", {
            title: title, index: i + 1,
          }));
        },
        onRowClick: function (_, i) {
          if (onOpen) { onOpen(records[i], i); } else { openRecord(records[i]); }
        },
      }));
    return block;
  }

  function renderFuzzing() {
    var fuzzing = model.fuzzing || {};
    var aliases = [
      { key: "endpoints", label: msg("export.endpoints", "Endpoints") },
      { key: "paths", label: msg("export.paths", "Paths") },
      { key: fuzzing.params ? "params" : "parameters",
        label: msg("export.parameters", "Parameters") },
      { key: "domains", label: msg("export.domains", "Domains") },
      { key: fuzzing.dirs ? "dirs" : "directories",
        label: msg("export.directories", "Directories") },
    ];
    var block = el("div", "bi-data-block bi-print-hide");
    block.appendChild(el("h3", "bi-sub", msg("export.heading", "Wordlists & fuzz exports")));
    var list = el("div", "bi-export-list");
    aliases.forEach(function (item) {
      var values = Array.isArray(fuzzing[item.key]) ? fuzzing[item.key] : [];
      var button = el("button", "bi-btn", msg("export.button", "{label} ({count})", {
        label: item.label,
      }, values.length));
      button.type = "button"; button.disabled = !values.length;
      bindAttr(button, "aria-label", msg("aria.download_wordlist", "Download {label} wordlist", {
        label: item.label,
      }));
      button.addEventListener("click", function () { downloadLines(item.key, values); });
      list.appendChild(button);
    });
    block.appendChild(list); return block;
  }

  function renderAttackExtras() {
    var box = el("div"), catalogs = model.catalogs || {}, realtime = catalogs.realtime || {};
    box.appendChild(el("h3", "bi-sub", msg("attack.api_map", "Reconstructed API map")));
    box.appendChild(BI.flow.apiTree(scopedApiMap(model.api_map), function (route) {
      var index = findingIndexForRoute(route); if (index >= 0) { openFinding(index); }
    }));
    box.appendChild(BI.request.endpointTable(report, model));
    var baseUrls = BI.request.baseUrlTable(model);
    if (baseUrls) { box.appendChild(baseUrls); }
    box.appendChild(recordTable(msg("attack.routes_frameworks", "Routes & frameworks"),
      scopedRecords(catalogs.routes), [
        { label: msg("table.path", "Path"), value: function (r) { return r.path || r.raw_path || "-"; } },
        { label: msg("table.framework", "Framework"), value: function (r) { return r.framework || "-"; } },
        { label: msg("table.component", "Component"), value: function (r) { return r.component || r.chunk || "-"; } },
        { label: msg("table.kind", "Kind"), value: function (r) { return r.kind || "route"; } },
      ], msg("empty.no_routes", "No framework routes identified.")));
    box.appendChild(recordTable(msg("attack.graphql", "GraphQL operations"),
      scopedRecords(realtime.graphql), [
        { label: msg("table.operation", "Operation"), value: function (r) { return r.operation_name || "anonymous"; } },
        { label: msg("table.type", "Type"), value: function (r) { return r.operation_type || "-"; } },
        { label: msg("table.fields", "Fields"), value: function (r) { return (r.fields || []).join(", ") || "-"; } },
        { label: msg("table.source", "Source"), value: function (r) { return r.source || "-"; } },
      ], msg("empty.no_graphql", "No GraphQL operations identified.")));
    var websocket = scopedRecords((realtime.websocket_endpoints || []).concat(realtime.websocket_messages || []));
    box.appendChild(recordTable(msg("attack.websocket", "WebSocket endpoints & messages"), websocket, [
      { label: msg("table.endpoint_key", "Endpoint / key"), value: function (r) { return r.url || r.message_key || "-"; } },
      { label: msg("table.transport", "Transport"), value: function (r) { return r.transport || "websocket"; } },
      { label: msg("table.protocol", "Protocol"), value: function (r) { return r.protocol || "-"; } },
      { label: msg("table.receiver", "Receiver"), value: function (r) { return r.receiver || r.method || "-"; } },
    ], msg("empty.no_websocket", "No WebSocket endpoints or messages identified.")));
    var reconciliation = model.static_runtime || {};
    var observation = reconciliation.observation || {};
    if (observation.state && observation.state !== "collected") {
      var observationText = {
        not_collected: msg("runtime.observation_not_collected",
          "Runtime observation was not collected for this scan."),
        partial: msg("runtime.observation_partial",
          "Runtime observation is partial; reconciliation may omit observed activity."),
        unavailable: msg("runtime.observation_unavailable",
          "Runtime observation status is unavailable.")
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
      scopedRuntimeItems(reconciliation, status).forEach(function (item) {
        var copy = Object.assign({ reconciliation_status: status }, item); combined.push(copy);
      });
    });
    box.appendChild(recordTable(msg("attack.static_runtime", "Static / runtime reconciliation"), combined, [
      { label: msg("table.identity", "Identity"), value: function (r) { return r.identity || "-"; } },
      { label: msg("table.method", "Method"), value: function (r) { return r.method || "-"; } },
      { label: msg("table.path", "Path"), value: function (r) { return r.path || "-"; } },
      { label: msg("table.status", "Status"), value: function (r) { return r.reconciliation_status.replace(/_/g, " "); } },
    ], msg("empty.no_reconciliation", "No static/runtime reconciliation entries.")));
    var access = catalogs.access_control || {}, accessRows = [];
    ["gated", "dormant", "runtime"].forEach(function (status) {
      scopedRecords(access[status]).forEach(function (item) {
        accessRows.push(Object.assign({ access_status: status }, item));
      });
    });
    box.appendChild(recordTable(msg("attack.access_control", "Access-control & dormant surfaces"), accessRows, [
      { label: msg("table.status", "Status"), value: function (r) { return r.access_status; } },
      { label: msg("table.kind", "Kind"), value: function (r) { return r.kind || "-"; } },
      { label: msg("table.guard", "Guard"), value: function (r) { return r.guard_kind || r.guard_expr || "-"; } },
      { label: msg("table.reason", "Reason"), value: function (r) { return r.dormancy_reason || "-"; } },
    ], msg("empty.no_access_control", "No access-control or dormant surfaces identified.")));
    box.appendChild(recordTable(msg("attack.debug_surfaces", "Debug surfaces"), scopedRecords(catalogs.debug), [
      { label: msg("table.type", "Type"), value: function (r) { return r.value_type || "-"; } },
      { label: msg("table.title", "Title"), value: function (r) { return r.title || "-"; } },
      { label: msg("table.value", "Value"), value: function (r) { return r.value || "-"; } },
      { label: msg("table.location", "Location"), value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], msg("empty.no_debug", "No debug surfaces identified.")));
    box.appendChild(renderFuzzing());
    return box;
  }

  function renderSecretExtras() {
    var data = model.secrets || {}, groups = data.provider_groups || {}, providerRows = [];
    Object.keys(groups).sort().forEach(function (group) {
      scopedRecords(groups[group]).forEach(function (item) {
        var copy = Object.assign({ provider_group: group }, item); providerRows.push(copy);
      });
    });
    var box = el("div");
    box.appendChild(recordTable(msg("secrets.provider_groups", "Provider groups"), providerRows, [
      { label: msg("table.provider", "Provider"), value: function (r) { return r.provider_group.replace(/_/g, " "); } },
      { label: msg("table.type", "Type"), value: function (r) { return r.value_type || "-"; } },
      { label: msg("table.severity", "Severity"), value: function (r) { return r.severity || "-"; } },
      { label: msg("table.masked_value", "Value"), value: function (r) { return r.extracted_value != null ? r.extracted_value : (r.masked_value || "-"); } },
      { label: msg("table.location", "Location"), value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], msg("empty.no_provider_credentials", "No provider-specific credentials identified.")));
    box.appendChild(recordTable(msg("secrets.generic_contextual", "Generic & contextual"), scopedRecords(data.generic), [
      { label: msg("table.type", "Type"), value: function (r) { return r.value_type || "-"; } },
      { label: msg("table.severity", "Severity"), value: function (r) { return r.severity || "-"; } },
      { label: msg("table.masked_value", "Value"), value: function (r) { return r.extracted_value != null ? r.extracted_value : (r.masked_value || "-"); } },
      { label: msg("table.location", "Location"), value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], msg("empty.no_generic_credentials", "No generic or contextual credentials identified.")));
    var entropy = scopedRecords(data.entropy);
    box.appendChild(recordTable(msg("secrets.entropy_candidates", "Entropy candidates"), entropy, [
      { label: msg("table.type", "Type"), value: function (r) { return r.value_type || "-"; } },
      { label: msg("table.entropy", "Entropy"), value: function (r) { return r.entropy != null ? String(r.entropy) : "-"; } },
      { label: msg("table.confidence", "Confidence"), value: function (r) { return r.confidence || "-"; } },
      { label: msg("table.location", "Location"), value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], msg("empty.no_entropy_candidates", "No entropy-only candidates identified.")));
    return box;
  }

  function renderInfraExtras() {
    var infra = model.infrastructure || {}, records = [];
    ["internal", "private", "cloud_metadata", "buckets", "config"].forEach(function (bucket) {
      scopedRecords(infra[bucket]).forEach(function (item) {
        var copy = Object.assign({ infra_bucket: bucket }, item); records.push(copy);
      });
    });
    return recordTable(msg("infrastructure.inventory", "Structured infrastructure inventory"), records, [
      { label: msg("table.class", "Class"), value: function (r) { return r.infra_bucket.replace(/_/g, " "); } },
      { label: msg("table.type", "Type"), value: function (r) { return r.value_type || "-"; } },
      { label: msg("table.value", "Value"), value: function (r) { return r.value || "-"; } },
      { label: msg("table.location", "Location"), value: function (r) { return (r.file || "-") + (r.line ? ":" + r.line : ""); } },
    ], msg("empty.no_infrastructure", "No structured infrastructure entries identified."));
  }

  function renderClientExtras() {
    var box = el("div");
    box.appendChild(el("h3", "bi-sub", msg("flow.heading", "Source -> sink taint flows")));
    var chains = (model.chains || []).filter(function (chain) {
      if (!scopeActive()) { return true; }
      var index = findingIndexForChain(chain);
      return index >= 0 && inScope(index);
    });
    box.appendChild(BI.flow.diagram(chains, function (chain) {
      var index = findingIndexForChain(chain); if (index >= 0) { openFinding(index); }
    }));
    return box;
  }

  function renderAssetSearchMatches(section) {
    if (!state.query) { return; }
    var indexes = report.assets.map(function (_, i) { return i; }).filter(function (i) {
      return assetInScope(i) && matchesQuery("asset", i)
        && (!state.firstPartyOnly || report.assets[i].is_first_party !== false);
    });
    if (!indexes.length) { return; }
    section.appendChild(recordTable(msg("assets.matching", "Matching assets"), indexes.map(function (i) {
      return { asset_index: i, url: report.assets[i].url, source: report.assets[i].source,
        load_context: report.assets[i].load_context, size: report.assets[i].size };
    }), [
      { label: msg("table.file", "File"), value: function (r) { return r.url || "-"; } },
      { label: msg("table.source", "Source"), value: function (r) { return r.source || "-"; } },
      { label: msg("table.context", "Context"), value: function (r) { return r.load_context || "-"; } },
      { label: msg("table.size", "Size"), value: function (r) { return fmt.bytes(r.size); } },
    ], "", function (record) { BI.drawer.openAsset(report.assets[record.asset_index]); }));
  }

  function renderFindingsView(options) {
    options = options || {};
    var findings = report.findings || [], facetMap = model.facets || {}, fragments = model.fragments || {};
    var allIndexes = findings.map(function (_, i) { return i; });
    // scopedBase: the category base narrowed to the findings of the targets in scope.
    var rawBase = allIndexes.filter(function (i) {
      return (!options.categories || options.categories.indexOf(findings[i].category) >= 0) && inScope(i);
    });
    var baseIndexes = rawBase.filter(function (i) { return focusAllows(findings[i]); });
    var baseSet = new Set(baseIndexes);
    var fragment = document.createDocumentFragment(), section = el("section", "bi-section bi-findings-section");
    var viewTitle = options.title || msg("nav.findings", "Findings");
    section.appendChild(el("h2", "bi-section-title", viewTitle));
    if (options.extras) { section.appendChild(options.extras()); }
    if (!options.categories) { renderAssetSearchMatches(section); }

    var toolbar = el("div", "bi-toolbar");
    var countLabel = el("span", "bi-result-count");
    countLabel.setAttribute("role", "status"); countLabel.setAttribute("aria-live", "polite");
    countLabel.setAttribute("aria-atomic", "true"); countLabel.setAttribute("data-testid", "result-count");
    toolbar.appendChild(countLabel);
    if (state.query) {
      var clear = el("button", "bi-btn bi-print-hide", msg("action.clear_search", "Clear search"));
      clear.type = "button";
      clear.addEventListener("click", function () {
        state.query = ""; topControls.search.value = ""; renderSection();
      });
      toolbar.appendChild(clear);
    }
    section.appendChild(toolbar);

    var demotedCount = rawBase.filter(function (i) { return noiseOf(findings[i]); }).length;
    section.appendChild(el("p", "bi-note bi-noise-note", msg("findings.assessment_note",
      "Assessment note: not all listed findings are confirmed vulnerabilities. Demoted, not dropped: "
      + "{demoted} of {total} findings are lower-confidence third-party or likely false-positive evidence. "
      + "They remain in the report; turn off First-party focus to review them.",
    { demoted: demotedCount, total: rawBase.length })));

    function defaultSort(a, b) {
      var na = noiseOf(findings[a]) ? 1 : 0, nb = noiseOf(findings[b]) ? 1 : 0;
      if (na !== nb) { return na - nb; }
      var sa = SEV_ORDER[effectiveSeverity(findings[a])];
      var sb = SEV_ORDER[effectiveSeverity(findings[b])];
      return sa !== sb ? sa - sb
        : effectiveRiskScore(findings[b]) - effectiveRiskScore(findings[a]);
    }
    function textNode(cls, value) {
      var node = el("span", cls, value == null ? "" : value);
      if (BI.i18n && BI.i18n.isMessage && BI.i18n.isMessage(value)) {
        BI.i18n.bindAttrMessage(node, "title", value);
      } else { node.title = node.textContent; }
      return node;
    }
    var columns = [
      { label: msg("table.severity", "Severity"), width: "112px", cell: function (i) {
        return ui.sevLabel(effectiveSeverity(findings[i]));
      }, sort: function (i) { return SEV_ORDER[effectiveSeverity(findings[i])]; } },
      { label: msg("table.category", "Category"), width: "108px", cell: function (i) { return findings[i].category; },
        sort: function (i) { return findings[i].category || ""; } },
      { label: msg("table.type", "Type"), width: "150px", cell: function (i) { return textNode("bi-mono bi-truncate", findingType(findings[i])); },
        sort: function (i) { return findings[i].value_type || ""; } },
      { label: msg("table.finding", "Finding"), width: "minmax(220px, 2fr)", cell: function (i) {
        return textNode("bi-truncate", findingTitle(findings[i]) || findings[i].extracted_value || findings[i].masked_value);
      }, sort: function (i) { return (findings[i].title || "").toLowerCase(); } },
      { label: msg("table.location", "Location"), width: "minmax(190px, 1fr)", cell: function (i) {
        var evidence = findings[i].evidence || {};
        return textNode("bi-mono bi-truncate", (evidence.file_url || "") + (evidence.line ? ":" + evidence.line : ""));
      }, sort: function (i) { return (findings[i].evidence || {}).file_url || ""; } },
      { label: msg("table.party", "Party"), width: "104px", cell: function (i) {
        var fragment = fragments[String(i)] || {}, md = findings[i].metadata || {}, party = fragment.party;
        if (!party && typeof md.is_first_party === "boolean") {
          party = md.is_first_party ? "first-party" : "third-party";
        } else if (!party && md.third_party_file) { party = "third-party"; }
        if (!party) { party = "unknown"; }
        if (party === "unknown") { return msg("party.unknown", "Unknown"); }
        if (party === "first-party" || party === "third-party") {
          return ui.partyTag(party === "first-party");
        }
        return msg("party.unknown", "Unknown");
      }, sort: function (i) {
        var party = (fragments[String(i)] || {}).party, md = findings[i].metadata || {};
        if (!party && typeof md.is_first_party === "boolean") {
          party = md.is_first_party ? "first-party" : "third-party";
        } else if (!party && md.third_party_file) { party = "third-party"; }
        if (!party) { party = "unknown"; }
        if (party === "first-party") { return 0; }
        if (party === "third-party") { return 1; }
        if (party === "unknown") { return 2; }
        return 2;
      } },
      { label: msg("table.confirmed", "Static flow"), width: "92px", cell: function (i) {
        return (findings[i].metadata || {}).confirmed ? ui.tag("yes", "bi-ok") : "-";
      }, sort: function (i) { return (findings[i].metadata || {}).confirmed ? 0 : 1; } },
    ];
    // Which targets a finding belongs to, while more than one target is in view.
    var targetColumn = !!scopeData && state.scope.kind !== "target";
    if (targetColumn) {
      columns.push({ label: msg("field.targets", "Targets"), width: "160px", cell: function (i) {
        return targetChips(knownTargets(findings[i].target_ids));
      }, sort: function (i) {
        var ids = knownTargets(findings[i].target_ids);
        return ids.length ? BI.i18n.value(targetLabel(ids[0])).toLowerCase() : "￿";
      } });
    }
    var vt = BI.vtable.create({
      columns: columns, rowHeight: 42, height: 580, minWidth: targetColumn ? "1136px" : "976px",
      printAll: state.printing,
      label: viewTitle, empty: state.query
        ? msg("empty.no_search_filter_findings", "No findings match the current search and filters.")
        : msg("empty.no_filter_findings", "No findings match the current filters."),
      rowLabel: function (i) {
        return BI.i18n.value(msg("aria.open_finding", "Open finding {finding}",
          { finding: findingTitle(findings[i]) || i + 1 }));
      },
      onRowClick: function (i) { BI.drawer.open(findings[i], fragments[String(i)]); },
    });
    vt.element._biDestroy = vt.destroy;
    if (targetColumn) { vt.element.classList.add("bi-findings-targets"); }

    var facetRows = baseIndexes.slice();
    function recompute() {
      var rows = facetRows.filter(function (i) { return matchesQuery("finding", i); });
      rows.sort(defaultSort); vt.setRows(rows);
      bindMessage(countLabel, state.firstPartyOnly && !state.printing
        ? msg("findings.result_count_focused", "Showing {shown} of {total} (First-party focus)",
          { shown: rows.length, total: rawBase.length })
        : msg("findings.result_count", "Showing {shown} of {total}",
          { shown: rows.length, total: rawBase.length }));
    }
    var dimensionCandidates = [
      ["severity", msg("filter.effective_severity", "Effective severity")],
      ["category", msg("filter.category", "Category")],
      [facetMap.risk_tier ? "risk_tier" : "tier", msg("filter.risk_tier", "Risk tier")],
      [facetMap.first_party ? "first_party" : "party", msg("filter.party", "Party")],
      [facetMap.review_state ? "review_state" : (facetMap.confirmed ? "confirmed" : "status"),
        msg("filter.review_state", "Review state")],
      ["confidence", msg("filter.confidence", "Confidence")],
      ["value_type", msg("filter.type", "Type")],
      ["static_runtime", msg("filter.static_runtime", "Static / runtime")],
      ["sensitive_hidden", msg("filter.sensitivity", "Sensitivity")],
      ["tag", msg("filter.tags", "Tags")],
    ];
    var dimensions = dimensionCandidates.filter(function (pair) { return !!facetMap[pair[0]]; })
      .map(function (pair) { return { key: pair[0], label: pair[1] }; });
    if (scopeData && state.scope.kind !== "target") {
      dimensions.unshift({ key: "target", label: msg("field.targets", "Targets"), valueLabel: targetLabel });
    }
    var engine = BI.facets.engine(findings.length, facetMap, baseIndexes);
    var initial = state.pendingFacets || {};
    state.pendingFacets = null;
    if (Object.keys(initial).length) { facetRows = engine.apply(initial); }
    var facetBar = BI.facets.bar(dimensions, facetMap, engine, function (indexes) {
      facetRows = indexes; recompute();
    }, baseSet, { initial: initial,
      label: msg("aria.finding_filters", "{title} filters", { title: viewTitle }) });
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
      var localFocus = handle.element.querySelector('[data-testid="graph-first-party-toggle"]');
      if (localFocus) {
        localFocus.addEventListener("click", function () {
          state.firstPartyOnly = localFocus.getAttribute("aria-pressed") === "true";
          updateTopControls();
        });
      }
    }
    createGraph(container);
  }

  // Graph nodes in scope, and only the edges whose two ends are both in scope.
  function scopedGraph(graph, nodeInScope) {
    if (!scopeActive()) { return graph; }
    var nodes = (graph.nodes || []).filter(nodeInScope);
    var kept = new Set(nodes.map(function (node) { return node.index; }));
    return Object.assign({}, graph, { nodes: nodes, edges: (graph.edges || []).filter(function (edge) {
      return kept.has(edge.source) && kept.has(edge.target);
    }) });
  }

  function scopedClusters(clusters) {
    if (!scopeActive()) { return clusters; }
    return clusters.map(function (cluster) {
      var indexes = (cluster.finding_indexes || []).filter(inScope);
      return Object.assign({}, cluster, { finding_indexes: indexes, size: indexes.length });
    }).filter(function (cluster) { return cluster.finding_indexes.length > 0; });
  }

  function renderCorrelation() {
    var graph = scopedGraph(model.graph || { nodes: [], edges: [], clusters: [] }, function (node) {
      return inScope(node.index);
    });
    var fileGraph = scopedGraph(model.file_graph || { nodes: [], edges: [] }, function (node) {
      return (node.finding_indexes || []).some(inScope)
        || (node.asset_indexes || []).some(assetInScope);
    });
    var section = el("section", "bi-section");
    section.appendChild(el("h2", "bi-section-title", msg("graph.heading", "Correlation & Graph")));
    var tabs = el("div", "bi-graph-tabs"); tabs.setAttribute("role", "tablist");
    bindAttr(tabs, "aria-label", msg("aria.graph_view", "Graph view"));
    var panel = el("div", "bi-graph-panel"); panel.id = "bi-graph-panel";
    panel.setAttribute("role", "tabpanel"); panel.setAttribute("tabindex", "0");
    panel.setAttribute("data-testid", "graph-panel");
    var mode = "correlation";
    var modes = [
      { id: "correlation", label: msg("graph.tab_correlation", "Correlation network"), data: graph,
        empty: msg("empty.no_correlations", "No correlations between findings were produced."),
        onNodeClick: function (index) { openFinding(index); } },
      { id: "files", label: msg("graph.tab_file_dependencies", "File dependencies"), data: fileGraph,
        empty: msg("empty.no_file_dependencies", "No cross-file dependencies were derived."),
        legend: [{ label: msg("graph.legend_file", "file"), color: "#73737d" }],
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
    var clusters = scopedClusters(graph.clusters || []).slice().sort(function (a, b) {
      return (b.size || 0) - (a.size || 0);
    });
    section.appendChild(el("h3", "bi-sub", msg("graph.clusters", "Clusters")));
    section.appendChild(ui.table([msg("table.cluster", "Cluster"), msg("table.findings", "Findings")],
      clusters.map(function (cluster) {
      return [cluster.name || cluster.id, num(cluster.size || (cluster.finding_indexes || []).length)];
    }), msg("empty.no_endpoint_clusters", "No endpoint clusters formed."), {
      label: msg("aria.finding_clusters", "Finding clusters"),
      onRowClick: function (_, i) {
        var indexes = clusters[i].finding_indexes || [];
        if (indexes.length) { openFinding(indexes[0]); }
        else { BI.drawer.openInfo(clusters[i].name || "Cluster", clusters[i]); }
      },
    }));
    return section;
  }

  // Records of one projected kind that belong to the scope (the run-wide count when unscoped).
  function scopedKindCount(kind) {
    if (!scopeActive()) { return kind.count; }
    var masks = scopeMasks();
    if (kind.kind === "findings") {
      return report.findings.filter(function (_, index) { return masks.mask[index] === 1; }).length;
    }
    if (kind.kind === "assets") {
      return report.assets.filter(function (_, index) { return masks.assetMask[index] === 1; }).length;
    }
    if (kind.kind === "correlations") { return report.correlations.filter(correlationInScope).length; }
    if (kind.kind === "clusters") { return scopedClusters((model.graph || {}).clusters || []).length; }
    return kind.count;
  }

  function renderAccess() {
    var access = model.access_scope || { available: false, kinds: [], transforms: [], withheld_classes: [] };
    var fragment = document.createDocumentFragment(), section = el("section", "bi-section");
    section.appendChild(el("h2", "bi-section-title", msg("access.heading", "Access-Scoped Views")));
    if (!access.available || !access.kinds || !access.kinds.length) {
      section.appendChild(el("div", "bi-empty",
        msg("empty.projection_unavailable", "Projection boundary unavailable.")));
      fragment.appendChild(section); return fragment;
    }
    var kpis = el("div", "bi-kpis");
    access.kinds.forEach(function (kind) { kpis.appendChild(ui.kpi(kind.kind, scopedKindCount(kind))); });
    section.appendChild(kpis);
    var grid = el("div", "bi-cols"); grid.style.marginTop = "16px";
    function tagList(fields, cls) {
      var list = el("div", "bi-taglist");
      (fields || []).forEach(function (field) {
        var text = typeof field === "string" ? field : field.field + " -> " + field.exposed_as;
        list.appendChild(ui.tag(text, cls + " bi-mono"));
      });
      if (!list.childNodes.length) {
        list.appendChild(el("span", "bi-empty-inline", msg("access.none", "none")));
      }
      return list;
    }
    access.kinds.forEach(function (kind) {
      var card = el("div", "bi-access-card"), head = el("div", "bi-access-head");
      head.appendChild(el("span", "bi-access-kind", kind.kind));
      head.appendChild(el("span", "bi-num", num(scopedKindCount(kind))));
      card.appendChild(head);
      card.appendChild(el("div", "bi-access-legend bi-access-ok", msg("access.exposed", "Exposed")));
      card.appendChild(tagList(kind.public_fields, "bi-ok"));
      card.appendChild(el("div", "bi-access-legend bi-access-warn",
        msg("access.transformed", "Transformed")));
      card.appendChild(tagList(kind.transformed_fields, "bi-warn"));
      card.appendChild(el("div", "bi-access-legend bi-access-no", msg("access.withheld", "Withheld")));
      card.appendChild(tagList(kind.withheld_fields, "bi-fail"));
      (kind.nested || []).forEach(function (nested) {
        card.appendChild(el("div", "bi-access-subhead", nested.field));
        card.appendChild(el("div", "bi-access-legend bi-access-ok", msg("access.exposed", "Exposed")));
        card.appendChild(tagList(nested.public_fields, "bi-ok"));
        card.appendChild(el("div", "bi-access-legend bi-access-warn",
          msg("access.transformed", "Transformed")));
        card.appendChild(tagList(nested.transformed_fields, "bi-warn"));
        card.appendChild(el("div", "bi-access-legend bi-access-no", msg("access.withheld", "Withheld")));
        card.appendChild(tagList(nested.withheld_fields, "bi-fail"));
      });
      grid.appendChild(card);
    });
    section.appendChild(grid); fragment.appendChild(section);
    var rules = el("section", "bi-section");
    rules.appendChild(el("h3", "bi-sub", msg("access.projection_transforms", "Projection transforms")));
    var transforms = el("ul", "bi-list");
    (access.transforms || []).forEach(function (item) { transforms.appendChild(el("li", null, item)); });
    if (!transforms.childNodes.length) {
      transforms.appendChild(el("li", null, msg("access.none", "none")));
    }
    rules.appendChild(transforms);
    rules.appendChild(el("h3", "bi-sub", msg("access.withheld_classes", "Withheld classes")));
    var withheld = el("ul", "bi-list");
    (access.withheld_classes || []).forEach(function (item) { withheld.appendChild(el("li", null, item)); });
    if (!withheld.childNodes.length) {
      withheld.appendChild(el("li", null, msg("access.none", "none")));
    }
    rules.appendChild(withheld); fragment.appendChild(rules); return fragment;
  }

  function destroyMain() {
    Array.prototype.forEach.call(main.querySelectorAll(".bi-vt-wrap"), function (table) {
      if (table._biDestroy) { table._biDestroy(); }
    });
    if (BI.graph && BI.graph.stopAll) { BI.graph.stopAll(); }
  }

  function sectionContent() {
    if (state.active === "targets" && scopeData) { return renderTargetsPage(); }
    if (state.active === "overview") { return renderOverview(); }
    if (state.active === "findings") {
      return renderFindingsView({ title: msg("nav.findings", "Findings") });
    }
    if (state.active === "attack") {
      return renderFindingsView({ title: msg("nav.attack_surface", "Attack Surface"),
        categories: ["endpoint", "debug"], extras: renderAttackExtras });
    }
    if (state.active === "secrets") {
      return renderFindingsView({ title: msg("section.secrets_credentials", "Secrets & Credentials"),
        categories: ["secret"], extras: renderSecretExtras });
    }
    if (state.active === "infra") {
      return renderFindingsView({ title: msg("section.infrastructure_egress", "Infrastructure & Data Egress"),
        categories: ["domain", "flag", "config"], extras: renderInfraExtras });
    }
    if (state.active === "client") {
      return renderFindingsView({ title: msg("section.client_vulnerabilities", "Client-Side Vulnerabilities"),
        categories: ["sink", "upload"], extras: renderClientExtras });
    }
    if (state.active === "correlation") { return renderCorrelation(); }
    if (state.active === "server") { return BI.server.render(serverContext()); }
    return renderAccess();
  }

  function renderSection() {
    if (!main) { return; }
    if (BI.drawer && BI.drawer.close) { BI.drawer.close(); }
    destroyMain(); main.innerHTML = ""; main.appendChild(sectionContent());
    updateRail(); updateTopControls(); writeHash();
  }

  // A link edited in place (or opened with another hash) moves the dashboard to that scope/view.
  function onHashChange() {
    var next = stateFromHash(), view = next.view || state.active;
    if (next.scope.kind === state.scope.kind && next.scope.id === state.scope.id && view === state.active) {
      return;
    }
    setScope(next.scope, view);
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
    if (BI.i18n && BI.i18n.init) { BI.i18n.init(model.i18n, report.id); }
    buildSearchLookup();
    scopeData = buildScopeData();
    var dark = !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    state = { active: "overview", query: "", firstPartyOnly: true, railOpen: true,
      compact: false, dark: dark, printing: false, pendingFacets: null,
      scope: allScope(), collapsedGroups: new Set(),
      server: { category: "", product: "", level: "", conflicts: false, sort: null } };
    if (!scopeData && readHash().view === "server") { state.active = "server"; }
    if (scopeData) {
      // Two or more targets open on the Targets page unless the link names a scope or view.
      var linked = stateFromHash();
      state.scope = linked.scope;
      state.active = linked.view || "targets";
      window.addEventListener("hashchange", onHashChange);
    }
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
