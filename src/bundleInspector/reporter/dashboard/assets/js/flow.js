/* BundleInspector dashboard - API routes and source-to-sink flow rendering. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var FL = BI.flow = BI.flow || {};
  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }

  var SOURCE_LABEL = {
    filereader: "Uploaded file (FileReader)", ajax_response: "Server response (AJAX/fetch)",
    server_response: "Server response", dom_input: "DOM input field", location: "URL / location",
    url: "URL / location", postmessage: "postMessage data", storage: "localStorage / cookie",
  };
  function srcLabel(kind) {
    var fallback = SOURCE_LABEL[kind] || (kind ? String(kind).replace(/_/g, " ") : "source");
    return BI.i18n ? BI.i18n.enumMessage("flow.source", kind, fallback) : fallback;
  }

  function routeList(routes, onSelect, prefix) {
    var list = el("ul", "bi-tree-list");
    prefix = prefix || "";
    Object.keys(routes || {}).sort().forEach(function (segment) {
      var route = routes[segment] || {};
      var path = prefix + "/" + segment;
      var item = el("li", "bi-tree-node");
      var actionable = Boolean(onSelect && Array.isArray(route.finding_indexes)
        && route.finding_indexes.length);
      var row = el(actionable ? "button" : "div",
        "bi-tree-row" + (actionable ? " bi-tree-action" : ""));
      if (actionable) {
        row.type = "button";
        bindAttr(row, "aria-label", msg("aria.open_endpoint", "Open endpoint {path}", { path: path }));
        row.addEventListener("click", function () { onSelect({ path: path, route: route }); });
      }
      row.appendChild(el("span", "bi-tree-seg", segment));
      (route.methods || []).forEach(function (method) {
        row.appendChild(el("span", "bi-method bi-m-" + String(method).toLowerCase(), method));
      });
      if (route.parameters && route.parameters.length) {
        row.appendChild(el("span", "bi-tree-params", msg("count.parameters",
          "{count} parameters", null, route.parameters.length)));
      }
      item.appendChild(row);
      if (route.children && Object.keys(route.children).length) {
        item.appendChild(routeList(route.children, onSelect, path));
      }
      list.appendChild(item);
    });
    return list;
  }

  FL.apiTree = function (apiMap, onSelect) {
    var domains = Object.keys(apiMap || {}).sort();
    if (!domains.length) {
      return el("div", "bi-empty", msg("empty.api_endpoints", "No API endpoints to map."));
    }
    var wrap = el("div", "bi-apitree");
    domains.forEach(function (key) {
      var domain = apiMap[key] || {};
      var details = el("details", "bi-tree-domain");
      details.open = domains.length <= 3;
      var summary = el("summary");
      summary.appendChild(el("span", "bi-tree-dom", domain.domain || key));
      summary.appendChild(el("span", "bi-tree-cnt", msg("count.endpoints",
        "{count} endpoints", null, domain.total_endpoints || 0)));
      details.appendChild(summary);
      details.appendChild(routeList(domain.routes || {}, function (route) {
        route.domain = domain.domain || key;
        if (onSelect) { onSelect(route); }
      }, ""));
      wrap.appendChild(details);
    });
    return wrap;
  };

  var indexedAssets, assetsByVersion;

  function samePoint(left, right) {
    return left && right && left.file_url === right.file_url
      && left.line === right.line && left.column === right.column;
  }

  function matchesRecordedSink(sink, evidence, normalized) {
    if (sink.file_hash !== evidence.file_hash) { return false; }
    if (samePoint(sink, evidence)) { return true; }
    // The exported JSON may display the original source first. Its saved
    // analyzed position and its mapped position must both match this sink.
    return samePoint(sink, normalized) && samePoint(sink.original, evidence)
      && evidence.file_url === (evidence.original_file_url || sink.file_url)
      && evidence.line === evidence.original_line && evidence.column === evidence.original_column;
  }

  function recordedPosition(anchor, assets) {
    if (!anchor || anchor.coordinate_space !== "analyzed"
        || typeof anchor.file_url !== "string" || !anchor.file_url
        || typeof anchor.file_hash !== "string" || !anchor.file_hash) { return null; }
    if (indexedAssets !== assets) {
      indexedAssets = assets;
      assetsByVersion = new Map();
      assets.forEach(function (asset) {
        var key = JSON.stringify([asset.url, asset.content_hash]);
        assetsByVersion.set(key, assetsByVersion.has(key) ? null : asset);
      });
    }
    var asset = assetsByVersion.get(JSON.stringify([anchor.file_url, anchor.file_hash]));
    function validPoint(point) {
      return point && typeof point.file_url === "string" && point.file_url
        && Number.isSafeInteger(point.line) && point.line >= 1
        && Number.isSafeInteger(point.column) && point.column >= 0
        && point.column < Number.MAX_SAFE_INTEGER;
    }
    var point = anchor.original == null ? anchor : anchor.original;
    if (!asset || !validPoint(anchor) || !validPoint(point)) { return null; }
    return { asset: asset, text: point.file_url + ":" + point.line + ":" + (point.column + 1) };
  }

  // Undefined selects the legacy line-only display. Invalid explicit records have no fallback.
  FL.recordedLocations = function (finding) {
    var md = finding && finding.metadata || {};
    if (!Object.prototype.hasOwnProperty.call(md, "flow_locations")) { return undefined; }
    var anchors = md.flow_locations, evidence = finding.evidence || {};
    if (finding.value_type !== "taint_flow" || md.proof_scope !== "static_dataflow"
        || !anchors || !anchors.source || !anchors.sink || !BI.report || !Array.isArray(BI.report.assets)
        || anchors.source.line !== md.source_line || anchors.sink.line !== md.sink_line
        || !matchesRecordedSink(anchors.sink, evidence, md.normalized_evidence)) {
      return null;
    }
    var source = recordedPosition(anchors.source, BI.report.assets);
    var sink = recordedPosition(anchors.sink, BI.report.assets);
    return source && sink ? { source: source, sink: sink } : null;
  };

  function pill(kind, label, line, position) {
    var item = el("span", "bi-flow-pill bi-flow-" + kind);
    item.appendChild(el("span", "bi-flow-kind", kind));
    item.appendChild(el("span", null, label + (position ? " " + position.text : line ? " @L" + line : "")));
    return item;
  }

  FL.diagram = function (chains, onSelect) {
    chains = chains || [];
    if (!chains.length) {
      return el("div", "bi-empty", msg("empty.flows", "No source-to-sink flows detected."));
    }
    var wrap = el("div", "bi-flows");
    chains.forEach(function (chain) {
      var confirmed = chain.kind === "confirmed";
      var saved;
      if (confirmed && typeof chain.finding_index === "number" && BI.report) {
        var finding = BI.report.findings[chain.finding_index], evidence = finding && finding.evidence;
        if (!evidence || finding.value_type !== "taint_flow" || evidence.file_url !== chain.file
            || evidence.file_hash !== chain.file_hash) { return; }
        saved = FL.recordedLocations(finding);
        if (saved === null) { return; }
      }
      var card = el("div", "bi-flow-card " + (confirmed ? "confirmed" : "candidate"));
      if (onSelect) {
        card.tabIndex = 0;
        card.setAttribute("role", "button");
        bindAttr(card, "aria-label", msg("aria.open_flow",
          "Open {kind} source to sink flow", { kind: chain.kind || "candidate" }));
        card.addEventListener("click", function () { onSelect(chain); });
        card.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault(); onSelect(chain);
          }
        });
      }
      var head = el("div", "bi-flow-head");
      head.appendChild(el("span", "bi-badge " + (confirmed ? "bi-b-confirmed" : "bi-b-fp"),
        confirmed ? msg("flow.confirmed", "STATIC FLOW") : msg("flow.candidate", "CANDIDATE")));
      head.appendChild(BI.ui.sevLabel(chain.severity || "info"));
      var file = el("span", "bi-mono bi-truncate", chain.file || "");
      file.title = chain.file || "";
      head.appendChild(file);
      card.appendChild(head);
      var lane = el("div", "bi-flow");
      var source = confirmed ? srcLabel(chain.source_kind) : (chain.source_cat || "upload surface");
      lane.appendChild(pill("source", source, confirmed ? chain.source_line : chain.upload_line, saved && saved.source));
      if (chain.sink_source) {
        lane.appendChild(el("span", "bi-flow-arrow", "->"));
        lane.appendChild(pill("value", chain.sink_source, null));
      }
      lane.appendChild(el("span", "bi-flow-arrow", "->"));
      lane.appendChild(pill("sink", (chain.sink || "sink")
        + (chain.sink_attr ? " (attr '" + chain.sink_attr + "')" : ""), chain.sink_line, saved && saved.sink));
      card.appendChild(lane);
      wrap.appendChild(card);
    });
    return wrap.childElementCount ? wrap
      : el("div", "bi-empty", msg("flow.locations_unavailable", "Recorded flow locations are unavailable."));
  };
})(window.BI = window.BI || {});
