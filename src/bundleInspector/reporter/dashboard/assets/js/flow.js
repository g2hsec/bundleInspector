/* BundleInspector dashboard - API routes and source-to-sink flow rendering. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var FL = BI.flow = BI.flow || {};

  var SOURCE_LABEL = {
    filereader: "Uploaded file (FileReader)", ajax_response: "Server response (AJAX/fetch)",
    server_response: "Server response", dom_input: "DOM input field", location: "URL / location",
    url: "URL / location", postmessage: "postMessage data", storage: "localStorage / cookie",
  };
  function srcLabel(kind) {
    return SOURCE_LABEL[kind] || (kind ? String(kind).replace(/_/g, " ") : "source");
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
        row.setAttribute("aria-label", "Open endpoint " + path);
        row.addEventListener("click", function () { onSelect({ path: path, route: route }); });
      }
      row.appendChild(el("span", "bi-tree-seg", segment));
      (route.methods || []).forEach(function (method) {
        row.appendChild(el("span", "bi-method bi-m-" + String(method).toLowerCase(), method));
      });
      if (route.parameters && route.parameters.length) {
        row.appendChild(el("span", "bi-tree-params", route.parameters.length + " param"
          + (route.parameters.length > 1 ? "s" : "")));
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
    if (!domains.length) { return el("div", "bi-empty", "No API endpoints to map."); }
    var wrap = el("div", "bi-apitree");
    domains.forEach(function (key) {
      var domain = apiMap[key] || {};
      var details = el("details", "bi-tree-domain");
      details.open = domains.length <= 3;
      var summary = el("summary");
      summary.appendChild(el("span", "bi-tree-dom", domain.domain || key));
      summary.appendChild(el("span", "bi-tree-cnt", (domain.total_endpoints || 0) + " endpoints"));
      details.appendChild(summary);
      details.appendChild(routeList(domain.routes || {}, function (route) {
        route.domain = domain.domain || key;
        if (onSelect) { onSelect(route); }
      }, ""));
      wrap.appendChild(details);
    });
    return wrap;
  };

  function pill(kind, label, line) {
    var item = el("span", "bi-flow-pill bi-flow-" + kind);
    item.appendChild(el("span", "bi-flow-kind", kind));
    item.appendChild(el("span", null, label + (line ? " @L" + line : "")));
    return item;
  }

  FL.diagram = function (chains, onSelect) {
    chains = chains || [];
    if (!chains.length) { return el("div", "bi-empty", "No source-to-sink flows detected."); }
    var wrap = el("div", "bi-flows");
    chains.forEach(function (chain) {
      var confirmed = chain.kind === "confirmed";
      var card = el("div", "bi-flow-card " + (confirmed ? "confirmed" : "candidate"));
      if (onSelect) {
        card.tabIndex = 0;
        card.setAttribute("role", "button");
        card.setAttribute("aria-label", "Open " + (chain.kind || "candidate") + " source to sink flow");
        card.addEventListener("click", function () { onSelect(chain); });
        card.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault(); onSelect(chain);
          }
        });
      }
      var head = el("div", "bi-flow-head");
      head.appendChild(el("span", "bi-badge " + (confirmed ? "bi-b-confirmed" : "bi-b-fp"),
        (chain.kind || "candidate").toUpperCase()));
      head.appendChild(BI.ui.sevLabel(chain.severity || "info"));
      var file = el("span", "bi-mono bi-truncate", chain.file || "");
      file.title = chain.file || "";
      head.appendChild(file);
      card.appendChild(head);
      var lane = el("div", "bi-flow");
      var source = confirmed ? srcLabel(chain.source_kind) : (chain.source_cat || "upload surface");
      lane.appendChild(pill("source", source, confirmed ? chain.source_line : chain.upload_line));
      if (chain.sink_source) {
        lane.appendChild(el("span", "bi-flow-arrow", "->"));
        lane.appendChild(pill("value", chain.sink_source, null));
      }
      lane.appendChild(el("span", "bi-flow-arrow", "->"));
      lane.appendChild(pill("sink", (chain.sink || "sink")
        + (chain.sink_attr ? " (attr '" + chain.sink_attr + "')" : ""), chain.sink_line));
      card.appendChild(lane);
      wrap.appendChild(card);
    });
    return wrap;
  };
})(window.BI = window.BI || {});
