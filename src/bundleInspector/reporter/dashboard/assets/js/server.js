/* BundleInspector dashboard - server information panel (BI.server). Values a server sent are text only. */
(function (BI) {
  "use strict";
  var el = BI.fmt.el, ui = BI.ui;
  var S = BI.server = BI.server || {};
  var PATH_LAYERS = ["edge", "front", "origin", "app"];
  var OTHER_LAYERS = ["client", "service", "unknown"];
  var LEVELS = ["confirmed", "high", "medium", "low"];
  var CONFLICTS = ["declared_contradicted", "version_contradicted", "conflicting_evidence", "inconsistent_responses"];
  var LANES = ["static", "manifest", "download", "sourcemap", "headless", "script"];
  var EVIDENCE_SHOWN = 5, PRODUCTS_PER_CELL = 2, SERVICES_SHOWN = 10;
  var DEFAULT_PORT = { http: 80, https: 443 };

  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }
  function list(value) { return Array.isArray(value) ? value : []; }
  // Labels of closed-set values only. The fallback is a literal of this file or a closed-set value.
  function code(namespace, value) { return msg("server." + namespace + "." + value, value); }
  function button(cls, label, onClick, testid) {
    var node = el("button", cls, label);
    node.type = "button";
    if (testid) { node.setAttribute("data-testid", testid); }
    node.addEventListener("click", onClick);
    return node;
  }
  function joined(cls, parts, separator) {
    var box = el("span", cls);
    parts.forEach(function (part, index) {
      if (index) { box.appendChild(document.createTextNode(separator || " · ")); }
      box.appendChild(part && part.nodeType ? part : el("span", null, part));
    });
    return box;
  }

  // ---------------------------------------------------------------- data access

  function originText(host) {
    var origin = host.origin || "", suffix = ":" + String(DEFAULT_PORT[host.scheme] || "");
    return origin.slice(-suffix.length) === suffix ? origin.slice(0, -suffix.length) : origin;
  }
  function fileOrigin(url) {
    try {
      var parsed = new URL(url);
      var port = parsed.port || String(DEFAULT_PORT[parsed.protocol.slice(0, -1)] || "");
      return parsed.protocol + "//" + parsed.hostname + ":" + port;
    } catch (error) { return ""; }
  }
  function productsIn(host, layers) {
    return list(host.products).filter(function (product) { return layers.indexOf(product.layer) >= 0; });
  }
  function identified(host) { return list(host.products).length > 0; }
  function hasConflict(notes) {
    return list(notes).some(function (note) { return CONFLICTS.indexOf(note) >= 0; });
  }
  function hostConflicts(host) {
    return hasConflict(host.notes) || list(host.products).some(function (product) { return hasConflict(product.notes); });
  }
  function evidenceOf(host, product) {
    var wanted = new Set(list(product.evidence_ids));
    function weight(item) {
      return list(item.supports).reduce(function (best, support) {
        return support.product_id === product.product_id && support.layer === product.layer
          ? Math.max(best, support.weight || 0) : best;
      }, 0);
    }
    return list(host.evidence).filter(function (item) { return wanted.has(item.id); })
      .map(function (item) { return { item: item, weight: weight(item) }; })
      .sort(function (a, b) { return b.weight - a.weight || (a.item.id < b.item.id ? -1 : 1); });
  }
  function scopedHosts(ctx) {
    var all = list((ctx.report.server_info || {}).hosts);
    return ctx.hostIndexes ? ctx.hostIndexes.map(function (index) { return all[index]; }).filter(Boolean) : all;
  }
  // Domains and address candidates: one that belongs to no target is part of the whole scope only.
  function scoped(ctx, name) {
    return list((ctx.report.server_info || {})[name]).filter(function (item) {
      return !ctx.targetIds || list(item.target_ids).some(function (id) { return ctx.targetIds.indexOf(id) >= 0; });
    });
  }
  function available(ctx) {
    var view = ctx.model.server_info;
    return !!ctx.report.server_info && !!view && view.state !== "error" && view.state !== "not_collected";
  }

  // Hosts with at least one identified product; null (no badge) when there is nothing to count.
  S.count = function (ctx) {
    return available(ctx) ? scopedHosts(ctx).filter(identified).length : null;
  };

  // ---------------------------------------------------------------- small parts

  function levelLabel(level) {
    var box = el("span", "bi-server-level"), filled = 4 - LEVELS.indexOf(level);
    var meter = el("span", "bi-server-meter", "■■■■".slice(0, filled) + "□□□□".slice(0, 4 - filled));
    meter.setAttribute("aria-hidden", "true");
    box.appendChild(meter);
    box.appendChild(el("span", null, code("level", level)));
    return box;
  }
  function conflictTag(product) {
    var notes = list(product.notes);
    return ui.tag(notes.indexOf("declared_contradicted") >= 0 ? msg("server.conflict.name", "Contradicted by behaviour")
      : notes.indexOf("version_contradicted") >= 0 ? msg("server.conflict.version", "Version mismatch")
        : msg("server.conflict.other", "Conflict"), "bi-server-conflict");
  }
  // Versions proved by behaviour are ranges; the words around the bounds are translated.
  function versionLabel(version) {
    if (!version) { return null; }
    var low = version.minimum, high = version.maximum_exclusive;
    if (version.basis === "behaviour" || version.basis === "external") {
      if (low && high) { return msg("server.version.range", "{minimum} to below {maximum}", { minimum: low, maximum: high }); }
      if (low) { return msg("server.version.from", "{minimum} or later", { minimum: low }); }
      if (high) { return msg("server.version.below", "below {maximum}", { maximum: high }); }
    }
    return version.text || null;
  }
  function versionExport(version) {
    if (!version) { return ""; }
    if ((version.basis === "behaviour" || version.basis === "external") && (version.minimum || version.maximum_exclusive)) {
      return (version.minimum ? ">=" + version.minimum : "") + (version.maximum_exclusive ? "<" + version.maximum_exclusive : "");
    }
    return version.text || "";
  }
  function productName(ctx, id) {
    var hosts = list((ctx.report.server_info || {}).hosts), found = "";
    hosts.some(function (host) {
      return list(host.products).some(function (product) {
        if (product.product_id === id) { found = product.name; }
        return !!found;
      });
    });
    return found || id;
  }
  function productBlock(product) {
    var box = el("span", "bi-server-product"), name = el("span", "bi-server-name", product.name);
    var version = versionLabel(product.version);
    if (version) {
      name.appendChild(document.createTextNode(" "));
      name.appendChild(el("span", "bi-server-version", version));
    }
    box.appendChild(name);
    if (list(product.categories).length) {
      box.appendChild(joined("bi-server-kind", product.categories.map(function (value) { return code("category", value); }), " · "));
    }
    var line = el("span", "bi-server-line");
    line.appendChild(levelLabel(product.level));
    if (hasConflict(product.notes)) { line.appendChild(conflictTag(product)); }
    box.appendChild(line);
    return box;
  }
  function layerCell(host, layer) {
    var items = productsIn(host, [layer]), cell = el("span", "bi-server-cell");
    var label = el("span", "bi-server-cell-label", code("layer", layer));
    label.setAttribute("aria-hidden", "true");
    cell.appendChild(label);
    var content = el("span", "bi-server-cell-body");
    items.slice(0, PRODUCTS_PER_CELL).forEach(function (product) { content.appendChild(productBlock(product)); });
    if (items.length > PRODUCTS_PER_CELL) {
      content.appendChild(el("span", "bi-muted", "+" + String(items.length - PRODUCTS_PER_CELL)));
    }
    if (!items.length) {
      content.appendChild(el("span", "bi-server-none", layer === "origin" && list(host.notes).indexOf("origin_hidden") >= 0
        ? msg("server.origin_hidden", "Hidden behind the CDN") : msg("server.unknown", "Not identified")));
    }
    cell.appendChild(content);
    return cell;
  }
  function notice(message, warn) {
    var box = el("div", "bi-banner bi-server-notice" + (warn ? " warn" : ""));
    box.setAttribute("role", "status");
    box.setAttribute("data-testid", "server-notice");
    if (warn) { box.appendChild(el("span", "bi-banner-dot")); }
    box.appendChild(el("span", null, message));
    return box;
  }
  function select(label, options, value, onChange, testid) {
    var node = el("select", "bi-req-select");
    bindAttr(node, "aria-label", label);
    options.forEach(function (option) {
      var item = el("option", null, option.label);
      item.value = option.value;
      node.appendChild(item);
    });
    node.value = value;
    node.setAttribute("data-testid", testid);
    node.addEventListener("change", function () { onChange(node.value); });
    return node;
  }

  // ---------------------------------------------------------------- copy and export

  function summaryText(hosts) {
    return hosts.map(function (host) {
      return [originText(host)].concat(PATH_LAYERS.map(function (layer) {
        var items = productsIn(host, [layer]);
        return items.length ? layer + ": " + items.map(function (product) {
          return product.name + " (" + (product.level === "confirmed" ? "strong" : product.level) + ")";
        }).join(", ") : "";
      }).filter(Boolean)).join(" | ");
    }).join("\n") + "\n";
  }
  function csvCell(value) {
    var flat = String(value == null ? "" : value).replace(/[\u0000-\u0008\u000a-\u001f\u007f\u2028\u2029]+/g, " ");
    if (/^\s*[=+\-@\t]/.test(flat)) { flat = "'" + flat; }
    return '"' + flat.replace(/"/g, '""') + '"';
  }
  function csvText(hosts) {
    var lines = [["origin", "layer", "category", "product", "vendor", "level", "score_per_mille", "version",
      "families", "notes", "evidence"]];
    hosts.forEach(function (host) {
      list(host.products).forEach(function (product) {
        lines.push([originText(host), product.layer, list(product.categories).join(" "), product.name, product.vendor,
          product.level, product.score_per_mille, versionExport(product.version), list(product.families).join(" "),
          list(product.notes).join(" "), evidenceOf(host, product).map(function (entry) {
            return entry.item.field + "=" + entry.item.value;
          }).join(" | ")]);
      });
    });
    return "\ufeff" + lines.map(function (line) { return line.map(csvCell).join(","); }).join("\r\n") + "\r\n";
  }
  function jsonText(ctx, hosts) {
    return JSON.stringify(Object.assign({}, ctx.report.server_info, { hosts: hosts, domains: scoped(ctx, "domains") }), null, 2) + "\n";
  }

  // ---------------------------------------------------------------- search and filters

  function searchText(host) {
    var parts = [originText(host)].concat(list(host.unknown_headers));
    list(host.products).forEach(function (product) { parts.push(product.name, product.vendor, product.product_id); });
    list(host.evidence).forEach(function (item) { parts.push(item.field, item.value, item.signature_id); });
    return parts.filter(Boolean).join(" ").toLowerCase();
  }
  // One product has to satisfy every selected value: "WAF" and "high" means a WAF found with a high level.
  function matchesFilters(host, state) {
    if (state.conflicts && !hostConflicts(host)) { return false; }
    if (!state.category && !state.product && !state.level) { return true; }
    return list(host.products).some(function (product) {
      return (!state.category || list(product.categories).indexOf(state.category) >= 0)
        && (!state.product || product.product_id === state.product)
        && (!state.level || product.level === state.level);
    });
  }
  function ordered(hosts, sort) {
    return hosts.slice().sort(function (a, b) {
      if (sort !== "host") {
        var conflict = (hostConflicts(b) ? 1 : 0) - (hostConflicts(a) ? 1 : 0);
        if (conflict) { return conflict; }
        var products = list(b.products).length - list(a.products).length;
        if (products) { return products; }
      }
      return a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0;
    });
  }

  // ---------------------------------------------------------------- panel

  function statusLine(ctx, hosts) {
    var info = ctx.report.server_info, groups = list(info.probes);
    var requests = ctx.hostIndexes ? hosts.reduce(function (sum, host) {
      return sum + list(host.probes).reduce(function (part, probe) { return part + (probe.requests || 0); }, 0);
    }, 0) : (info.counts || {}).probe_requests || 0;
    var sent = el("span", null, requests ? msg("server.requests.extra", "{count} extra requests", null, requests)
      : msg("server.requests.none", "No extra requests were sent"));
    if (requests && groups.length) {
      sent = joined("", [sent, joined("", groups.map(function (group) { return code("probe", group); }), ", ")], " (");
      sent.appendChild(document.createTextNode(")"));
    }
    var line = joined("", [
      info.state === "partial" ? msg("server.state.partial_short", "Collected in part") : msg("server.state.collected", "Collected"),
      sent, msg("server.catalog", "Catalog {version}", { version: info.catalog_version || "-" }),
    ]);
    var box = el("p", "bi-note bi-server-status");
    box.setAttribute("data-testid", "server-status");
    box.appendChild(line);
    return box;
  }
  function droppedLine(info) {
    var dropped = info.dropped || {};
    var parts = [["hosts", msg("server.dropped.hosts", "hosts {count}", { count: dropped.hosts || 0 })],
      ["facts", msg("server.dropped.facts", "facts {count}", { count: dropped.facts || 0 })],
      ["evidence", msg("server.dropped.evidence", "evidence {count}", { count: dropped.evidence || 0 })],
      ["domains", msg("server.dropped.domains", "domains {count}", { count: dropped.domains || 0 })],
    ].filter(function (pair) { return dropped[pair[0]] > 0; }).map(function (pair) { return pair[1]; });
    if (!parts.length) { return null; }
    var box = el("p", "bi-note");
    box.appendChild(el("span", null, msg("server.dropped.label", "Left out because a limit was reached:")));
    box.appendChild(document.createTextNode(" "));
    box.appendChild(joined("", parts, ", "));
    return box;
  }
  function legend() {
    var box = el("dl", "bi-server-legend");
    box.setAttribute("data-testid", "server-legend");
    LEVELS.forEach(function (level) {
      var term = el("dt");
      term.appendChild(levelLabel(level));
      box.appendChild(term);
      box.appendChild(el("dd", null, code("level_meaning", level)));
    });
    return box;
  }
  function kpis(hosts) {
    var names = new Set(), strong = new Set();
    hosts.forEach(function (host) {
      list(host.products).forEach(function (product) {
        names.add(product.product_id);
        if (product.level === "confirmed") { strong.add(product.product_id); }
      });
    });
    var box = el("div", "bi-kpis");
    box.appendChild(ui.kpi(msg("server.kpi.hosts", "Hosts with identified products"), hosts.filter(identified).length));
    box.appendChild(ui.kpi(msg("server.kpi.products", "Identified products"), names.size));
    box.appendChild(ui.kpi(msg("server.kpi.strong", "Products with strong evidence"), strong.size));
    box.appendChild(ui.kpi(msg("server.kpi.conflicts", "Hosts with conflicts"), hosts.filter(hostConflicts).length));
    return box;
  }

  function hostCell(ctx, host) {
    var box = el("span", "bi-server-host");
    box.appendChild(el("span", "bi-server-origin", originText(host)));
    if (ctx.targetChips && list(host.target_ids).length) { box.appendChild(ctx.targetChips(host.target_ids)); }
    var notes = list(host.notes);
    if (hasConflict(notes)) { box.appendChild(ui.tag(msg("server.conflict.other", "Conflict"), "bi-server-conflict")); }
    var others = productsIn(host, OTHER_LAYERS).length;
    if (others) {
      box.appendChild(el("span", "bi-server-kind", msg("server.other_products", "{count} more in the details", null, others)));
    }
    return box;
  }
  function hostTable(ctx, hosts) {
    var label = msg("nav.server", "Server Info");
    var headers = [msg("server.column.host", "Host")]
      .concat(PATH_LAYERS.map(function (layer) { return code("layer", layer); }))
      .concat([msg("server.column.evidence", "Evidence")]);
    var wrap = ui.table(headers, hosts.map(function (host) {
      var count = el("span", "bi-server-cell"), countLabel = el("span", "bi-server-cell-label", headers[5]);
      countLabel.setAttribute("aria-hidden", "true");
      count.appendChild(countLabel);
      var body = el("span", "bi-server-cell-body");
      var open = button("bi-btn bi-server-open", list(host.evidence).length
        ? msg("server.evidence.open", "View {count}", { count: BI.fmt.num(list(host.evidence).length) })
        : msg("server.evidence.open_none", "Details"),
        function (event) { event.stopPropagation(); S.openHost(ctx, host); });
      bindAttr(open, "aria-label", msg("aria.server_open_host", "Open server details for {host}", { host: originText(host) }));
      body.appendChild(open);
      count.appendChild(body);
      return [hostCell(ctx, host)].concat(PATH_LAYERS.map(function (layer) { return layerCell(host, layer); })).concat([count]);
    }), msg("server.empty.filter", "No host matches the current search and filters."), {
      label: label,
    });
    wrap.classList.add("bi-server-table");
    Array.prototype.forEach.call(wrap.querySelectorAll("tbody tr"), function (row, index) {
      row.className = "bi-table-action";
      row.addEventListener("click", function () {
        if (!String(window.getSelection() || "")) { S.openHost(ctx, hosts[index]); }
      });
    });
    // Narrow screens lay the rows out as blocks; explicit roles keep the table semantics there.
    [["table", "table"], ["thead,tbody", "rowgroup"], ["tr", "row"], ["th", "columnheader"], ["td", "cell"]].forEach(function (pair) {
      Array.prototype.forEach.call(wrap.querySelectorAll(pair[0]), function (node) { node.setAttribute("role", pair[1]); });
    });
    return wrap;
  }

  function filterBar(ctx, hosts, onChange, shown) {
    var state = ctx.state, categories = new Set(), names = new Map(), levels = new Set();
    hosts.forEach(function (host) {
      list(host.products).forEach(function (product) {
        list(product.categories).forEach(function (value) { categories.add(value); });
        names.set(product.product_id, product.name);
        levels.add(product.level);
      });
    });
    if (!categories.has(state.category)) { state.category = ""; }
    if (!names.has(state.product)) { state.product = ""; }
    if (!levels.has(state.level)) { state.level = ""; }
    function set(name) { return function (value) { state[name] = value; onChange(); }; }
    var bar = el("div", "bi-req-controls bi-server-controls bi-print-hide");
    bar.setAttribute("data-copy-host", "");
    bar.appendChild(select(msg("server.filter.category", "Category"),
      [{ value: "", label: msg("server.filter.all_categories", "All categories") }]
        .concat(Array.from(categories).sort().map(function (value) { return { value: value, label: code("category", value) }; })),
      state.category, set("category"), "server-filter-category"));
    bar.appendChild(select(msg("server.filter.product", "Product"),
      [{ value: "", label: msg("server.filter.all_products", "All products") }]
        .concat(Array.from(names.keys()).sort().map(function (value) { return { value: value, label: names.get(value) }; })),
      state.product, set("product"), "server-filter-product"));
    bar.appendChild(select(msg("server.filter.level", "Level"),
      [{ value: "", label: msg("server.filter.all_levels", "All levels") }]
        .concat(LEVELS.filter(function (value) { return levels.has(value); })
          .map(function (value) { return { value: value, label: code("level", value) }; })),
      state.level, set("level"), "server-filter-level"));
    bar.appendChild(select(msg("server.sort.label", "Order"), [
      { value: "", label: msg("server.sort.default", "Conflicts first") },
      { value: "host", label: msg("server.sort.host", "Host name") },
    ], state.sort || "", set("sort"), "server-sort"));
    var only = button("bi-btn", msg("server.filter.conflicts", "Conflicts only"), function () {
      state.conflicts = !state.conflicts;
      only.setAttribute("aria-pressed", state.conflicts ? "true" : "false");
      onChange();
    }, "server-filter-conflicts");
    only.setAttribute("aria-pressed", state.conflicts ? "true" : "false");
    bar.appendChild(only);
    bar.appendChild(el("span", "bi-spacer"));
    var copy = ui.copyButton(msg("server.copy_summary", "Copy summary"),
      msg("aria.server_copy_summary", "Copy a one-line summary for each host shown"), function () { return summaryText(shown()); });
    copy.setAttribute("data-testid", "server-copy");
    bar.appendChild(copy);
    var buttons = [copy];
    [["csv", "CSV", "text/csv;charset=utf-8", function () { return csvText(shown()); }],
      ["json", "JSON", "application/json;charset=utf-8", function () { return jsonText(ctx, shown()); }]].forEach(function (kind) {
      var save = button("bi-btn", kind[1], function () {
        ui.download("bundleinspector-server-info." + kind[0], kind[3](), kind[2]);
      }, "server-save-" + kind[0]);
      bindAttr(save, "aria-label", msg("aria.server_save", "Save the hosts shown as {format}", { format: kind[1] }));
      bar.appendChild(save);
      buttons.push(save);
    });
    return { element: bar, setEnabled: function (on) { buttons.forEach(function (node) { node.disabled = !on; }); } };
  }

  S.render = function (ctx) {
    var info = ctx.report.server_info, view = ctx.model.server_info;
    var section = el("section", "bi-section");
    section.setAttribute("data-testid", "server-panel");
    section.appendChild(el("h2", "bi-section-title", msg("nav.server", "Server Info")));
    if (!info) {
      section.appendChild(notice((ctx.report.config || {}).mode === "local_analysis"
        ? msg("server.empty.local", "Local file analysis has no server responses.")
        : msg("server.empty.absent", "This report has no server information.")));
      return section;
    }
    if (!view || view.state === "error") {
      section.appendChild(notice(msg("server.state.error", "Server information could not be shown."), true));
      return section;
    }
    if (info.state === "not_collected") {
      section.appendChild(notice(msg("server.state.not_collected", "Server information was not collected: {reason}",
        { reason: code("reason", info.reason_code || "disabled") })));
      return section;
    }
    var hosts = scopedHosts(ctx), shown = [];
    section.appendChild(statusLine(ctx, hosts));
    if (info.state === "partial") {
      section.appendChild(notice(info.reason_code
        ? msg("server.state.partial", "Collected in part: {reason}", { reason: code("reason", info.reason_code) })
        : msg("server.state.partial_unanswered", "Collected in part: some extra requests got no answer"), true));
    }
    [msg("server.about.estimate", "Server information is estimated from responses."),
      msg("server.about.version", "A version does not state the patch level."),
      msg("server.about.first_party", "Only first-party hosts are listed.")].forEach(function (line) {
      section.appendChild(el("p", "bi-note bi-server-about", line));
    });
    var some = hosts.some(identified);
    if (!some) {
      section.appendChild(notice(ctx.hostIndexes
        ? msg("server.empty.scope", "Nothing identifies a server in this scope.")
        : msg("server.empty.unidentified", "{count} responses were checked, but nothing in them identifies the server.",
          { count: (info.counts || {}).responses || 0 })));
    } else { section.appendChild(kpis(hosts)); }
    if (hosts.length) {
      var bar = some ? filterBar(ctx, hosts, update, function () { return shown; }) : null;
      if (bar) { section.appendChild(bar.element); }
      var count = el("div", "bi-result-count");
      count.setAttribute("role", "status");
      count.setAttribute("aria-live", "polite");
      count.setAttribute("data-testid", "server-count");
      section.appendChild(count);
      var mount = el("div");
      mount.setAttribute("data-testid", "server-hosts");
      section.appendChild(mount);
      var searchable = new Map(hosts.map(function (host) { return [host, searchText(host)]; }));
      var update = function () {
        shown = ordered(hosts.filter(function (host) {
          return (!ctx.query || searchable.get(host).indexOf(ctx.query) >= 0) && matchesFilters(host, ctx.state);
        }), ctx.state.sort);
        BI.i18n.bindMessage(count, msg("server.result_count", "Showing {shown} of {total} hosts",
          { shown: shown.length, total: hosts.length }));
        if (bar) { bar.setEnabled(shown.length > 0); }
        mount.textContent = "";
        mount.appendChild(hostTable(ctx, shown));
        if (some) { mount.appendChild(legend()); }
        if (ctx.printing) { shown.forEach(function (host) { mount.appendChild(printedHost(ctx, host)); }); }
      };
      if (bar) { bar.element.remove(); bar = filterBar(ctx, hosts, update, function () { return shown; }); section.insertBefore(bar.element, count); }
      update();
    }
    var dropped = droppedLine(info);
    if (dropped) { section.appendChild(dropped); }
    var domains = scoped(ctx, "domains"), candidates = scoped(ctx, "origin_candidates");
    if (domains.length) { section.appendChild(domainArea(ctx, domains)); }
    if (candidates.length) { section.appendChild(originArea(candidates)); }
    return section;
  };

  // ---------------------------------------------------------------- host details

  function part(title, testid) {
    var box = el("section", "bi-dr-sec");
    box.appendChild(el("h4", "bi-dr-h", title));
    if (testid) { box.setAttribute("data-testid", testid); }
    return box;
  }
  function noteList(notes) {
    var box = el("ul", "bi-server-notes");
    list(notes).forEach(function (note) { box.appendChild(el("li", null, code("note", note))); });
    return box;
  }
  function pathStem(host) {
    var stem = el("div", "bi-flow");
    PATH_LAYERS.forEach(function (layer, index) {
      if (index) {
        var arrow = el("span", "bi-flow-arrow", "→");
        arrow.setAttribute("aria-hidden", "true");
        stem.appendChild(arrow);
      }
      var pill = el("span", "bi-flow-pill"), items = productsIn(host, [layer]);
      pill.appendChild(el("span", "bi-flow-kind", code("layer", layer)));
      pill.appendChild(items.length ? el("span", null, items[0].name + (items.length > 1 ? " +" + String(items.length - 1) : ""))
        : el("span", "bi-server-none", msg("server.unknown", "Not identified")));
      stem.appendChild(pill);
    });
    return stem;
  }
  function evidenceItem(entry, withActions) {
    var item = entry.item, row = el("li", "bi-server-evidence");
    var head = el("div", "bi-server-evidence-head");
    if (entry.products) { head.appendChild(el("span", "bi-server-evidence-product", entry.products.join(", "))); }
    head.appendChild(el("span", "bi-server-evidence-family", code("family", item.family)));
    head.appendChild(ui.tag(code("kind", item.kind)));
    if (item.source === "active") {
      head.appendChild(ui.tag(msg("server.source.active", "extra probe"), "bi-server-active"));
    }
    row.appendChild(head);
    var value = el("div", "bi-server-evidence-value");
    value.setAttribute("data-copy-host", "");
    var shownValue = el("span", "bi-req-value", item.field === item.value ? item.field : item.field + ": " + item.value);
    value.appendChild(shownValue);
    if (item.truncated) { value.appendChild(el("span", "bi-muted", msg("server.detail.value_cut", "cut to 256 characters"))); }
    if (withActions) {
      value.appendChild(ui.copyButton(msg("server.copy_value", "Copy"),
        msg("aria.server_copy_value", "Copy the value of {field}", { field: item.field }), function () { return item.value; }));
    }
    row.appendChild(value);
    var lanes = list(item.lanes).filter(function (lane) { return LANES.indexOf(lane) >= 0; })
      .map(function (lane) { return code("lane", lane); });
    var where = item.source === "active" && item.probe ? [code("probe", item.probe)] : lanes;
    var facts = where.length ? [joined("", where, ", ")] : [];
    if (item.status != null) { facts.push("HTTP " + String(item.status)); }
    facts.push(msg("server.evidence.seen", "seen {count} times", null, item.count || 1));
    row.appendChild(joined("bi-server-evidence-meta", facts));
    if (item.url) {
      var urlRow = el("div", "bi-server-evidence-value");
      urlRow.setAttribute("data-copy-host", "");
      urlRow.appendChild(el("span", "bi-server-evidence-url", item.url));
      if (withActions) {
        urlRow.appendChild(ui.copyButton(msg("server.copy_url", "Copy URL"),
          msg("aria.server_copy_url", "Copy the example URL of {field}", { field: item.field }), function () { return item.url; }));
      }
      row.appendChild(urlRow);
    }
    row.appendChild(joined("bi-server-evidence-meta", [msg("server.evidence.signature", "Signature {id}", { id: item.signature_id }),
      msg("server.evidence.weight", "weight {weight}", { weight: entry.weight })]));
    return row;
  }
  function evidenceList(entries, withActions) {
    var box = el("ul", "bi-server-evidence-list");
    entries.forEach(function (entry) { box.appendChild(evidenceItem(entry, withActions)); });
    return box;
  }
  function verdictCard(host, product) {
    var card = el("article", "bi-server-verdict"), head = el("div", "bi-server-verdict-head");
    card.setAttribute("data-product", product.product_id);
    var name = el("h5", "bi-server-verdict-name", product.name);
    head.appendChild(name);
    head.appendChild(levelLabel(product.level));
    card.appendChild(head);
    var facts = list(product.categories).map(function (value) { return code("category", value); });
    if (product.vendor) { facts.push(product.vendor); }
    card.appendChild(joined("bi-server-kind", facts));
    var version = versionLabel(product.version);
    if (version) {
      card.appendChild(el("p", "bi-dr-p", msg("server.detail.version", "Version {version} ({basis})",
        { version: version, basis: code("kind", product.version.basis) })));
    }
    card.appendChild(el("p", "bi-dr-p", product.declared_only
      ? msg("server.detail.declared_only", "Based only on names the server declared")
      : msg("server.detail.families", "{count} independent kinds of evidence", null, list(product.families).length)));
    if (list(product.notes).length) { card.appendChild(noteList(product.notes)); }
    var entries = evidenceOf(host, product);
    card.appendChild(evidenceList(entries.slice(0, EVIDENCE_SHOWN), true));
    if (entries.length > EVIDENCE_SHOWN) {
      var more = button("bi-btn", msg("server.evidence.more", "Show {count} more", null, entries.length - EVIDENCE_SHOWN), function () {
        card.replaceChild(evidenceList(entries, true), card.querySelector(".bi-server-evidence-list"));
        more.remove();
        name.tabIndex = -1; name.focus();
      });
      card.appendChild(more);
    }
    card.appendChild(el("p", "bi-server-kind", msg("server.detail.score", "Score {score} / 1000. An internal ranking value, not a probability.",
      { score: product.score_per_mille })));
    return card;
  }
  function observation(grid, label, value) {
    var cell = el("div", "bi-dr-meta");
    cell.appendChild(el("div", "k", label));
    var box = el("div", "v");
    if (value && value.nodeType) { box.appendChild(value); } else { box.textContent = value == null || value === "" ? "-" : String(value); }
    cell.appendChild(box);
    grid.appendChild(cell);
  }
  function relatedFindings(ctx, host) {
    var infra = ctx.model.infrastructure || {}, seen = new Set(), result = [];
    function add(index) {
      var finding = ctx.report.findings[index] || {};
      // The server delivered this file; `evidence` may name the original source of its source map.
      var file = ((finding.metadata || {}).normalized_evidence || finding.evidence || {}).file_url;
      if (typeof index === "number" && !seen.has(index) && fileOrigin(file) === host.origin) { seen.add(index); result.push(index); }
    }
    ["internal", "private", "buckets"].forEach(function (name) {
      list(infra[name]).forEach(function (row) { add(row.finding_index); });
    });
    ctx.report.findings.forEach(function (finding, index) {
      if ((finding.metadata || {}).kind === "next_rewrite") { add(index); }
    });
    return result.sort(function (a, b) { return a - b; });
  }
  function hostBody(ctx, host) {
    var body = el("div", "bi-dr-body");
    if (list(host.notes).length) { body.appendChild(noteList(host.notes)); }
    if (host.truncated) { body.appendChild(el("p", "bi-note", msg("server.detail.truncated", "Some evidence for this host was left out."))); }
    var path = part(msg("server.detail.path", "Request path"), "server-path");
    path.appendChild(pathStem(host));
    body.appendChild(path);
    if (!identified(host)) { body.appendChild(el("p", "bi-dr-p", msg("server.detail.no_products", "Nothing identifies this server."))); }
    PATH_LAYERS.concat(OTHER_LAYERS).forEach(function (layer) {
      var items = productsIn(host, [layer]);
      if (!items.length) { return; }
      var box = part(code("layer", layer));
      items.forEach(function (product) { box.appendChild(verdictCard(host, product)); });
      body.appendChild(box);
    });
    var seen = part(msg("server.detail.observations", "Observations"), "server-observations"), grid = el("div", "bi-dr-grid");
    var responses = host.responses || {}, tls = host.tls;
    observation(grid, msg("server.detail.responses", "Response codes"), Object.keys(responses).sort()
      .map(function (key) { return key + " × " + String(responses[key]); }).join(", "));
    observation(grid, msg("server.detail.http_versions", "HTTP versions"), list(host.http_versions).join(", "));
    observation(grid, msg("server.detail.addresses", "Peer addresses"), list(host.addresses).map(function (address) {
      return address.ip + (address.product_id ? " (" + productName(ctx, address.product_id) + ")" : "");
    }).join(", "));
    if (tls) {
      observation(grid, msg("server.detail.tls", "TLS"), [tls.version, tls.cipher, tls.alpn].filter(Boolean).join(", "));
      observation(grid, msg("server.detail.certificate", "Certificate issuer"), tls.issuer);
      observation(grid, msg("server.detail.san", "SAN names ({count})", { count: tls.san_count || 0 }), list(tls.san_sample).join(", "));
      if (tls.default_certificate) {
        observation(grid, msg("server.detail.default_certificate", "Default certificate of"), productName(ctx, tls.default_certificate));
      }
    }
    seen.appendChild(grid);
    body.appendChild(seen);
    if (list(host.unknown_headers).length) {
      var unknown = part(msg("server.detail.unknown_headers", "Headers not in the catalog (names only)"));
      var tags = el("div", "bi-taglist");
      host.unknown_headers.forEach(function (name) { tags.appendChild(ui.tag(name, "bi-mono bi-server-header")); });
      unknown.appendChild(tags);
      body.appendChild(unknown);
    }
    var probes = part(msg("server.detail.probes", "Probes"), "server-probes");
    if (list(host.probes).length) {
      var rows = el("ul", "bi-list");
      host.probes.forEach(function (probe) {
        var parts = [code("probe", probe.group), msg("server.detail.probe_count", "{count} requests", null, probe.requests || 0),
          code("outcome", probe.outcome)];
        if (probe.reason_code) { parts.push(code("reason", probe.reason_code)); }
        var line = el("li"); line.appendChild(joined("", parts)); rows.appendChild(line);
      });
      probes.appendChild(rows);
    } else { probes.appendChild(el("p", "bi-dr-p", msg("server.detail.no_probes", "No extra requests were sent to this host."))); }
    body.appendChild(probes);
    var related = relatedFindings(ctx, host);
    if (related.length) {
      var links = part(msg("server.detail.related", "Related findings"), "server-related"), box = el("div", "bi-export-list");
      related.slice(0, 20).forEach(function (index) {
        var finding = ctx.report.findings[index];
        box.appendChild(button("bi-btn bi-server-related", finding.title || finding.value_type, function () { ctx.openFinding(index); }));
      });
      if (related.length > 20) { box.appendChild(el("span", "bi-muted", "+" + String(related.length - 20))); }
      links.appendChild(box);
      body.appendChild(links);
    }
    return body;
  }
  S.openHost = function (ctx, host) {
    var title = el("h3", "bi-dr-title bi-server-title", originText(host));
    title.id = "bi-dr-title";
    BI.drawer.openPanel(title, hostBody(ctx, host), { testid: "server-drawer" });
  };
  function printedHost(ctx, host) {
    var box = el("section", "bi-server-print");
    box.appendChild(el("h3", "bi-sub", originText(host)));
    if (list(host.notes).length) { box.appendChild(noteList(host.notes)); }
    var best = new Map();
    list(host.products).forEach(function (product) {
      evidenceOf(host, product).forEach(function (entry) {
        var known = best.get(entry.item.id);
        if (!known) { known = { item: entry.item, weight: 0, products: [] }; best.set(entry.item.id, known); }
        known.weight = Math.max(known.weight, entry.weight);
        if (known.products.indexOf(product.name) < 0) { known.products.push(product.name); }
      });
    });
    var entries = Array.from(best.values()).sort(function (a, b) { return b.weight - a.weight || (a.item.id < b.item.id ? -1 : 1); });
    box.appendChild(evidenceList(entries.slice(0, EVIDENCE_SHOWN), false));
    if (entries.length > EVIDENCE_SHOWN) {
      box.appendChild(el("p", "bi-note", msg("server.evidence.more", "Show {count} more", null, entries.length - EVIDENCE_SHOWN)));
    }
    return box;
  }

  // ---------------------------------------------------------------- domains and origin candidates

  function lines(values) {
    var box = el("span", "bi-server-lines");
    values.forEach(function (value) { box.appendChild(value && value.nodeType ? value : el("span", null, value)); });
    return values.length ? box : "-";
  }
  function plainTable(headers, rows, label) {
    var labelled = rows.map(function (cells) {
      return cells.map(function (cell, index) {
        var box = el("span", "bi-server-cell"), head = el("span", "bi-server-cell-label", headers[index]);
        head.setAttribute("aria-hidden", "true");
        box.appendChild(head);
        var content = el("span", "bi-server-cell-body");
        if (cell && cell.nodeType) { content.appendChild(cell); } else { BI.i18n.bindMessage(content, cell); }
        box.appendChild(content);
        return box;
      });
    });
    var wrap = ui.table(headers, labelled, "", { label: label });
    wrap.classList.add("bi-server-table", "bi-server-plain");
    return wrap;
  }
  function domainArea(ctx, domains) {
    var area = el("section", "bi-server-area"), title = msg("server.domains.heading", "Domains");
    area.setAttribute("data-testid", "server-domains");
    function dnsName(item) { return item.name + (item.product_id ? " (" + productName(ctx, item.product_id) + ")" : ""); }
    area.appendChild(el("h3", "bi-sub", title));
    area.appendChild(plainTable([msg("server.domains.name", "Name"), msg("server.domains.cname", "CNAME chain"),
      msg("server.domains.ns_mx", "NS / MX"), msg("server.domains.policy", "SPF / DMARC"),
      msg("server.domains.txt", "Domain was verified with these services at some time"),
      msg("server.domains.takeover", "Takeover candidates")], domains.map(function (domain) {
      var policy = [], spf = domain.spf, dmarc = domain.dmarc, services = list(domain.txt_services);
      if (spf) {
        policy.push(joined("", ["SPF " + (spf.policy || "-"), msg("server.domains.spf_lookups", "lookups {count}", { count: spf.lookups || 0 })]
          .concat(spf.over_limit ? [msg("server.domains.over_limit", "over the limit of 10")] : [])));
      }
      if (dmarc) { policy.push(joined("", ["DMARC " + (dmarc.policy || "-")].concat(list(dmarc.issues).map(function (issue) { return code("dmarc_issue", issue); })))); }
      return [domain.domain, lines(list(domain.cname_chains).map(function (chain) {
        var path = [chain.name].concat(list(chain.hops).map(function (hop, index) {
          var id = list(chain.hop_products)[index];
          return hop + (id ? " (" + productName(ctx, id) + ")" : "");
        })).join(" → ") + (chain.rcode && chain.rcode !== "NOERROR" ? " [" + chain.rcode + "]" : "");
        return joined("", chain.wildcard ? [path, msg("server.domains.wildcard", "wildcard")] : [path]);
      })), lines(list(domain.nameservers).concat(list(domain.mail_exchangers)).map(dnsName)), lines(policy),
      services.length ? joined("", services.slice(0, SERVICES_SHOWN).concat(services.length > SERVICES_SHOWN
        ? [msg("server.domains.txt_more", "and {count} more", { count: services.length - SERVICES_SHOWN })] : []), ", ") : "-",
      lines(list(domain.takeover_candidates).map(function (item) {
        return joined("", [item.name + " → " + productName(ctx, item.service), code("takeover_state", item.state)].concat(item.evidence ? [item.evidence] : []));
      }))];
    }), title));
    return area;
  }
  function originArea(candidates) {
    var area = el("section", "bi-server-area"), title = msg("server.origins.heading", "Origin address candidates");
    area.setAttribute("data-testid", "server-origins");
    area.appendChild(el("h3", "bi-sub", title));
    area.appendChild(plainTable([msg("server.origins.address", "Address"), msg("server.origins.found_in", "Found in"),
      msg("server.origins.contact", "Contact")], candidates.map(function (item) {
      return [item.host + " (" + item.address + ")", code("candidate_source", item.source), item.contacted
        ? code("candidate_outcome", item.outcome)
        : msg("server.origins.not_contacted", "Not contacted. Only addresses written in the scope are checked.")];
    }), title));
    return area;
  }

  // ---------------------------------------------------------------- Overview line

  S.overviewLine = function (ctx) {
    if (!available(ctx)) { return null; }
    var hosts = scopedHosts(ctx).filter(identified);
    if (!hosts.length) { return null; }
    var seed = fileOrigin(ctx.seedUrl || "");
    var host = hosts.filter(function (item) { return item.origin === seed; })[0] || ordered(hosts, "host")[0];
    var line = button("bi-btn bi-server-overview", null, ctx.show, "server-overview");
    line.appendChild(el("strong", null, msg("server.overview.label", "Server")));
    line.appendChild(el("span", "bi-mono", originText(host)));
    PATH_LAYERS.map(function (layer) { return productsIn(host, [layer])[0]; }).filter(Boolean).forEach(function (product, index) {
      if (index) {
        var arrow = el("span", "bi-flow-arrow", "→");
        arrow.setAttribute("aria-hidden", "true");
        line.appendChild(arrow);
      }
      var item = el("span", "bi-server-overview-item", product.name + " ");
      item.appendChild(levelLabel(product.level));
      line.appendChild(item);
    });
    if (hosts.length > 1) { line.appendChild(el("span", "bi-muted", msg("server.overview.more", "+{count} hosts", { count: hosts.length - 1 }))); }
    return line;
  };
})(window.BI = window.BI || {});
