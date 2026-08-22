/*
 * BundleInspector dashboard - scalable, dependency-free Canvas graph (BI.graph).
 *
 * The layout is deterministic and starts from semantic groups (file, cluster, category). Small and
 * medium graphs use Barnes-Hut repulsion; very large graphs simulate bounded aggregate groups and
 * expose the complete connected-node set through density LOD and keyboard navigation. No report data
 * is removed or changed by this renderer.
 */
(function (BI) {
  "use strict";

  var el = BI.fmt.el;
  var G = BI.graph = BI.graph || {};
  function tr(keyName, fallback, params, count) {
    return BI.i18n ? BI.i18n.t(keyName, params, count, fallback) : fallback;
  }
  function msg(keyName, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(keyName, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }
  var CAT_COLOR = {
    endpoint: "#6d5ae6", secret: "#c0556f", config: "#3f7f6f", domain: "#4f8a9e",
    sink: "#c07a4f", upload: "#5a9e78", flag: "#b09a4f", debug: "#8a8a93", file: "#8a8a93",
  };
  var CATEGORY_ORDER = ["endpoint", "secret", "config", "domain", "sink", "upload", "flag", "debug", "file"];
  var GOLDEN_ANGLE = 2.399963229728653;
  var DENSITY_NODE_LIMIT = 3500;
  var DENSITY_EDGE_LIMIT = 20000;
  var MAX_DENSITY_GROUPS = 1200;
  var MAX_SPRINGS_PER_STEP = 12000;
  var DETAIL_SCALE = 2.2;
  var live = [];
  var globalFirstPartyOnly = false;

  function key(value) { return "$" + String(value); }
  function clamp(value, lo, hi) { return Math.max(lo, Math.min(hi, value)); }
  function finite(value, fallback) {
    return typeof value === "number" && isFinite(value) ? value : fallback;
  }
  function catColor(category) { return CAT_COLOR[category] || "#8a8a93"; }
  function basename(path) {
    var text = String(path || "");
    var slash = Math.max(text.lastIndexOf("/"), text.lastIndexOf("\\"));
    return text.slice(slash + 1) || text || "group";
  }
  function addUnique(array, seen, value) {
    var text = String(value == null ? "" : value).trim();
    if (!text || seen[key(text)]) { return; }
    seen[key(text)] = true;
    array.push(text);
  }
  function asStrings(value) {
    var result = [], seen = {};
    if (Object.prototype.toString.call(value) === "[object Array]") {
      value.forEach(function (item) { addUnique(result, seen, item); });
    } else if (value != null && value !== "") {
      addUnique(result, seen, value);
    }
    return result;
  }
  function requestFrame(callback) {
    return window.requestAnimationFrame
      ? window.requestAnimationFrame(callback)
      : window.setTimeout(function () { callback(Date.now()); }, 16);
  }
  function cancelFrame(id) {
    if (id == null) { return; }
    if (window.cancelAnimationFrame) { window.cancelAnimationFrame(id); }
    else { window.clearTimeout(id); }
  }
  function mediaListen(query, callback) {
    if (!query) { return function () {}; }
    if (query.addEventListener) {
      query.addEventListener("change", callback);
      return function () { query.removeEventListener("change", callback); };
    }
    if (query.addListener) {
      query.addListener(callback);
      return function () { query.removeListener(callback); };
    }
    return function () {};
  }
  function themeInk() {
    var attr = document.documentElement.getAttribute("data-theme") || "";
    var dark = attr.indexOf("dark") >= 0
      || (!attr && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
    return dark
      ? {
        edge: "rgba(200,200,210,0.23)", arrow: "rgba(200,200,210,0.56)",
        label: "#e4e4e7", labelbg: "rgba(20,20,26,0.92)", focus: "#ffffff",
      }
      : {
        edge: "rgba(60,60,70,0.21)", arrow: "rgba(60,60,70,0.50)",
        label: "#18181b", labelbg: "rgba(255,255,255,0.94)", focus: "#18181b",
      };
  }

  /* Barnes-Hut quadtree. Leaves retain bodies only at the maximum depth, so coincident points cannot
   * recurse forever. Tree construction and force evaluation are O(n log n) for normal distributions. */
  function quad(x0, y0, x1, y1) {
    return { x0: x0, y0: y0, x1: x1, y1: y1, body: null, bucket: null, children: null,
      mass: 0, cx: 0, cy: 0 };
  }
  function childFor(q, body) {
    var mx = (q.x0 + q.x1) / 2, my = (q.y0 + q.y1) / 2;
    var east = body.x >= mx ? 1 : 0, south = body.y >= my ? 1 : 0;
    return q.children[south * 2 + east];
  }
  function subdivide(q) {
    var mx = (q.x0 + q.x1) / 2, my = (q.y0 + q.y1) / 2;
    q.children = [
      quad(q.x0, q.y0, mx, my), quad(mx, q.y0, q.x1, my),
      quad(q.x0, my, mx, q.y1), quad(mx, my, q.x1, q.y1),
    ];
  }
  function insertBody(q, body, depth) {
    if (!q.children && !q.body && !q.bucket) { q.body = body; return; }
    if (depth >= 24 || (q.x1 - q.x0) < 0.001) {
      if (!q.bucket) {
        q.bucket = [];
        if (q.body) { q.bucket.push(q.body); q.body = null; }
      }
      q.bucket.push(body);
      return;
    }
    if (!q.children) {
      var prior = q.body;
      q.body = null;
      subdivide(q);
      if (prior) { insertBody(childFor(q, prior), prior, depth + 1); }
    }
    insertBody(childFor(q, body), body, depth + 1);
  }
  function accumulate(q) {
    var mass = 0, sx = 0, sy = 0, i, item, child;
    if (q.children) {
      for (i = 0; i < q.children.length; i++) {
        child = q.children[i];
        accumulate(child);
        mass += child.mass; sx += child.cx * child.mass; sy += child.cy * child.mass;
      }
    } else if (q.bucket) {
      for (i = 0; i < q.bucket.length; i++) {
        item = q.bucket[i];
        var bucketMass = finite(item.mass, 1) || 1;
        mass += bucketMass; sx += item.x * bucketMass; sy += item.y * bucketMass;
      }
    } else if (q.body) {
      mass = finite(q.body.mass, 1) || 1;
      sx = q.body.x * mass; sy = q.body.y * mass;
    }
    q.mass = mass;
    q.cx = mass ? sx / mass : (q.x0 + q.x1) / 2;
    q.cy = mass ? sy / mass : (q.y0 + q.y1) / 2;
  }
  function buildTree(items) {
    if (!items.length) { return null; }
    var minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity, i, item;
    for (i = 0; i < items.length; i++) {
      item = items[i];
      if (!isFinite(item.x) || !isFinite(item.y)) { item.x = i; item.y = i * 0.5; }
      minx = Math.min(minx, item.x); miny = Math.min(miny, item.y);
      maxx = Math.max(maxx, item.x); maxy = Math.max(maxy, item.y);
    }
    var size = Math.max(maxx - minx, maxy - miny, 1), pad = size * 0.05 + 1;
    var root = quad(minx - pad, miny - pad, minx + size + pad, miny + size + pad);
    for (i = 0; i < items.length; i++) { insertBody(root, items[i], 0); }
    accumulate(root);
    return root;
  }
  function exactRepel(item, other, strength) {
    if (item === other) { return; }
    var dx = item.x - other.x, dy = item.y - other.y, d2 = dx * dx + dy * dy + 20;
    var distance = Math.sqrt(d2), force = Math.min(3.5, strength * (finite(other.mass, 1) || 1) / d2);
    item.vx += dx / distance * force;
    item.vy += dy / distance * force;
  }
  function repelFromTree(item, q, theta2, strength) {
    if (!q || !q.mass) { return; }
    if (!q.children) {
      if (q.bucket) {
        q.bucket.forEach(function (other) { exactRepel(item, other, strength); });
      } else if (q.body) { exactRepel(item, q.body, strength); }
      return;
    }
    var dx = item.x - q.cx, dy = item.y - q.cy, d2 = dx * dx + dy * dy + 20;
    var width = q.x1 - q.x0;
    var contains = item.x >= q.x0 && item.x <= q.x1 && item.y >= q.y0 && item.y <= q.y1;
    if (!contains && width * width / d2 < theta2) {
      var distance = Math.sqrt(d2), force = Math.min(3.5, strength * q.mass / d2);
      item.vx += dx / distance * force;
      item.vy += dy / distance * force;
      return;
    }
    q.children.forEach(function (child) { repelFromTree(item, child, theta2, strength); });
  }
  function boxDistance2(q, x, y) {
    var dx = x < q.x0 ? q.x0 - x : (x > q.x1 ? x - q.x1 : 0);
    var dy = y < q.y0 ? q.y0 - y : (y > q.y1 ? y - q.y1 : 0);
    return dx * dx + dy * dy;
  }
  function nearestInTree(q, x, y, radius, predicate, best) {
    if (!q || !q.mass || boxDistance2(q, x, y) > best.d2) { return best; }
    function consider(item) {
      if (!predicate(item)) { return; }
      var dx = item.x - x, dy = item.y - y, d2 = dx * dx + dy * dy;
      var reach = Math.max(radius, finite(item.rad, 4) + radius * 0.35);
      if (d2 <= reach * reach && d2 < best.d2) { best.item = item; best.d2 = d2; }
    }
    if (!q.children) {
      if (q.bucket) { q.bucket.forEach(consider); }
      else if (q.body) { consider(q.body); }
      return best;
    }
    var ordered = q.children.slice().sort(function (a, b) {
      return boxDistance2(a, x, y) - boxDistance2(b, x, y);
    });
    ordered.forEach(function (child) { nearestInTree(child, x, y, radius, predicate, best); });
    return best;
  }

  function normalizeEdge(raw, source, target) {
    var types = asStrings(raw.types && raw.types.length ? raw.types : (raw.type || raw.edge_type));
    if (!types.length) { types.push("relation"); }
    var reasons = asStrings(raw.reasons && raw.reasons.length ? raw.reasons : raw.reason);
    if (raw.reasoning) {
      var reasonSeen = {};
      reasons.forEach(function (item) { reasonSeen[key(item)] = true; });
      addUnique(reasons, reasonSeen, raw.reasoning);
    }
    var confidences = asStrings(raw.confidences && raw.confidences.length
      ? raw.confidences : raw.confidence);
    return {
      s: source, t: target, w: Math.max(1, finite(raw.weight, 1)), directed: !!raw.directed,
      types: types, reasons: reasons, confidences: confidences, original: raw,
    };
  }
  function mergeMetadata(target, edge) {
    if (!target._typeSeen) {
      target._typeSeen = {}; target._reasonSeen = {}; target._confidenceSeen = {};
      target.types.forEach(function (item) { target._typeSeen[key(item)] = true; });
      target.reasons.forEach(function (item) { target._reasonSeen[key(item)] = true; });
      target.confidences.forEach(function (item) { target._confidenceSeen[key(item)] = true; });
    }
    edge.types.forEach(function (item) { addUnique(target.types, target._typeSeen, item); });
    edge.reasons.forEach(function (item) { addUnique(target.reasons, target._reasonSeen, item); });
    edge.confidences.forEach(function (item) {
      addUnique(target.confidences, target._confidenceSeen, item);
    });
  }

  function clusterHints(data) {
    var hints = {};
    (data.clusters || []).forEach(function (cluster) {
      var id = cluster.id || cluster.name || "cluster";
      (cluster.finding_indexes || []).forEach(function (index) {
        if (!hints[key(index)]) { hints[key(index)] = String(id); }
      });
    });
    return hints;
  }
  function groupKey(node, hints) {
    var parts = [];
    if (node.file) { parts.push("file:" + node.file); }
    var cluster = node.cluster || hints[key(node.index)];
    if (cluster) { parts.push("cluster:" + cluster); }
    parts.push("category:" + (node.category || "other"));
    return parts.join("|");
  }
  function dominantCategory(nodes) {
    var counts = {}, best = "other", bestCount = -1;
    nodes.forEach(function (node) {
      var category = node.category || "other";
      counts[key(category)] = (counts[key(category)] || 0) + 1;
      if (counts[key(category)] > bestCount
          || (counts[key(category)] === bestCount && category < best)) {
        best = category; bestCount = counts[key(category)];
      }
    });
    return best;
  }
  function finalizeGroup(group, id) {
    group.id = id;
    group.category = dominantCategory(group.nodes);
    group.mass = Math.max(1, group.nodes.length);
    group.rad = Math.min(34, 7 + Math.sqrt(group.nodes.length) * 1.45);
    group.risk_score = 0;
    group.confirmed = false;
    group.firstPartyCount = 0;
    group.nodes.forEach(function (node) {
      node._group = group;
      group.risk_score = Math.max(group.risk_score, node.risk_score);
      group.confirmed = group.confirmed || node.confirmed;
      if (node.first_party) { group.firstPartyCount += 1; }
    });
    group.first_party = group.firstPartyCount > 0;
    return group;
  }
  function semanticGroups(nodes, hints, densityMode) {
    var byKey = {}, groups = [];
    nodes.forEach(function (node) {
      var semanticKey = groupKey(node, hints), safeKey = key(semanticKey), group = byKey[safeKey];
      if (!group) {
        var cluster = node.cluster || hints[key(node.index)];
        group = { key: semanticKey, label: node.file ? basename(node.file)
          : (cluster ? String(cluster) : (node.category || "other")), nodes: [] };
        byKey[safeKey] = group; groups.push(group);
      }
      group.nodes.push(node);
    });
    groups.sort(function (a, b) { return a.key < b.key ? -1 : (a.key > b.key ? 1 : 0); });
    if (densityMode && groups.length > MAX_DENSITY_GROUPS) {
      var merged = [], chunk = Math.ceil(groups.length / MAX_DENSITY_GROUPS), i, j, members;
      for (i = 0; i < groups.length; i += chunk) {
        members = [];
        for (j = i; j < Math.min(groups.length, i + chunk); j++) {
          members = members.concat(groups[j].nodes);
        }
        merged.push({ key: "density:" + (i / chunk), label: "Group " + (i / chunk + 1), nodes: members });
      }
      groups = merged;
    }
    groups.forEach(function (group, index) { finalizeGroup(group, index); });
    return groups;
  }
  function layoutGroups(groups) {
    var byCategory = {}, categories = [];
    groups.forEach(function (group) {
      var category = group.category || "other", safeKey = key(category);
      if (!byCategory[safeKey]) { byCategory[safeKey] = []; categories.push(category); }
      byCategory[safeKey].push(group);
    });
    categories.sort(function (a, b) {
      var ai = CATEGORY_ORDER.indexOf(a), bi = CATEGORY_ORDER.indexOf(b);
      ai = ai < 0 ? CATEGORY_ORDER.length : ai;
      bi = bi < 0 ? CATEGORY_ORDER.length : bi;
      return ai - bi || (a < b ? -1 : (a > b ? 1 : 0));
    });
    var categoryRadius = categories.length > 1 ? 300 + 25 * Math.sqrt(groups.length) : 0;
    categories.forEach(function (category, categoryIndex) {
      var angle = categories.length > 1 ? categoryIndex * Math.PI * 2 / categories.length : 0;
      var cx = Math.cos(angle) * categoryRadius, cy = Math.sin(angle) * categoryRadius;
      byCategory[key(category)].forEach(function (group, index) {
        var localAngle = index * GOLDEN_ANGLE, localRadius = 82 * Math.sqrt(index);
        group.x = cx + Math.cos(localAngle) * localRadius;
        group.y = cy + Math.sin(localAngle) * localRadius;
        group.homeX = group.x; group.homeY = group.y; group.vx = 0; group.vy = 0;
        group.nodes.sort(function (a, b) {
          var av = String(a.index), bv = String(b.index);
          return av < bv ? -1 : (av > bv ? 1 : 0);
        });
        group.nodes.forEach(function (node, nodeIndex) {
          var nodeAngle = nodeIndex * GOLDEN_ANGLE;
          var nodeRadius = Math.min(240, 6.5 * Math.sqrt(nodeIndex));
          node._ox = Math.cos(nodeAngle) * nodeRadius;
          node._oy = Math.sin(nodeAngle) * nodeRadius;
          node.x = group.x + node._ox; node.y = group.y + node._oy;
          node.homeX = node.x; node.homeY = node.y; node.vx = 0; node.vy = 0;
        });
      });
    });
  }
  function aggregateEdges(edges) {
    var aggregated = {}, result = [];
    edges.forEach(function (edge) {
      var source = edge.s._group, target = edge.t._group;
      if (!source || !target || source === target) { return; }
      var edgeKey = key(source.id + ">" + target.id), item = aggregated[edgeKey];
      if (!item) {
        item = { s: source, t: target, w: 0, directed: false, types: [], reasons: [],
          confidences: [], firstPartyWeight: 0, aggregate: true };
        aggregated[edgeKey] = item; result.push(item);
      }
      item.w += edge.w;
      item.directed = item.directed || edge.directed;
      if (edge.s.first_party && edge.t.first_party) { item.firstPartyWeight += edge.w; }
      mergeMetadata(item, edge);
    });
    result.forEach(function (item) {
      delete item._typeSeen; delete item._reasonSeen; delete item._confidenceSeen;
    });
    return result;
  }

  G.stopAll = function () {
    live.slice().forEach(function (handle) { handle.destroy(); });
  };
  G.setFirstPartyOnly = function (value) {
    globalFirstPartyOnly = !!value;
    live.slice().forEach(function (handle) { handle.setFirstPartyOnly(globalFirstPartyOnly); });
  };

  G.create = function (data, opts) {
    opts = opts || {};
    data = data || { nodes: [], edges: [] };
    var height = Math.max(260, finite(opts.height, 560));
    var connected = {}, rawEdges = data.edges || [], rawNodes = data.nodes || [];
    rawEdges.forEach(function (edge) {
      connected[key(edge.source)] = true; connected[key(edge.target)] = true;
    });
    var nodes = [];
    rawNodes.forEach(function (raw, order) {
      if (!connected[key(raw.index)]) { return; }
      nodes.push({
        index: raw.index, order: order, category: raw.category || "other",
        severity: raw.severity || "info", value_type: raw.value_type || "",
        file: raw.file || raw.file_url || "", cluster: raw.cluster || raw.cluster_id || "",
        label: raw.label || "", risk_score: finite(raw.risk_score, 0),
        first_party: raw.first_party !== false, confirmed: !!raw.confirmed, noise: !!raw.noise,
        mass: 1, rad: 4 + Math.min(9, finite(raw.risk_score, 0) * 8), original: raw,
      });
    });
    nodes.sort(function (a, b) {
      var av = String(a.index), bv = String(b.index);
      return av < bv ? -1 : (av > bv ? 1 : a.order - b.order);
    });
    var byIndex = {};
    nodes.forEach(function (node) { byIndex[key(node.index)] = node; });
    var edges = [];
    rawEdges.forEach(function (raw) {
      var source = byIndex[key(raw.source)], target = byIndex[key(raw.target)];
      if (source && target && source !== target) {
        var normalized = normalizeEdge(raw, source, target);
        normalized.order = edges.length;
        edges.push(normalized);
      }
    });

    var wrap = el("div", "bi-graph-wrap");
    if (!nodes.length || !edges.length) {
      wrap.appendChild(el("div", "bi-empty",
        opts.empty || msg("empty.graph", "No correlations to graph.")));
      return { element: wrap, destroy: function () {}, setFirstPartyOnly: function () {} };
    }

    var densityMode = nodes.length > DENSITY_NODE_LIMIT || edges.length > DENSITY_EDGE_LIMIT;
    var groups = semanticGroups(nodes, clusterHints(data), densityMode);
    layoutGroups(groups);
    var groupEdges = aggregateEdges(edges);
    var simulationItems = densityMode ? groups : nodes;
    var simulationEdges = densityMode ? groupEdges : edges;
    var springCursor = 0;
    var hiddenTypes = {}, edgeTypes = [], edgeTypeSeen = {};
    edges.forEach(function (edge) {
      edge.types.forEach(function (type) { addUnique(edgeTypes, edgeTypeSeen, type); });
    });
    edgeTypes.sort();

    var canvas = document.createElement("canvas");
    canvas.className = "bi-graph-canvas";
    canvas.tabIndex = 0;
    canvas.setAttribute("role", "application");
    bindAttr(canvas, "aria-label", msg("aria.graph",
      "Interactive finding graph with {nodes} connected nodes and {relations} relations. "
        + "Use arrow keys to move between related findings and Enter to open one.",
      { nodes: BI.fmt.num(nodes.length), relations: BI.fmt.num(edges.length) }));
    canvas.style.touchAction = "none";
    var ctx = canvas.getContext("2d");
    if (!ctx) {
      wrap.appendChild(el("div", "bi-empty", msg("empty.canvas",
        "Canvas rendering is unavailable in this browser.")));
      return { element: wrap, destroy: function () {}, setFirstPartyOnly: function () {} };
    }

    var status = el("div", "bi-note");
    status.setAttribute("role", "status");
    status.setAttribute("aria-live", "polite");
    status.setAttribute("data-testid", "graph-status");
    status.setAttribute("data-node-count", String(nodes.length));
    status.setAttribute("data-edge-count", String(edges.length));
    status.style.margin = "7px 12px 9px";
    var liveText = el("span", null, "");
    status.appendChild(liveText);
    var controls = el("div", "bi-graph-controls");
    var firstPartyButton = el("button", "bi-btn", msg("graph.first_party_only", "First-party only"));
    firstPartyButton.type = "button";
    firstPartyButton.setAttribute("data-testid", "graph-first-party-toggle");
    var fitButton = el("button", "bi-btn", msg("graph.fit", "Fit"));
    fitButton.type = "button";
    controls.appendChild(firstPartyButton);
    controls.appendChild(fitButton);

    var typeButtons = {};
    if (edgeTypes.length) {
      var filterLabel = el("span", "bi-legend-item", msg("graph.relations", "Relations:"));
      controls.appendChild(filterLabel);
      edgeTypes.forEach(function (type) {
        var button = el("button", "bi-btn bi-edge-filter", type);
        button.type = "button";
        button.setAttribute("aria-pressed", "true");
        bindAttr(button, "title", msg("aria.toggle_relations",
          "Toggle {type} relations", { type: type }));
        controls.appendChild(button);
        typeButtons[key(type)] = button;
      });
    }
    controls.appendChild(el("div", "bi-spacer"));
    var legend = el("div", "bi-graph-legend");
    var legendItems = opts.legend
      || Object.keys(CAT_COLOR).filter(function (category) { return category !== "file"; })
        .map(function (category) { return { label: category, color: CAT_COLOR[category] }; });
    legendItems.forEach(function (itemData) {
      var item = el("span", "bi-legend-item");
      var dot = el("span", "bi-legend-dot");
      dot.style.background = itemData.color;
      item.appendChild(dot); item.appendChild(el("span", null, itemData.label));
      legend.appendChild(item);
    });
    controls.appendChild(legend);
    wrap.appendChild(controls);
    wrap.appendChild(canvas);
    wrap.appendChild(status);

    var dpr = 1, view = { scale: 1, tx: 0, ty: 0 };
    var firstPartyOnly = globalFirstPartyOnly;
    var hoveredNode = null, hoveredGroup = null, hoveredEdge = null;
    var focusedNode = null, hoverPoint = { x: 0, y: 0 };
    var userInteracted = false, stopped = false, settled = false;
    var alpha = 1, frameCount = 0, maxFrames = densityMode ? 52 : 78;
    var animationId = null, resizeId = null, hitTree = null, hitTreeItems = null, hitTreeDirty = true;
    var reducedQuery = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : null;
    var darkQuery = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
    var reducedMotion = !!(reducedQuery && reducedQuery.matches);
    var eventRemovers = [], activePointers = {}, pointerStart = null, pinch = null;
    var adjacency = {};

    function addEvent(target, type, handler, options) {
      target.addEventListener(type, handler, options || false);
      eventRemovers.push(function () { target.removeEventListener(type, handler, options || false); });
    }
    function nodeVisible(node) { return !firstPartyOnly || node.first_party; }
    function groupVisible(group) { return !firstPartyOnly || group.firstPartyCount > 0; }
    function typeEnabled(type) { return !hiddenTypes[key(type)]; }
    function edgeVisible(edge) {
      if (firstPartyOnly) {
        if (edge.aggregate) {
          if (!edge.firstPartyWeight) { return false; }
        } else if (!edge.s.first_party || !edge.t.first_party) { return false; }
      }
      for (var i = 0; i < edge.types.length; i++) {
        if (typeEnabled(edge.types[i])) { return true; }
      }
      return false;
    }
    edges.forEach(function (edge) {
      var sourceKey = key(edge.s.index), targetKey = key(edge.t.index);
      if (!adjacency[sourceKey]) { adjacency[sourceKey] = []; }
      if (!adjacency[targetKey]) { adjacency[targetKey] = []; }
      adjacency[sourceKey].push({ node: edge.t, edge: edge });
      adjacency[targetKey].push({ node: edge.s, edge: edge });
    });

    function syncDensityNodes() {
      if (!densityMode) { return; }
      groups.forEach(function (group) {
        group.nodes.forEach(function (node) {
          node.x = group.x + node._ox;
          node.y = group.y + node._oy;
        });
      });
    }
    function bounds(items) {
      var minx = Infinity, miny = Infinity, maxx = -Infinity, maxy = -Infinity;
      items.forEach(function (item) {
        if ((item.nodes ? groupVisible(item) : nodeVisible(item))) {
          var radius = finite(item.rad, 4) + 3;
          minx = Math.min(minx, item.x - radius); miny = Math.min(miny, item.y - radius);
          maxx = Math.max(maxx, item.x + radius); maxy = Math.max(maxy, item.y + radius);
        }
      });
      return isFinite(minx) ? { minx: minx, miny: miny, maxx: maxx, maxy: maxy } : null;
    }
    function fit() {
      var items = densityMode ? groups : nodes, box = bounds(items);
      if (!box) { return; }
      var width = canvas.width / dpr, canvasHeight = canvas.height / dpr;
      var pad = 54, graphWidth = Math.max(1, box.maxx - box.minx), graphHeight = Math.max(1, box.maxy - box.miny);
      view.scale = clamp(Math.min((width - pad * 2) / graphWidth, (canvasHeight - pad * 2) / graphHeight), 0.08, 2.2);
      view.tx = width / 2 - (box.minx + box.maxx) / 2 * view.scale;
      view.ty = canvasHeight / 2 - (box.miny + box.maxy) / 2 * view.scale;
      hitTreeDirty = true;
    }
    function resize(initial) {
      var width = Math.max(280, wrap.clientWidth || 900);
      dpr = clamp(finite(window.devicePixelRatio, 1), 1, 3);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      if (initial || !userInteracted) { fit(); }
      draw();
    }
    function scheduleResize() {
      if (resizeId != null || stopped) { return; }
      resizeId = requestFrame(function () {
        resizeId = null;
        if (!stopped) { resize(false); }
      });
    }
    function graphPoint(px, py) {
      return { x: (px - view.tx) / view.scale, y: (py - view.ty) / view.scale };
    }
    function screenPoint(item) {
      return { x: item.x * view.scale + view.tx, y: item.y * view.scale + view.ty };
    }
    function onScreen(item, margin) {
      var point = screenPoint(item), width = canvas.width / dpr, canvasHeight = canvas.height / dpr;
      return point.x >= -margin && point.y >= -margin
        && point.x <= width + margin && point.y <= canvasHeight + margin;
    }

    function simulationStep() {
      var tree = buildTree(simulationItems), strength = densityMode ? 460 : 720;
      simulationItems.forEach(function (item) { repelFromTree(item, tree, 0.72 * 0.72, strength * alpha); });
      var edgeCount = simulationEdges.length;
      var processCount = Math.min(edgeCount, MAX_SPRINGS_PER_STEP);
      for (var offset = 0; offset < processCount; offset++) {
        var edge = simulationEdges[(springCursor + offset) % edgeCount];
        if (!edgeVisible(edge)) { continue; }
        var dx = edge.t.x - edge.s.x, dy = edge.t.y - edge.s.y;
        var distance = Math.sqrt(dx * dx + dy * dy) || 1;
        var desired = densityMode ? 92 + Math.min(90, edge.s.rad + edge.t.rad) : 54;
        var force = clamp((distance - desired) * 0.012 * alpha, -2.2, 2.2);
        var fx = dx / distance * force, fy = dy / distance * force;
        var sourceMass = Math.sqrt(finite(edge.s.mass, 1) || 1);
        var targetMass = Math.sqrt(finite(edge.t.mass, 1) || 1);
        edge.s.vx += fx / sourceMass; edge.s.vy += fy / sourceMass;
        edge.t.vx -= fx / targetMass; edge.t.vy -= fy / targetMass;
      }
      if (edgeCount) { springCursor = (springCursor + processCount) % edgeCount; }
      simulationItems.forEach(function (item) {
        item.vx += (item.homeX - item.x) * 0.006 * alpha;
        item.vy += (item.homeY - item.y) * 0.006 * alpha;
        item.vx *= 0.82; item.vy *= 0.82;
        var speed = Math.sqrt(item.vx * item.vx + item.vy * item.vy);
        if (speed > 9) { item.vx *= 9 / speed; item.vy *= 9 / speed; }
        item.x += item.vx; item.y += item.vy;
      });
      syncDensityNodes();
      alpha *= 0.94;
      frameCount += 1;
      hitTreeDirty = true;
    }
    function stopAnimation() {
      cancelFrame(animationId); animationId = null;
    }
    function tick() {
      animationId = null;
      if (stopped || reducedMotion) { return; }
      if (alpha > 0.025 && frameCount < maxFrames) {
        simulationStep();
        if (!userInteracted && (frameCount === 1 || frameCount === 8 || frameCount === 20)) { fit(); }
        draw();
        animationId = requestFrame(tick);
      } else {
        settled = true;
        if (!userInteracted) { fit(); }
        draw();
        updateStatus();
      }
    }
    function restartSimulation(nextAlpha) {
      if (reducedMotion || stopped) { draw(); return; }
      alpha = Math.max(alpha, nextAlpha || 0.35);
      frameCount = 0; settled = false;
      if (animationId == null) { animationId = requestFrame(tick); }
    }

    function edgeSummary(edge) {
      var parts = [edge.types.join(", ")];
      if (edge.confidences.length) { parts.push("confidence " + edge.confidences.join(", ")); }
      if (edge.reasons.length) { parts.push(edge.reasons.join("; ")); }
      if (edge.w > 1) {
        parts.push(tr("count.relations", "{count} relations", null, edge.w));
      }
      return parts.join(" | ");
    }
    function nodeLabel(node) {
      if (node.label) { return String(node.label); }
      var base = node.category || "finding";
      if (node.value_type) { base += ": " + node.value_type; }
      if (node.file) { base += " in " + basename(node.file); }
      return base + " (#" + node.index + ")";
    }
    function drawArrow(edge, ink, hot) {
      if (!edge.directed) { return; }
      var dx = edge.t.x - edge.s.x, dy = edge.t.y - edge.s.y;
      var distance = Math.sqrt(dx * dx + dy * dy) || 1;
      var ux = dx / distance, uy = dy / distance, arrowSize = 5 / view.scale;
      var targetRadius = finite(edge.t.rad, 5) + 2;
      var tx = edge.t.x - ux * targetRadius, ty = edge.t.y - uy * targetRadius;
      var angle = Math.atan2(uy, ux);
      ctx.fillStyle = hot ? "rgba(109,90,230,0.90)" : ink.arrow;
      ctx.beginPath(); ctx.moveTo(tx, ty);
      ctx.lineTo(tx - arrowSize * Math.cos(angle - 0.42), ty - arrowSize * Math.sin(angle - 0.42));
      ctx.lineTo(tx - arrowSize * Math.cos(angle + 0.42), ty - arrowSize * Math.sin(angle + 0.42));
      ctx.closePath(); ctx.fill();
    }
    function drawLabel(text, sx, sy, ink) {
      var clipped = String(text || "");
      if (clipped.length > 150) { clipped = clipped.slice(0, 147) + "..."; }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.font = "12px system-ui, sans-serif";
      var width = Math.min(canvas.width / dpr - 20, ctx.measureText(clipped).width + 14);
      var x = clamp(sx + 10, 5, canvas.width / dpr - width - 5);
      var y = clamp(sy - 24, 5, canvas.height / dpr - 25);
      ctx.fillStyle = ink.labelbg; ctx.fillRect(x, y, width, 22);
      ctx.fillStyle = ink.label; ctx.fillText(clipped, x + 7, y + 15, width - 12);
    }
    function currentDetailMode() { return !densityMode || view.scale >= DETAIL_SCALE; }
    function visibleDrawingEdges() {
      if (densityMode && !currentDetailMode()) { return groupEdges; }
      if (!densityMode) { return edges; }
      if (focusedNode) {
        var detailEdges = [], seen = {};
        (adjacency[key(focusedNode.index)] || []).forEach(function (choice) {
          var edge = choice.edge, edgeKey = key(edge.order);
          if (!seen[edgeKey]) { seen[edgeKey] = true; detailEdges.push(edge); }
        });
        return groupEdges.concat(detailEdges);
      }
      return groupEdges;
    }
    function draw() {
      if (stopped) { return; }
      var ink = themeInk(), width = canvas.width / dpr, canvasHeight = canvas.height / dpr;
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.setTransform(dpr * view.scale, 0, 0, dpr * view.scale, dpr * view.tx, dpr * view.ty);
      ctx.lineCap = "round";
      var drawingEdges = visibleDrawingEdges();
      drawingEdges.forEach(function (edge) {
        if (!edgeVisible(edge)) { return; }
        var hot = hoveredEdge === edge || (hoveredNode && (edge.s === hoveredNode || edge.t === hoveredNode));
        ctx.strokeStyle = hot ? "rgba(109,90,230,0.78)" : ink.edge;
        ctx.lineWidth = (hot ? 1.8 : Math.min(2.5, 0.65 + Math.log(edge.w + 1) * 0.45)) / view.scale;
        ctx.beginPath(); ctx.moveTo(edge.s.x, edge.s.y); ctx.lineTo(edge.t.x, edge.t.y); ctx.stroke();
        drawArrow(edge, ink, hot);
      });

      if (densityMode && !currentDetailMode()) {
        groups.forEach(function (group) {
          if (!groupVisible(group) || !onScreen(group, 60)) { return; }
          var dim = firstPartyOnly && !group.firstPartyCount;
          ctx.globalAlpha = dim ? 0.25 : 0.88;
          ctx.beginPath(); ctx.arc(group.x, group.y, group.rad, 0, Math.PI * 2);
          ctx.fillStyle = catColor(group.category); ctx.fill();
          ctx.lineWidth = (group.confirmed ? 2.4 : 1) / view.scale;
          ctx.strokeStyle = group.confirmed ? "#16a34a" : "rgba(255,255,255,0.65)"; ctx.stroke();
          ctx.globalAlpha = 1;
        });
      } else {
        nodes.forEach(function (node) {
          if (!nodeVisible(node) || !onScreen(node, 25)) { return; }
          var dim = node.noise && !node.confirmed;
          ctx.globalAlpha = dim ? 0.38 : 1;
          ctx.beginPath(); ctx.arc(node.x, node.y, node.rad, 0, Math.PI * 2);
          ctx.fillStyle = catColor(node.category); ctx.fill();
          if (node.confirmed) {
            ctx.lineWidth = 2 / view.scale; ctx.strokeStyle = "#16a34a"; ctx.stroke();
          }
          ctx.globalAlpha = 1;
        });
      }

      var highlighted = hoveredNode || focusedNode;
      if (highlighted && nodeVisible(highlighted)) {
        ctx.beginPath(); ctx.arc(highlighted.x, highlighted.y, highlighted.rad + 3 / view.scale, 0, Math.PI * 2);
        ctx.lineWidth = 2.2 / view.scale; ctx.strokeStyle = ink.focus; ctx.stroke();
        var highlightedScreen = screenPoint(highlighted);
        drawLabel(nodeLabel(highlighted), highlightedScreen.x, highlightedScreen.y, ink);
      } else if (hoveredGroup && groupVisible(hoveredGroup)) {
        var groupScreen = screenPoint(hoveredGroup);
        drawLabel(tr("graph.group_findings", "{label} | {count} findings",
          { label: hoveredGroup.label }, hoveredGroup.nodes.length),
          groupScreen.x, groupScreen.y, ink);
      } else if (hoveredEdge) {
        drawLabel(edgeSummary(hoveredEdge), hoverPoint.x, hoverPoint.y, ink);
      }
    }

    function hitItems() {
      return densityMode && !currentDetailMode() ? groups : nodes;
    }
    function ensureHitTree() {
      var items = hitItems();
      if (hitTreeDirty || hitTreeItems !== items) {
        hitTree = buildTree(items); hitTreeItems = items; hitTreeDirty = false;
      }
      return hitTree;
    }
    function itemAt(px, py) {
      var point = graphPoint(px, py), detail = currentDetailMode();
      var predicate = detail ? nodeVisible : groupVisible;
      var best = nearestInTree(ensureHitTree(), point.x, point.y, 8 / view.scale,
        predicate, { item: null, d2: Infinity });
      return best.item;
    }
    function distanceToSegment(point, source, target) {
      var dx = target.x - source.x, dy = target.y - source.y;
      var length2 = dx * dx + dy * dy;
      if (!length2) { return Infinity; }
      var t = clamp(((point.x - source.x) * dx + (point.y - source.y) * dy) / length2, 0, 1);
      var x = source.x + t * dx, y = source.y + t * dy;
      dx = point.x - x; dy = point.y - y;
      return Math.sqrt(dx * dx + dy * dy);
    }
    function edgeAt(px, py) {
      var candidates = visibleDrawingEdges();
      if (candidates.length > 8000) { return null; }
      var point = graphPoint(px, py), threshold = 5 / view.scale, best = null, bestDistance = threshold;
      candidates.forEach(function (edge) {
        if (!edgeVisible(edge)) { return; }
        var distance = distanceToSegment(point, edge.s, edge.t);
        if (distance < bestDistance) { bestDistance = distance; best = edge; }
      });
      return best;
    }
    function updateStatus(message) {
      status.setAttribute("data-settled", settled || reducedMotion ? "true" : "false");
      if (message) {
        if (BI.i18n && BI.i18n.bindMessage) { BI.i18n.bindMessage(liveText, message); }
        else { liveText.textContent = String(message); }
        return;
      }
      var visibleNodes = firstPartyOnly
        ? nodes.filter(function (node) { return node.first_party; }).length : nodes.length;
      var enabledRelations = edges.filter(edgeVisible).length;
      var stable = settled || reducedMotion;
      var statusMessage = densityMode
        ? msg(stable ? "graph.status_density" : "graph.status_density_refining",
          stable
            ? "Density view: {nodes} connected findings in {groups} semantic groups. "
              + "Zoom to inspect nodes; keyboard navigation always covers individual findings. "
              + "{relations} visible relations."
            : "Density view: {nodes} connected findings in {groups} semantic groups. "
              + "Zoom to inspect nodes; keyboard navigation always covers individual findings. "
              + "{relations} visible relations; layout refining.",
          { nodes: BI.fmt.num(visibleNodes), groups: BI.fmt.num(groups.length),
            relations: BI.fmt.num(enabledRelations) })
        : msg(stable ? "graph.status" : "graph.status_refining",
          stable
            ? "{nodes} connected findings. {relations} visible relations."
            : "{nodes} connected findings. {relations} visible relations; layout refining.",
          { nodes: BI.fmt.num(visibleNodes), relations: BI.fmt.num(enabledRelations) });
      if (BI.i18n && BI.i18n.bindMessage) { BI.i18n.bindMessage(liveText, statusMessage); }
      else { liveText.textContent = String(statusMessage); }
    }
    function setFocused(node, announce) {
      if (!node || !nodeVisible(node)) { return; }
      focusedNode = node;
      bindAttr(canvas, "aria-label", msg("aria.graph_focused",
        "Focused {node}. Use arrow keys for related findings and Enter to open.",
        { node: nodeLabel(node) }));
      if (announce) {
        updateStatus(msg("graph.focused", "Focused {node}", { node: nodeLabel(node) }));
      }
      draw();
    }
    function nextVisibleNode(current, direction) {
      var start = current ? nodes.indexOf(current) : (direction > 0 ? -1 : 0);
      for (var offset = 1; offset <= nodes.length; offset++) {
        var index = (start + direction * offset + nodes.length) % nodes.length;
        if (nodeVisible(nodes[index])) { return nodes[index]; }
      }
      return null;
    }
    function directionalNeighbor(current, code) {
      if (!current) { return nextVisibleNode(null, 1); }
      var desired = code === "ArrowLeft" ? { x: -1, y: 0 }
        : (code === "ArrowRight" ? { x: 1, y: 0 }
          : (code === "ArrowUp" ? { x: 0, y: -1 } : { x: 0, y: 1 }));
      var choices = adjacency[key(current.index)] || [], best = null, bestScore = -Infinity;
      choices.forEach(function (choice) {
        if (!nodeVisible(choice.node) || !edgeVisible(choice.edge)) { return; }
        var dx = choice.node.x - current.x, dy = choice.node.y - current.y;
        var distance = Math.sqrt(dx * dx + dy * dy) || 1;
        var score = (dx / distance * desired.x + dy / distance * desired.y) * 4 - Math.log(distance + 1) * 0.1;
        if (score > bestScore) { bestScore = score; best = choice.node; }
      });
      if (best && bestScore > -0.35) { return best; }
      return nextVisibleNode(current, code === "ArrowLeft" || code === "ArrowUp" ? -1 : 1);
    }
    function focusGroup(group) {
      if (!group || !group.nodes.length) { return; }
      userInteracted = true;
      view.scale = Math.max(view.scale, DETAIL_SCALE + 0.2);
      view.tx = canvas.width / dpr / 2 - group.x * view.scale;
      view.ty = canvas.height / dpr / 2 - group.y * view.scale;
      hitTreeDirty = true;
      var node = group.nodes.filter(nodeVisible)[0];
      if (node) { setFocused(node, true); }
      else { draw(); }
    }
    function activateAt(px, py) {
      var item = itemAt(px, py);
      if (!item) { return; }
      if (item.nodes) { focusGroup(item); return; }
      setFocused(item, true);
      if (opts.onNodeClick) { opts.onNodeClick(item.index); }
    }

    function pointerCoordinates(event) {
      var rect = canvas.getBoundingClientRect();
      return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    }
    function pointerValues() {
      return Object.keys(activePointers).map(function (id) { return activePointers[id]; });
    }
    function onPointerDown(event) {
      if (event.button != null && event.button !== 0) { return; }
      var point = pointerCoordinates(event);
      activePointers[key(event.pointerId)] = point;
      pointerStart = { x: point.x, y: point.y, moved: false, id: event.pointerId };
      userInteracted = true;
      if (canvas.setPointerCapture) {
        try { canvas.setPointerCapture(event.pointerId); } catch (ignore) { /* capture is best effort */ }
      }
      var pointers = pointerValues();
      if (pointers.length === 2) {
        var dx = pointers[1].x - pointers[0].x, dy = pointers[1].y - pointers[0].y;
        pinch = { distance: Math.sqrt(dx * dx + dy * dy) || 1,
          midpoint: { x: (pointers[0].x + pointers[1].x) / 2, y: (pointers[0].y + pointers[1].y) / 2 } };
      }
      event.preventDefault();
    }
    function onPointerMove(event) {
      var point = pointerCoordinates(event), safeId = key(event.pointerId);
      if (activePointers[safeId]) {
        var prior = activePointers[safeId];
        activePointers[safeId] = point;
        if (pointerStart && (Math.abs(point.x - pointerStart.x) > 4 || Math.abs(point.y - pointerStart.y) > 4)) {
          pointerStart.moved = true;
        }
        var pointers = pointerValues();
        if (pointers.length >= 2) {
          var dx = pointers[1].x - pointers[0].x, dy = pointers[1].y - pointers[0].y;
          var distance = Math.sqrt(dx * dx + dy * dy) || 1;
          var midpoint = { x: (pointers[0].x + pointers[1].x) / 2,
            y: (pointers[0].y + pointers[1].y) / 2 };
          if (pinch) {
            var before = graphPoint(pinch.midpoint.x, pinch.midpoint.y);
            view.scale = clamp(view.scale * distance / pinch.distance, 0.06, 8);
            view.tx = midpoint.x - before.x * view.scale;
            view.ty = midpoint.y - before.y * view.scale;
          }
          pinch = { distance: distance, midpoint: midpoint };
        } else {
          view.tx += point.x - prior.x; view.ty += point.y - prior.y;
        }
        hitTreeDirty = true; draw(); event.preventDefault(); return;
      }
      if (event.pointerType && event.pointerType !== "mouse") { return; }
      var item = itemAt(point.x, point.y);
      hoveredNode = item && !item.nodes ? item : null;
      hoveredGroup = item && item.nodes ? item : null;
      hoveredEdge = item ? null : edgeAt(point.x, point.y);
      hoverPoint = point;
      canvas.style.cursor = item || hoveredEdge ? "pointer" : "grab";
      draw();
    }
    function onPointerUp(event) {
      var safeId = key(event.pointerId), point = pointerCoordinates(event);
      delete activePointers[safeId];
      if (canvas.releasePointerCapture) {
        try { canvas.releasePointerCapture(event.pointerId); } catch (ignore) { /* already released */ }
      }
      if (pointerStart && pointerStart.id === event.pointerId && !pointerStart.moved && !pinch) {
        activateAt(point.x, point.y);
      }
      if (pointerValues().length < 2) { pinch = null; }
      if (!pointerValues().length) { pointerStart = null; }
      event.preventDefault();
    }
    function onWheel(event) {
      var point = pointerCoordinates(event), before = graphPoint(point.x, point.y);
      var factor = event.deltaY < 0 ? 1.12 : 0.893;
      userInteracted = true;
      view.scale = clamp(view.scale * factor, 0.06, 8);
      view.tx = point.x - before.x * view.scale;
      view.ty = point.y - before.y * view.scale;
      hitTreeDirty = true; draw(); event.preventDefault();
    }
    function onKeyDown(event) {
      var code = event.key;
      if (code === "ArrowLeft" || code === "ArrowRight" || code === "ArrowUp" || code === "ArrowDown") {
        event.preventDefault(); setFocused(directionalNeighbor(focusedNode, code), true); return;
      }
      if (code === "Home" || code === "End") {
        event.preventDefault(); setFocused(nextVisibleNode(null, code === "Home" ? 1 : -1), true); return;
      }
      if ((code === "Enter" || code === " ") && focusedNode) {
        event.preventDefault();
        if (opts.onNodeClick) { opts.onNodeClick(focusedNode.index); }
      }
      if (code === "+" || code === "=") {
        event.preventDefault(); view.scale = clamp(view.scale * 1.2, 0.06, 8); hitTreeDirty = true; draw();
      } else if (code === "-") {
        event.preventDefault(); view.scale = clamp(view.scale / 1.2, 0.06, 8); hitTreeDirty = true; draw();
      }
    }

    function applyFirstParty(value) {
      firstPartyOnly = !!value;
      firstPartyButton.classList.toggle("on", firstPartyOnly);
      firstPartyButton.setAttribute("aria-pressed", firstPartyOnly ? "true" : "false");
      if (focusedNode && !nodeVisible(focusedNode)) { focusedNode = nextVisibleNode(null, 1); }
      hitTreeDirty = true; updateStatus(); restartSimulation(0.28); draw();
    }
    firstPartyButton.setAttribute("aria-pressed", "false");
    addEvent(firstPartyButton, "click", function () {
      globalFirstPartyOnly = !firstPartyOnly;
      live.slice().forEach(function (handle) { handle.setFirstPartyOnly(globalFirstPartyOnly); });
    });
    addEvent(fitButton, "click", function () { userInteracted = false; fit(); draw(); });
    edgeTypes.forEach(function (type) {
      var button = typeButtons[key(type)];
      addEvent(button, "click", function () {
        var safeType = key(type);
        hiddenTypes[safeType] = !hiddenTypes[safeType];
        button.classList.toggle("on", !hiddenTypes[safeType]);
        button.setAttribute("aria-pressed", hiddenTypes[safeType] ? "false" : "true");
        hitTreeDirty = true; updateStatus(); restartSimulation(0.32); draw();
      });
      button.classList.add("on");
    });
    addEvent(canvas, "pointerdown", onPointerDown);
    addEvent(canvas, "pointermove", onPointerMove);
    addEvent(canvas, "pointerup", onPointerUp);
    addEvent(canvas, "pointercancel", onPointerUp);
    addEvent(canvas, "wheel", onWheel, { passive: false });
    addEvent(canvas, "keydown", onKeyDown);
    addEvent(canvas, "focus", function () {
      if (!focusedNode) { setFocused(nextVisibleNode(null, 1), false); }
      draw();
    });
    addEvent(canvas, "blur", function () { hoveredNode = null; hoveredGroup = null; hoveredEdge = null; draw(); });
    addEvent(window, "resize", scheduleResize);
    addEvent(window, "bundleinspector:localechange", function () { updateStatus(); draw(); });

    var removeReducedListener = mediaListen(reducedQuery, function (event) {
      reducedMotion = !!event.matches;
      if (reducedMotion) { stopAnimation(); settled = true; }
      else { restartSimulation(0.35); }
      updateStatus(); draw();
    });
    var removeDarkListener = mediaListen(darkQuery, draw);
    var themeObserver = window.MutationObserver ? new MutationObserver(function () { draw(); }) : null;
    if (themeObserver) {
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }
    var resizeObserver = window.ResizeObserver ? new ResizeObserver(scheduleResize) : null;
    if (resizeObserver) { resizeObserver.observe(wrap); }

    var handle = {
      element: wrap,
      setFirstPartyOnly: function (value) { applyFirstParty(value); },
      destroy: function () {
        if (stopped) { return; }
        stopped = true; stopAnimation(); cancelFrame(resizeId); resizeId = null;
        eventRemovers.splice(0).forEach(function (remove) { remove(); });
        removeReducedListener(); removeDarkListener();
        if (themeObserver) { themeObserver.disconnect(); }
        if (resizeObserver) { resizeObserver.disconnect(); }
        activePointers = {}; hitTree = null; hitTreeItems = null;
        var index = live.indexOf(handle);
        if (index >= 0) { live.splice(index, 1); }
      },
    };
    live.push(handle);
    applyFirstParty(firstPartyOnly);
    resize(true);
    if (reducedMotion) {
      settled = true; updateStatus(); draw();
    } else {
      updateStatus();
      if (animationId == null) { animationId = requestFrame(tick); }
    }
    return handle;
  };
})(window.BI = window.BI || {});
