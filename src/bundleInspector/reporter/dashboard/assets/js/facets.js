/*
 * BundleInspector dashboard - faceted filtering (BI.facets). Precomputed facet index arrays (from the
 * view model's Island 2) become Uint32Array bitsets; a selection is AND across dimensions, OR within a
 * dimension - a few word-wise ops, sub-millisecond for tens of thousands of findings.
 */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var FA = BI.facets = BI.facets || {};
  var nextGroupId = 0;
  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }
  function displayValue(dimension, value) {
    var raw = String(value == null ? "unknown" : value);
    var normalized = raw.toLowerCase().replace(/-/g, "_");
    var key = null, fallback = raw.replace(/_/g, " ");
    if (dimension === "severity") { key = "severity." + normalized; }
    else if (dimension === "tag" && value === "decoded-base64") {
      return msg("filter.decoded_base64", "Found in decoded text");
    }
    else if (dimension === "category") { key = "category." + normalized; }
    else if (dimension === "confidence") { key = "confidence." + normalized; }
    else if (dimension === "first_party" || dimension === "party") {
      if (normalized === "true" || normalized === "first_party") {
        key = "party.first_party"; fallback = "First-party";
      } else if (normalized === "false" || normalized === "third_party") {
        key = "party.third_party"; fallback = "Third-party";
      } else { key = "party.unknown"; fallback = "Unknown"; }
    } else if (["review_state", "confirmed", "status"].indexOf(dimension) >= 0) {
      key = "status." + normalized;
    } else if (dimension === "static_runtime") { key = "runtime." + normalized; }
    else if (dimension === "sensitive_hidden") {
      key = normalized === "true" ? "sensitivity.hidden" : "sensitivity.visible";
      fallback = normalized === "true" ? "Hidden" : "Visible";
    }
    return key ? msg(key, fallback) : raw;
  }

  function mask(total) { return new Uint32Array(Math.max(1, Math.ceil(total / 32))); }
  function setBit(m, i) { m[i >> 5] |= (1 << (i & 31)); }
  function orInto(d, s) { for (var w = 0; w < d.length; w++) { d[w] |= s[w]; } }
  function andInto(d, s) { for (var w = 0; w < d.length; w++) { d[w] &= s[w]; } }
  function full(total) { var m = mask(total); for (var i = 0; i < total; i++) { setBit(m, i); } return m; }
  function toIndexes(m, total) {
    var out = [];
    for (var i = 0; i < total; i++) { if (m[i >> 5] & (1 << (i & 31))) { out.push(i); } }
    return out;
  }

  // total = number of findings; facetMap = { dim: { value: [index,...] } }. baseIndexes (optional)
  // restricts every result to that universe (used by category-scoped views B/C/D/E).
  FA.engine = function (total, facetMap, baseIndexes) {
    var bits = {};
    Object.keys(facetMap || {}).forEach(function (dim) {
      bits[dim] = {};
      Object.keys(facetMap[dim]).forEach(function (val) {
        var m = mask(total);
        facetMap[dim][val].forEach(function (i) { if (i >= 0 && i < total) { setBit(m, i); } });
        bits[dim][val] = m;
      });
    });
    var base = null;
    if (baseIndexes) {
      base = mask(total);
      baseIndexes.forEach(function (i) { if (i >= 0 && i < total) { setBit(base, i); } });
    }
    return {
      apply: function (selected) {
        var result = base ? base.slice() : full(total);
        Object.keys(selected || {}).forEach(function (dim) {
          var vals = selected[dim];
          if (!vals || !vals.length || !bits[dim]) { return; }
          var dimMask = mask(total);
          vals.forEach(function (v) { if (bits[dim][v]) { orInto(dimMask, bits[dim][v]); } });
          andInto(result, dimMask);
        });
        return toIndexes(result, total);
      },
    };
  };

  // dims: [{key, label}]; facetMap = model.facets; onChange(indexArray, selected). baseSet (optional
  // Set of allowed indexes) restricts the displayed values/counts to the current view.
  FA.bar = function (dims, facetMap, engine, onChange, baseSet, options) {
    options = options || {};
    var selected = {};
    Object.keys(options.initial || {}).forEach(function (key) {
      selected[key] = (options.initial[key] || []).slice();
    });
    var bar = el("div", "bi-facets");
    bindAttr(bar, "aria-label", options.label || msg("filter.finding_filters", "Finding filters"));

    function emit() { onChange(engine.apply(selected), selected); }
    function countOf(dim, val) {
      var arr = facetMap[dim][val] || [];
      return baseSet ? arr.filter(function (i) { return baseSet.has(i); }).length : arr.length;
    }

    dims.forEach(function (dim) {
      var values = (facetMap[dim.key] ? Object.keys(facetMap[dim.key]) : [])
        .filter(function (v) { return countOf(dim.key, v) > 0; });
      if (!values.length) { return; }
      values.sort(function (a, b) { return countOf(dim.key, b) - countOf(dim.key, a); });
      var group = el("div", "bi-facet-group");
      group.setAttribute("role", "group");
      var label = el("div", "bi-facet-label", dim.label);
      label.id = "bi-facet-group-" + (++nextGroupId);
      group.setAttribute("aria-labelledby", label.id);
      group.appendChild(label);
      var chips = el("div", "bi-facet-chips");
      values.forEach(function (val) {
        var isOn = (selected[dim.key] || []).indexOf(val) >= 0;
        var shownValue = dim.valueLabel ? dim.valueLabel(val) : displayValue(dim.key, val);
        var chip = el("button", "bi-facet-chip" + (isOn ? " on" : ""));
        chip.type = "button";
        chip.setAttribute("aria-pressed", isOn ? "true" : "false");
        var valueCount = countOf(dim.key, val);
        bindAttr(chip, "aria-label", msg("aria.facet_value",
          "{dimension}: {value}, {count} findings",
          { dimension: dim.label, value: shownValue }, valueCount));
        chip.setAttribute("data-dimension", dim.key);
        chip.setAttribute("data-value", val);
        chip.appendChild(el("span", null, shownValue));
        chip.appendChild(el("span", "bi-facet-cnt", String(countOf(dim.key, val))));
        chip.addEventListener("click", function () {
          var set = selected[dim.key] || (selected[dim.key] = []);
          var at = set.indexOf(val);
          if (at >= 0) { set.splice(at, 1); chip.classList.remove("on"); }
          else { set.push(val); chip.classList.add("on"); }
          chip.setAttribute("aria-pressed", at >= 0 ? "false" : "true");
          if (!set.length) { delete selected[dim.key]; }
          emit();
        });
        chips.appendChild(chip);
      });
      group.appendChild(chips);
      bar.appendChild(group);
    });

    var clear = el("button", "bi-btn bi-facet-clear", msg("filter.clear", "Clear filters"));
    clear.type = "button";
    clear.addEventListener("click", function () {
      selected = {};
      var on = bar.querySelectorAll(".bi-facet-chip.on");
      for (var i = 0; i < on.length; i++) {
        on[i].classList.remove("on");
        on[i].setAttribute("aria-pressed", "false");
      }
      emit();
    });
    bar.appendChild(clear);

    return {
      element: bar,
      selected: function () {
        var copy = {};
        Object.keys(selected).forEach(function (key) { copy[key] = selected[key].slice(); });
        return copy;
      },
      setSelection: function (next) {
        selected = {};
        Object.keys(next || {}).forEach(function (key) { selected[key] = (next[key] || []).slice(); });
        Array.prototype.forEach.call(bar.querySelectorAll(".bi-facet-chip"), function (chip) {
          var active = (selected[chip.getAttribute("data-dimension")] || [])
            .indexOf(chip.getAttribute("data-value")) >= 0;
          chip.classList.toggle("on", active);
          chip.setAttribute("aria-pressed", active ? "true" : "false");
        });
        emit();
      },
      clear: function () { clear.click(); },
    };
  };
})(window.BI = window.BI || {});
