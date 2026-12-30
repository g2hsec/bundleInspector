/*
 * BundleInspector dashboard - reconstructed requests (BI.request).
 *
 * The drawer request section (F02 §15.2), the base URL definition section (F03 §12), the
 * decoded-base64 source section (F04 §11) and the attack-surface request table with its export
 * (F02 §15.3). Every request text is rendered in Python (reporter/poc.py) and read from the view
 * model's `fragment.request`: this file selects, restyles and copies those texts and never builds
 * a request itself. `poc.restyle_rendered` is the executable reference for the placeholder-style
 * replacement. Raw values are only ever written with textContent.
 */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var R = BI.request = BI.request || {};

  var FORMATS = ["http", "curl", "fetch", "powershell"];
  var FORMAT_NAMES = { http: "HTTP", curl: "curl", fetch: "fetch", powershell: "PowerShell" };
  var STYLES = ["braces", "fuzz", "angle"];
  var STYLE_NAMES = { braces: "{{name}}", fuzz: "FUZZ", angle: "<name>" };
  var EXPORT_FORMATS = ["curl", "http", "json"];
  var ESTIMATED_BASIS = "base_candidate";
  // README §4.3. A basis the table does not know ranks just before the estimated candidates.
  var BASIS_RANK = {
    literal: 1, static_binding: 2, module_export: 3, member_path: 4, client_config: 5,
    page_location: 6, page_relative: 7, worker_relative: 8, user_base_url: 9, base_candidate: 11,
  };
  var UNKNOWN_BASIS_RANK = 10;
  var MAX_URLS = 16;
  var CONFIDENCE_RANK = { high: 0, medium: 1, low: 2 };
  var PAGE_SIZE = 200;
  var BACKSLASH = String.fromCharCode(92);
  // PowerShell reads the typographic single quotes as quote characters too.
  var POWERSHELL_QUOTES = new RegExp("['" + String.fromCharCode(0x2018, 0x2019, 0x201a, 0x201b) + "]", "g");
  // Line terminators, JavaScript's included, so an export comment cannot start a new line.
  var LINE_BREAKS = new RegExp("[" + String.fromCharCode(10, 13, 0x2028, 0x2029) + "]+", "g");
  // The format and placeholder style last chosen, shared by every request view on the page.
  var prefs = { format: "curl", style: "braces", exportFormat: "curl" };

  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }
  function bindText(node, message) {
    if (BI.i18n && BI.i18n.bindMessage) { BI.i18n.bindMessage(node, message); }
    else { node.textContent = String(message); }
    return node;
  }
  function list(value) { return Array.isArray(value) ? value : []; }
  function isText(value) { return typeof value === "string"; }
  function replaceAll(text, search, replacement) {
    return search ? text.split(search).join(replacement) : text;
  }

  // ------------------------------------------------------------------ selection and restyling

  // Target ids whose URLs are preferred. The target-scope selector replaces this function; with
  // no preference the first established URL is selected.
  R.preferredTargets = function () { return []; };

  R.isEstimated = function (item) { return Boolean(item) && item.basis === ESTIMATED_BASIS; };

  // Mirrors poc.select_url_index: -1 selects the template. An estimated base candidate is never
  // selected by default; the operator chooses it deliberately.
  R.selectUrl = function (urls, preferred) {
    urls = list(urls);
    var wanted = list(preferred), established = [];
    urls.forEach(function (item, index) {
      if (item && !R.isEstimated(item)) { established.push(index); }
    });
    if (wanted.length) {
      for (var i = 0; i < established.length; i++) {
        var ids = list(urls[established[i]].target_ids);
        if (ids.some(function (id) { return wanted.indexOf(id) >= 0; })) { return established[i]; }
      }
    }
    return established.length ? established[0] : -1;
  };

  // Mirrors poc.order_absolute_urls: basis rank, then page URL, then URL, capped at 16.
  R.orderUrls = function (urls) {
    function rank(item) {
      return Object.prototype.hasOwnProperty.call(BASIS_RANK, item.basis)
        ? BASIS_RANK[item.basis] : UNKNOWN_BASIS_RANK;
    }
    function compare(left, right) { return left < right ? -1 : (left > right ? 1 : 0); }
    return list(urls).filter(function (item) {
      return item && typeof item === "object" && isText(item.url) && item.url;
    }).sort(function (a, b) {
      return (rank(a) - rank(b)) || compare(a.page_url || "", b.page_url || "") || compare(a.url, b.url);
    }).slice(0, MAX_URLS);
  };

  R.styledToken = function (token, style) {
    if (style === "fuzz") { return "FUZZ"; }
    if (style === "angle") {
      var inner = token.slice(0, 2) === "{{" && token.slice(-2) === "}}" ? token.slice(2, -2) : token;
      return "<" + inner + ">";
    }
    return token;
  };

  // How `fmt` spells `text` inside one of its quoted strings (poc._escape_for).
  function escapeFor(fmt, text) {
    if (fmt === "curl") { return replaceAll(text, "'", "'" + BACKSLASH + "''"); }
    if (fmt === "fetch") { return JSON.stringify(text).slice(1, -1); }
    if (fmt === "powershell") {
      return text.replace(POWERSHELL_QUOTES, function (quote) { return quote + quote; });
    }
    return text;
  }

  // poc.restyle_rendered orders tokens longest first, then by code point.
  function compareTokens(a, b) {
    var left = Array.from(a), right = Array.from(b);
    if (left.length !== right.length) { return right.length - left.length; }
    for (var i = 0; i < left.length; i++) {
      var delta = left[i].codePointAt(0) - right[i].codePointAt(0);
      if (delta) { return delta; }
    }
    return 0;
  }

  // poc.restyle_rendered: each token in the spelling `fmt` gives it, longest first.
  R.restyle = function (text, fmt, tokens, style) {
    if (!style || style === "braces") { return text; }
    var unique = list(tokens).filter(function (token, index, all) {
      return isText(token) && token && all.indexOf(token) === index;
    }).sort(compareTokens);
    unique.forEach(function (token) {
      text = replaceAll(text, escapeFor(fmt, token), escapeFor(fmt, R.styledToken(token, style)));
    });
    return text;
  };

  function requestTokens(request) {
    return list(request.placeholders).map(function (item) { return item && item.token; }).filter(isText);
  }

  // A request text as shown and copied: a chosen Ext.Direct action filled in, then the style.
  function present(text, fmt, request, style, action) {
    var tokens = requestTokens(request);
    if (action) {
      var json = Boolean(request.body) && request.body.kind === "json";
      [["{{action}}", action.action], ["{{method}}", action.method]].forEach(function (pair) {
        var value = json ? JSON.stringify(String(pair[1])).slice(1, -1) : String(pair[1]);
        text = replaceAll(text, escapeFor(fmt, pair[0]), escapeFor(fmt, value));
      });
      tokens = tokens.filter(function (token) { return token !== "{{action}}" && token !== "{{method}}"; });
    }
    return R.restyle(text, fmt, tokens, style);
  }
  R.present = present;

  function urlOf(request, index) {
    var urls = list(request.urls);
    if (index >= 0 && urls[index]) { return urls[index].request_url || urls[index].url; }
    return request.template_request_url || request.template || "";
  }

  function formatsOf(request, index) {
    var urls = list(request.urls);
    var formats = index >= 0 && urls[index] ? urls[index].formats : request.formats_template;
    return formats && typeof formats === "object" ? formats : null;
  }

  function weakestConfidence(confidence) {
    var weakest = null;
    Object.keys(confidence || {}).forEach(function (key) {
      var value = confidence[key];
      if (Object.prototype.hasOwnProperty.call(CONFIDENCE_RANK, value)
          && (weakest === null || CONFIDENCE_RANK[value] > CONFIDENCE_RANK[weakest])) {
        weakest = value;
      }
    });
    return weakest;
  }

  // ------------------------------------------------------------------ labels

  function confidenceLabel(value) {
    return BI.i18n && Object.prototype.hasOwnProperty.call(CONFIDENCE_RANK, value)
      ? BI.i18n.enumMessage("confidence", value) : String(value == null ? "-" : value);
  }

  function basisLabel(basis) {
    var labels = {
      literal: msg("request.basis.literal", "Absolute URL in code"),
      static_binding: msg("request.basis.static_binding", "Static binding"),
      module_export: msg("request.basis.module_export", "Module export"),
      member_path: msg("request.basis.member_path", "Static member path"),
      client_config: msg("request.basis.client_config", "HTTP client base URL"),
      page_location: msg("request.basis.page_location", "Page location"),
      page_relative: msg("request.basis.page_relative", "Relative to the page"),
      worker_relative: msg("request.basis.worker_relative", "Relative to the worker script"),
      user_base_url: msg("request.basis.user_base_url", "Base URL given to analyze"),
      base_candidate: msg("request.basis.base_candidate", "Estimated base candidate"),
    };
    return labels[basis] || String(basis || "-");
  }

  function sourceLabel(source) {
    var labels = {
      literal: msg("request.source.literal", "Literal"),
      binding: msg("request.source.binding", "Variable"),
      module_export: msg("request.source.module_export", "Module export"),
      member_path: msg("request.source.member_path", "Member path"),
      caller_argument: msg("request.source.caller_argument", "Caller argument"),
      "default": msg("request.source.default", "Default"),
      assumed: msg("request.source.assumed", "Assumed"),
      unresolved: msg("request.source.unresolved", "Not resolved"),
      added_by_generator: msg("request.source.added_by_generator", "Added by the generator"),
    };
    return labels[source] || String(source || "-");
  }

  function bodyKindLabel(kind) {
    var labels = {
      none: msg("request.body_kind.none", "None"),
      json: msg("request.body_kind.json", "JSON"),
      text: msg("request.body_kind.text", "Text"),
      urlencoded: msg("request.body_kind.urlencoded", "URL-encoded form"),
      form: msg("request.body_kind.form", "Multipart form"),
      unknown: msg("request.body_kind.unknown", "Unknown"),
    };
    return labels[kind] || String(kind || "-");
  }

  function confidenceAxisLabel(axis) {
    var labels = {
      method: msg("request.axis.method", "Method"),
      url: msg("request.axis.url", "URL"),
      headers: msg("request.axis.headers", "Headers"),
      body: msg("request.axis.body", "Body"),
      overall: msg("request.axis.overall", "Request"),
    };
    return labels[axis] || String(axis);
  }

  function reasonLabel(reason) {
    reason = String(reason || "");
    var parameter = /^parameter_of:(.+)#([0-9]+)$/.exec(reason);
    if (parameter) {
      return msg("request.reason.parameter_of", "Parameter {position} of {name} (the caller supplies it)", {
        position: Number(parameter[2]) + 1, name: parameter[1],
      });
    }
    var shape = /^legacy_query_shape:(.+)$/.exec(reason);
    if (shape) {
      return msg("request.reason.query_shape", "Query value of type {type}", { type: shape[1] });
    }
    var labels = {
      unresolved: msg("request.reason.unresolved", "A value the analysis did not resolve"),
      unresolved_binding: msg("request.reason.unresolved_binding", "A variable the analysis did not resolve"),
      page_origin_unknown: msg("request.reason.page_origin_unknown", "The origin of the executing page"),
      page_scheme_unknown: msg("request.reason.page_scheme_unknown", "The scheme of the executing page"),
      document_base_unknown: msg("request.reason.document_base_unknown",
        "The base URL of the executing document"),
      body_unresolved: msg("request.reason.body_unresolved", "A request body the analysis did not resolve"),
      legacy_dynamic_segment: msg("request.reason.legacy_dynamic_segment", "A dynamic URL segment"),
      call_result: msg("request.reason.call_result", "The result of a call"),
      external_value: msg("request.reason.external_value", "A value another script or the page provides"),
      dynamic_expression: msg("request.reason.dynamic_expression", "An expression that depends on runtime values"),
      written_elsewhere: msg("request.reason.written_elsewhere", "A value the code also writes elsewhere"),
      member_path_last_write_unknown: msg("request.reason.last_write_unknown",
        "A value several files write; which one writes last is not known"),
      conditional_value: msg("request.reason.conditional_value", "One of several values, depending on a condition"),
      dynamic_scope: msg("request.reason.dynamic_scope", "A variable that eval or with may change"),
      accessor: msg("request.reason.accessor", "The result of a getter"),
      form_element: msg("request.reason.form_element", "The fields of a form on the page"),
      environment_value: msg("request.reason.environment_value", "A build or environment value"),
      page_location: msg("request.reason.page_location", "A part of the executing page's address"),
      location_expression: msg("request.reason.location_expression",
        "An expression that reads the page's address"),
      location_condition: msg("request.reason.location_condition",
        "A value that depends on the page's address"),
      unresolved_operand: msg("request.reason.unresolved_operand",
        "A part of an expression the analysis did not resolve"),
      rpc_action: msg("request.reason.rpc_action", "One of the actions the code sends"),
      rpc_method: msg("request.reason.rpc_method", "The method that belongs to the action"),
      params_serialization: msg("request.reason.params_serialization",
        "Parameters the client's serializer writes in its own form"),
      body_serialization: msg("request.reason.body_serialization",
        "A body the client writes in its own form"),
      request_reconstruction_budget_exhausted: msg("request.reason.budget_exhausted",
        "Not analyzed: the limit for one request was reached"),
    };
    return labels[reason] || reason;
  }

  function readerKindLabel(kind) {
    var labels = {
      fetch: msg("base_url.reader.fetch", "Request"),
      config: msg("base_url.reader.config", "Configuration"),
      concat: msg("base_url.reader.concat", "URL composition"),
    };
    return labels[kind] || String(kind || "-");
  }

  function locationText(value) {
    if (isText(value)) { return value; }
    if (!value || typeof value !== "object") { return ""; }
    var parts = [];
    if (isText(value.file) && value.file) { parts.push(value.file); }
    if (value.line != null) { parts.push(String(value.line)); }
    if (value.column != null) { parts.push(String(value.column)); }
    return parts.join(":");
  }

  // ------------------------------------------------------------------ small DOM helpers

  function meta(label, value) {
    var cell = el("div", "bi-dr-meta");
    cell.appendChild(el("div", "k", label));
    cell.appendChild(el("div", "v", value == null || value === "" ? "-" : value));
    return cell;
  }

  function note(message, cls) { return el("p", "bi-note" + (cls ? " " + cls : ""), message); }

  function select(label, options, selected, onChange) {
    var node = el("select", "bi-req-select");
    bindAttr(node, "aria-label", label);
    options.forEach(function (option) {
      var item = el("option", null, option.label);
      item.value = String(option.value);
      if (String(option.value) === String(selected)) { item.selected = true; }
      node.appendChild(item);
    });
    node.addEventListener("change", function () { onChange(node.value); });
    return node;
  }

  function styleSelect(current, onChange) {
    return select(msg("aria.request_placeholder_style", "Placeholder format"), STYLES.map(function (style) {
      return { value: style, label: STYLE_NAMES[style] };
    }), current, onChange);
  }

  function methodTag(method) {
    var value = String(method || "GET");
    var node = el("span", "bi-method bi-m-" + value.toLowerCase().replace(/[^a-z]/g, ""), value);
    node.setAttribute("data-testid", "request-method");
    return node;
  }

  function codeCell(value) {
    return { node: el("code", "bi-req-value", value == null ? "" : String(value)), cls: "bi-req-cell" };
  }

  // What the client does with a value the analysis does not know.
  function entryNotes(item) {
    var notes = [];
    if (list(item.omitted_if).length) {
      notes.push(msg("request.omitted_if", "Not sent when {values}", { values: item.omitted_if.join(", ") }));
    }
    if (item.params_serializer === "axios") {
      notes.push(msg("request.serializer.axios", "An array or object becomes several parameters"));
    } else if (item.params_serializer === "opaque") {
      notes.push(msg("request.serializer.opaque", "The form of an array or object is not known"));
    }
    return notes;
  }

  function namedTable(rows, label) {
    if (!rows.length) { return el("div", "bi-empty-inline", msg("request.none", "None")); }
    return BI.ui.table([
      msg("request.col.name", "Name"), msg("request.col.value", "Value"), msg("request.col.source", "Source"),
    ], rows.map(function (item) {
      var source = el("span", "bi-req-source");
      source.appendChild(el("span", null, sourceLabel(item.source)));
      if (isText(item.expr) && item.expr) { source.appendChild(el("code", "bi-req-expr", item.expr)); }
      entryNotes(item).forEach(function (text) { source.appendChild(el("span", "bi-req-note", text)); });
      return [codeCell(item.name), codeCell(item.value), source];
    }), null, { label: label });
  }

  function tabs(label, items, active, onSelect) {
    var bar = el("div", "bi-req-tabs");
    bar.setAttribute("role", "tablist");
    bindAttr(bar, "aria-label", label);
    var buttons = [];
    function choose(index, focus) {
      buttons.forEach(function (button, position) {
        var on = position === index;
        button.className = "bi-tab" + (on ? " active" : "");
        button.setAttribute("aria-selected", on ? "true" : "false");
        button.tabIndex = on ? 0 : -1;
      });
      if (focus) { buttons[index].focus(); }
      onSelect(index);
    }
    items.forEach(function (item, index) {
      var button = el("button", "bi-tab" + (index === active ? " active" : ""), item.label);
      button.type = "button";
      button.setAttribute("role", "tab");
      button.setAttribute("aria-selected", index === active ? "true" : "false");
      button.tabIndex = index === active ? 0 : -1;
      button.addEventListener("click", function () { choose(index, false); });
      button.addEventListener("keydown", function (event) {
        var next = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: items.length - 1 }[event.key];
        if (next == null) { return; }
        event.preventDefault();
        choose((next + items.length) % items.length, true);
      });
      bar.appendChild(button);
      buttons.push(button);
    });
    return bar;
  }

  function openFindingAt(index) {
    var report = BI.report || {}, model = BI.model || {};
    var finding = (report.findings || [])[index];
    if (finding) { BI.drawer.open(finding, (model.fragments || {})[String(index)]); }
  }

  // ------------------------------------------------------------------ drawer: request section

  function confidenceSummary(confidence) {
    var keys = Object.keys(confidence || {}).filter(function (key) { return isText(confidence[key]); });
    if (!keys.length) { return null; }
    var box = el("div", "bi-req-conf");
    box.setAttribute("data-testid", "request-confidence");
    box.appendChild(el("span", "bi-req-basis-label", msg("field.confidence", "Confidence")));
    keys.forEach(function (key) {
      box.appendChild(el("span", "bi-req-conf-item", msg("request.confidence_axis", "{axis} {value}", {
        axis: confidenceAxisLabel(key), value: confidenceLabel(confidence[key]),
      })));
    });
    return box;
  }

  function urlOption(item) {
    if (item.page_url && item.condition) {
      return msg("request.url_option_page_condition", "{url} - page {page}, {condition}", {
        url: item.url, page: item.page_url, condition: item.condition,
      });
    }
    if (item.page_url) {
      return msg("request.url_option_page", "{url} - page {page}", { url: item.url, page: item.page_url });
    }
    return msg("request.url_option", "{url} - {basis}", { url: item.url, basis: basisLabel(item.basis) });
  }

  function basisLine(item) {
    var line = el("div", "bi-req-basis");
    line.setAttribute("data-testid", "request-basis");
    line.appendChild(el("span", "bi-req-basis-label", msg("request.basis_label", "Basis")));
    line.appendChild(el("span", null, basisLabel(item.basis)));
    if (isText(item.basis_detail) && item.basis_detail) {
      line.appendChild(el("code", "bi-req-expr", item.basis_detail));
    }
    var where = locationText(item.basis_location);
    if (where) { line.appendChild(el("span", "bi-req-where", "(" + where + ")")); }
    if (item.page_url) {
      line.appendChild(el("span", null, msg("request.page_label", "page {page}", { page: item.page_url })));
    }
    if (item.condition) { line.appendChild(BI.ui.tag(item.condition)); }
    if (R.isEstimated(item)) {
      line.appendChild(BI.ui.tag(msg("request.estimated", "Estimated, not established"), "bi-warn"));
    }
    return line;
  }

  function variantTable(variants) {
    return BI.ui.table([
      msg("request.col.variant", "Variant"), msg("request.col.condition", "Condition"),
      msg("request.template", "Template"),
    ], variants.map(function (item) {
      return [item.id || "-", item.condition || "-", codeCell(item.template)];
    }), null, { label: msg("request.variants", "URL variants") });
  }

  R.section = function (finding, request) {
    var urls = list(request.urls), body = request.body || {}, actions = list(request.rpc_actions);
    var view = {
      url: R.selectUrl(urls, R.preferredTargets()), format: prefs.format, style: prefs.style,
      body: 0, action: -1,
    };
    function currentAction() { return view.action >= 0 ? actions[view.action] : null; }
    function show(text, fmt) { return present(text, fmt, request, view.style, currentAction()); }

    var section = el("section", "bi-dr-sec bi-req");
    section.setAttribute("data-testid", "request-section");
    var head = el("div", "bi-req-head");
    head.appendChild(el("div", "bi-dr-h", msg("request.heading", "Request")));
    var summary = confidenceSummary(request.confidence);
    if (summary) { head.appendChild(summary); }
    section.appendChild(head);

    // The URL, its basis, the URLs to choose from and the template.
    var line = el("div", "bi-req-line");
    line.setAttribute("data-copy-host", "");
    line.appendChild(methodTag(request.method));
    var target = el("code", "bi-req-target");
    target.setAttribute("data-testid", "request-url");
    line.appendChild(target);
    var copyUrl = BI.ui.copyButton(msg("request.copy_url", "Copy URL"),
      msg("aria.copy_request_url", "Copy the request URL"), function () {
        return show(urlOf(request, view.url), "http");
      });
    copyUrl.setAttribute("data-testid", "request-copy-url");
    line.appendChild(copyUrl);
    section.appendChild(line);
    var basisHost = el("div");
    section.appendChild(basisHost);
    if (urls.length) {
      var choices = [{ value: -1, label: msg("request.template_option", "Template: {template}", {
        template: request.template || "",
      }) }].concat(urls.map(function (item, index) { return { value: index, label: urlOption(item) }; }));
      var chooser = el("div", "bi-req-controls");
      chooser.appendChild(el("span", "bi-req-basis-label",
        msg("request.url_choice", "URLs ({count})", null, urls.length)));
      var urlSelect = select(msg("aria.request_url_choice", "Choose the request URL"), choices, view.url,
        function (value) { view.url = Number(value); refresh(); });
      urlSelect.setAttribute("data-testid", "request-url-choice");
      chooser.appendChild(urlSelect);
      section.appendChild(chooser);
    }
    if (!urls.some(function (item) { return !R.isEstimated(item); })) {
      var unresolved = el("div", "bi-req-controls");
      unresolved.setAttribute("data-testid", "request-host-unresolved");
      unresolved.appendChild(BI.ui.tag(msg("request.host_unresolved", "Host not established"), "bi-warn"));
      if (urls.length) {
        unresolved.appendChild(el("span", "bi-req-basis-label", msg("request.candidates_listed",
          "Estimated base candidates are listed; verify one before use.")));
      }
      section.appendChild(unresolved);
    }
    if (typeof request.absolute_total === "number" && request.absolute_total > urls.length) {
      section.appendChild(note(msg("request.urls_more", "{total} URLs were composed; the first {shown} are listed.", {
        total: request.absolute_total, shown: urls.length,
      })));
    }
    var templateRow = el("div", "bi-req-basis");
    templateRow.appendChild(el("span", "bi-req-basis-label", msg("request.template", "Template")));
    var templateText = el("code", "bi-req-expr");
    templateText.setAttribute("data-testid", "request-template");
    templateRow.appendChild(templateText);
    section.appendChild(templateRow);
    if (list(request.variants).length) { section.appendChild(variantTable(list(request.variants))); }

    // Query, headers, body and placeholders.
    section.appendChild(el("div", "bi-dr-poc-label", msg("request.query", "Query")));
    section.appendChild(namedTable(list(request.query), msg("request.query", "Query")));
    section.appendChild(el("div", "bi-dr-poc-label", msg("request.headers", "Headers")));
    section.appendChild(namedTable(list(request.headers).concat(list(request.added_by_generator)),
      msg("request.headers", "Headers")));
    var bodyHead = el("div", "bi-req-basis");
    bodyHead.appendChild(el("span", "bi-dr-poc-label", msg("request.body", "Body ({kind})", {
      kind: bodyKindLabel(body.kind),
    })));
    bodyHead.appendChild(el("span", "bi-req-source", sourceLabel(body.source)));
    if (isText(body.expr) && body.expr) { bodyHead.appendChild(el("code", "bi-req-expr", body.expr)); }
    section.appendChild(bodyHead);
    var bodyTexts = [{
      text: body.text, truncated: body.truncated, label: msg("request.body_primary", "Analyzed body"),
    }].concat(list(body.variants).map(function (variant) {
      var caller = variant.caller || {};
      return {
        text: variant.text, truncated: variant.truncated,
        label: msg("request.body_caller", "Caller {line}:{column}", {
          line: caller.line == null ? "-" : caller.line, column: caller.column == null ? "-" : caller.column,
        }),
      };
    }));
    if (bodyTexts.length > 1) {
      section.appendChild(tabs(msg("aria.request_body_variants", "Body variants"), bodyTexts, 0,
        function (index) { view.body = index; refresh(); }));
    }
    var bodyPre = el("pre", "bi-code bi-req-body");
    bodyPre.setAttribute("data-testid", "request-body");
    section.appendChild(bodyPre);
    var bodyNote = el("div");
    section.appendChild(bodyNote);

    var placeholders = list(request.placeholders);
    if (placeholders.length) {
      section.appendChild(el("div", "bi-dr-poc-label", msg("request.placeholders", "Placeholders")));
      var placeholderList = el("ul", "bi-list bi-req-placeholders");
      placeholders.forEach(function (item) {
        var row = el("li");
        row.appendChild(el("code", "bi-req-expr", item.token));
        row.appendChild(el("span", null, reasonLabel(item.reason)));
        if (isText(item.hint) && item.hint) {
          row.appendChild(el("span", "bi-req-where", msg("request.hint", "hint: {hint}", { hint: item.hint })));
        }
        if (list(item.candidates).length) {
          row.appendChild(el("span", "bi-req-where", msg("request.candidates", "candidates: {values}", {
            values: list(item.candidates).join(", "),
          })));
        }
        placeholderList.appendChild(row);
      });
      section.appendChild(placeholderList);
    }
    var options = Object.keys(request.options || {}).map(function (key) {
      return key + "=" + String(request.options[key]);
    });
    if (options.length) {
      section.appendChild(note(msg("request.options", "Options: {values}", { values: options.join(", ") })));
    }
    if (list(request.assumptions).length) {
      section.appendChild(note(msg("request.assumptions", "Analysis assumptions: {values}", {
        values: list(request.assumptions).join(", "),
      })));
    }
    if (list(request.notes).length) {
      section.appendChild(note(msg("request.notes", "Notes: {values}", { values: list(request.notes).join("; ") })));
    }
    if (list(request.limits).length) {
      section.appendChild(note(msg("request.limits", "Lists cut at their limit: {values}", {
        values: list(request.limits).join(", "),
      }), "bi-req-warn"));
    }

    // The rendered texts: format tabs, placeholder style, Ext.Direct action and copy.
    var formatBox = el("div", "bi-req-formats");
    formatBox.setAttribute("data-copy-host", "");
    var controls = el("div", "bi-req-controls");
    controls.appendChild(tabs(msg("aria.request_formats", "Request formats"), FORMATS.map(function (fmt) {
      return { label: FORMAT_NAMES[fmt] };
    }), FORMATS.indexOf(view.format), function (index) {
      view.format = prefs.format = FORMATS[index]; refresh();
    }));
    var styleChoice = styleSelect(view.style, function (value) { view.style = prefs.style = value; refresh(); });
    styleChoice.setAttribute("data-testid", "request-style");
    controls.appendChild(styleChoice);
    if (actions.length) {
      var actionSelect = select(msg("aria.request_rpc_action", "Ext.Direct action"), [{
        value: -1, label: msg("request.rpc_template", "Action template"),
      }].concat(actions.map(function (item, index) {
        return { value: index, label: String(item.action) + "." + String(item.method) };
      })), view.action, function (value) { view.action = Number(value); refresh(); });
      actionSelect.setAttribute("data-testid", "request-rpc-action");
      controls.appendChild(actionSelect);
    }
    var formatPre = el("pre", "bi-code bi-req-text");
    var copyText = BI.ui.copyButton(msg("request.copy", "Copy"),
      msg("aria.copy_request_text", "Copy the request text"), function () { return formatPre.textContent; });
    copyText.setAttribute("data-testid", "request-copy");
    controls.appendChild(copyText);
    formatBox.appendChild(controls);
    formatPre.setAttribute("role", "tabpanel");
    formatPre.setAttribute("data-testid", "request-text");
    formatPre.tabIndex = 0;
    formatBox.appendChild(formatPre);
    var formatNote = el("div");
    formatBox.appendChild(formatNote);
    section.appendChild(formatBox);

    function refresh() {
      var selected = view.url >= 0 ? urls[view.url] : null;
      target.textContent = show(urlOf(request, view.url), "http");
      templateText.textContent = show(request.template || "", "http");
      basisHost.textContent = "";
      if (selected) { basisHost.appendChild(basisLine(selected)); }
      var shown = bodyTexts[view.body] || bodyTexts[0];
      var hasBody = isText(shown.text);
      bodyPre.textContent = hasBody ? show(shown.text, "http") : "";
      bodyPre.hidden = !hasBody;
      bodyNote.textContent = "";
      if (!hasBody) { bodyNote.appendChild(el("div", "bi-empty-inline", msg("request.none", "None"))); }
      if (shown.truncated) {
        bodyNote.appendChild(note(msg("request.body_truncated", "The body was cut at the analysis limit."),
          "bi-req-warn"));
      }
      if (request.display_truncated) {
        bodyNote.appendChild(note(msg("request.display_truncated",
          "Long values are shortened here; the report JSON holds them in full."), "bi-req-warn"));
      }
      var formats = formatsOf(request, view.url);
      var textValue = formats && isText(formats[view.format]) ? formats[view.format] : null;
      formatPre.textContent = textValue === null ? "" : show(textValue, view.format);
      formatPre.hidden = textValue === null;
      copyText.disabled = textValue === null;
      formatNote.textContent = "";
      if (textValue === null) {
        formatNote.appendChild(note(request.details_omitted
          ? msg("request.details_omitted",
            "This request is too large for the dashboard; the report JSON holds it.")
          : msg("request.formats_omitted",
            "Request texts are omitted because this request is over the dashboard size limit; the report JSON holds the complete request."),
        "bi-req-warn"));
      }
    }
    refresh();
    return section;
  };

  // ------------------------------------------------------------------ drawer: base URL definition

  // The report finding read at a reader location: same file and line, the exact column first.
  function readerFinding(finding, reader) {
    var findings = (BI.report && BI.report.findings) || [];
    var file = (finding.evidence || {}).file_url, best = -1;
    for (var index = 0; index < findings.length; index++) {
      var other = findings[index], ev = (other && other.evidence) || {};
      if (other === finding || ev.file_url !== file || ev.line !== reader.line) { continue; }
      if (ev.column === reader.column) { return index; }
      if (best < 0) { best = index; }
    }
    return best;
  }

  R.baseUrlSection = function (finding) {
    var md = finding.metadata || {}, resolution = md.url_resolution || {}, ev = finding.evidence || {};
    var section = el("section", "bi-dr-sec bi-req");
    section.setAttribute("data-testid", "base-url-section");
    section.appendChild(el("div", "bi-dr-h", msg("base_url.heading", "Base URL definition")));
    var grid = el("div", "bi-dr-grid");
    grid.appendChild(meta(msg("field.definition", "Definition"), md.definition_target));
    grid.appendChild(meta(msg("field.location", "Location"),
      (ev.file_url || "-") + (ev.line ? ":" + ev.line + (ev.column != null ? ":" + ev.column : "") : "")));
    grid.appendChild(meta(msg("request.template", "Template"), resolution.template || finding.extracted_value));
    section.appendChild(grid);

    var variants = list(resolution.variants);
    if (variants.length) {
      section.appendChild(el("div", "bi-dr-poc-label", msg("request.variants", "URL variants")));
      section.appendChild(variantTable(variants));
    }

    var urls = R.orderUrls(resolution.absolute);
    section.appendChild(el("div", "bi-dr-poc-label", msg("base_url.page_urls", "URL per page")));
    if (urls.length) {
      section.appendChild(BI.ui.table([
        msg("base_url.col.page", "Page URL"), msg("request.col.url", "URL"),
        msg("request.col.condition", "Condition"), msg("request.col.actions", "Actions"),
      ], urls.map(function (item) {
        var actions = el("span", "bi-req-actions");
        actions.setAttribute("data-copy-host", "");
        actions.appendChild(BI.ui.copyButton(msg("request.copy_url", "Copy URL"),
          msg("aria.copy_base_url", "Copy the URL {url}", { url: item.url }), function () { return item.url; }));
        return [item.page_url || basisLabel(item.basis), codeCell(item.url), item.condition || "-", actions];
      }), null, { label: msg("base_url.page_urls", "URL per page") }));
      if (typeof resolution.absolute_total === "number" && resolution.absolute_total > urls.length) {
        section.appendChild(note(msg("request.urls_more", "{total} URLs were composed; the first {shown} are listed.", {
          total: resolution.absolute_total, shown: urls.length,
        })));
      }
    } else {
      section.appendChild(note(msg("base_url.page_unknown",
        "The executing page is unknown, so no URL was composed. Give it with analyze --base-url."), "bi-req-warn"));
    }

    var readers = list(md.readers);
    if (readers.length) {
      section.appendChild(el("div", "bi-dr-poc-label", msg("base_url.readers", "Requests using this value")));
      var readerList = el("ul", "bi-list bi-req-readers");
      readers.forEach(function (reader) {
        var row = el("li");
        var where = String(reader.line == null ? "-" : reader.line) + ":"
          + String(reader.column == null ? "-" : reader.column);
        var index = readerFinding(finding, reader);
        if (index >= 0) {
          var other = BI.report.findings[index];
          var open = el("button", "bi-btn", other.title || other.value_type || where);
          open.type = "button";
          bindAttr(open, "aria-label", msg("aria.open_reader", "Open the finding at {location}", { location: where }));
          open.addEventListener("click", function () { openFindingAt(index); });
          row.appendChild(open);
        }
        row.appendChild(el("span", "bi-req-where", where));
        row.appendChild(el("span", "bi-req-where", readerKindLabel(reader.kind)));
        readerList.appendChild(row);
      });
      section.appendChild(readerList);
    }
    return section;
  };

  // ------------------------------------------------------------------ drawer: decoded-base64 source

  function matchesAt(chars, needle, position) {
    for (var i = 0; i < needle.length; i++) { if (chars[position + i] !== needle[i]) { return false; } }
    return true;
  }

  // The highlighted range of the snippet, in code points. A snippet that does not say where it
  // starts is a window cut around the match (F04 §7.3): the match is looked up in it, nearest the
  // offset that cut implies.
  function highlightRange(decoded, chars, value) {
    var start = decoded.match_start, end = decoded.match_end;
    if (typeof start !== "number" || typeof end !== "number" || end <= start) { return null; }
    var origin = typeof decoded.snippet_start === "number" ? decoded.snippet_start : null;
    if (origin === null) {
      var expected = Math.min(start, 120);
      origin = start - expected;
      var needle = isText(value) ? Array.from(value) : [];
      if (needle.length && needle.length === end - start) {
        var best = -1;
        for (var position = 0; position + needle.length <= chars.length; position++) {
          if (matchesAt(chars, needle, position)
              && (best < 0 || Math.abs(position - expected) < Math.abs(best - expected))) {
            best = position;
          }
        }
        if (best >= 0) { origin = start - best; }
      }
    }
    var left = start - origin, right = end - origin;
    return left >= 0 && right > left && left < chars.length ? [left, Math.min(right, chars.length)] : null;
  }

  R.decodedSection = function (finding) {
    var decoded = (finding.metadata || {}).decoded_payload || {};
    var section = el("section", "bi-dr-sec");
    section.setAttribute("data-testid", "decoded-section");
    section.appendChild(el("div", "bi-dr-h", msg("drawer.decoded_source", "Base64 source")));
    var grid = el("div", "bi-dr-grid");
    grid.appendChild(meta(msg("field.location", "Location"),
      String(decoded.literal_line) + ":" + String(decoded.literal_column)));
    grid.appendChild(meta(msg("field.encoding", "Encoding"), decoded.encoding));
    grid.appendChild(meta(msg("field.payload_mode", "Payload type"), decoded.mode));
    if (isText(decoded.container) && decoded.container) {
      grid.appendChild(meta(msg("decoded.container", "Container"), decoded.container));
    }
    grid.appendChild(meta(msg("field.encoding_depth", "Encoding depth"), String(decoded.depth)));
    if (typeof decoded.decoded_length === "number") {
      grid.appendChild(meta(msg("decoded.length", "Decoded length"), String(decoded.decoded_length)));
    }
    section.appendChild(grid);
    if (finding.category !== "secret" && isText(decoded.decoded_snippet)) {
      var preview = el("pre", "bi-code");
      preview.setAttribute("data-testid", "decoded-snippet");
      var chars = Array.from(decoded.decoded_snippet);
      var range = highlightRange(decoded, chars, finding.extracted_value);
      if (range) {
        preview.appendChild(document.createTextNode(chars.slice(0, range[0]).join("")));
        preview.appendChild(el("mark", "", chars.slice(range[0], range[1]).join("")));
        preview.appendChild(document.createTextNode(chars.slice(range[1]).join("")));
      } else { preview.textContent = decoded.decoded_snippet; }
      section.appendChild(preview);
    }
    return section;
  };

  // ------------------------------------------------------------------ attack surface: request table

  function targetLabels(ids) {
    var targets = (BI.report && BI.report.targets) || [];
    return list(ids).map(function (id) {
      for (var i = 0; i < targets.length; i++) {
        if (targets[i] && targets[i].id === id && targets[i].label) { return String(targets[i].label); }
      }
      return String(id);
    });
  }

  function entryFor(row, findings, fragments) {
    var index = row.finding_index, finding = findings[index] || {};
    var request = (fragments[String(index)] || {}).request || null;
    var selected = request ? R.selectUrl(request.urls, R.preferredTargets()) : -1;
    return {
      index: index, finding: finding, request: request, selected: selected,
      url: request ? urlOf(request, selected) : String(row.value || ""),
      method: request ? String(request.method || "GET") : String(row.method || "GET"),
      targets: targetLabels(finding.target_ids), search: null,
    };
  }

  function entryText(entry, fmt, style) {
    if (!entry.request) { return null; }
    var formats = formatsOf(entry.request, entry.selected);
    return formats && isText(formats[fmt]) ? present(formats[fmt], fmt, entry.request, style, null) : null;
  }

  // One request of an export: a comment header (`#` lines; `###` opens a .http request), then the
  // rendered text, or a note when the dashboard holds no text for it.
  // A report value written into an export comment stays on its comment line.
  function commentText(value) { return String(value).replace(LINE_BREAKS, " "); }

  function exportBlock(entry, number, http, style) {
    var item = entry.selected >= 0 ? entry.request.urls[entry.selected] : null;
    var title = commentText(entry.finding.title || entry.finding.value_type || "request");
    var textValue = entryText(entry, http ? "http" : "curl", style);
    return [
      (http ? "### [" : "# [") + number + "] " + title,
      "# finding: " + commentText(entry.finding.id || entry.index),
      "# url basis: " + (item ? commentText(item.basis) : "template, no established absolute URL"),
      textValue === null
        ? "# request text omitted: over the dashboard size limit; the report JSON holds it"
        : textValue,
    ].join("\n");
  }

  R.exportText = function (entries, kind, style) {
    if (kind === "json") {
      return JSON.stringify(entries.map(function (entry) {
        var request = entry.request || {}, body = request.body || {};
        var item = entry.selected >= 0 ? request.urls[entry.selected] : null;
        function plain(value) { return isText(value) ? present(value, "http", request, style, null) : null; }
        return {
          finding_id: entry.finding.id || null,
          title: entry.finding.title || null,
          method: entry.method,
          url: plain(entry.url),
          url_basis: item ? item.basis : null,
          template: plain(request.template),
          headers: list(request.headers).concat(list(request.added_by_generator)).map(function (header) {
            return { name: header.name, value: plain(header.value) };
          }),
          body: { kind: body.kind || "none", text: plain(body.text) },
          placeholders: requestTokens(request).map(function (token) { return R.styledToken(token, style); }),
          target_ids: list(entry.finding.target_ids),
        };
      }), null, 2) + "\n";
    }
    var http = kind === "http";
    var lines = http ? [] : ["#!/bin/sh"];
    lines.push("# BundleInspector reconstructed requests: " + entries.length);
    lines.push("# Placeholders mark values the analysis did not resolve; fill them in before sending.");
    entries.forEach(function (entry, position) {
      lines.push("");
      lines.push(exportBlock(entry, position + 1, http, style));
    });
    return lines.join("\n") + "\n";
  };

  var EXPORT_FILES = {
    curl: { name: "bundleinspector-requests.sh", type: "text/x-shellscript;charset=utf-8" },
    http: { name: "bundleinspector-requests.http", type: "text/plain;charset=utf-8" },
    json: { name: "bundleinspector-requests.json", type: "application/json;charset=utf-8" },
  };

  R.endpointTable = function (report, model) {
    var findings = (report && report.findings) || [], fragments = (model && model.fragments) || {};
    var entries = list(((model && model.catalogs) || {}).endpoints).filter(function (row) {
      return row && typeof row.finding_index === "number";
    }).map(function (row) { return entryFor(row, findings, fragments); });
    var state = { query: "", shown: PAGE_SIZE };
    var block = el("div", "bi-data-block bi-req-table");
    block.setAttribute("data-testid", "request-table");
    var title = msg("request.table_heading", "Reconstructed requests");
    block.appendChild(el("h3", "bi-sub", title));
    if (!entries.length) {
      var empty = el("div", "bi-empty", msg("request.table_empty", "No reconstructed requests."));
      empty.setAttribute("role", "status");
      block.appendChild(empty);
      return block;
    }
    var toolbar = el("div", "bi-req-controls bi-print-hide");
    toolbar.setAttribute("data-copy-host", "");
    var filter = el("input", "bi-search bi-req-filter");
    filter.type = "search";
    bindAttr(filter, "aria-label", msg("aria.request_filter", "Filter requests"));
    bindAttr(filter, "placeholder", msg("aria.request_filter", "Filter requests"));
    filter.setAttribute("data-testid", "request-filter");
    toolbar.appendChild(filter);
    var kindSelect = select(msg("aria.request_export_format", "Export format"), EXPORT_FORMATS.map(function (kind) {
      return { value: kind, label: {
        curl: msg("request.export.curl", "curl script"),
        http: msg("request.export.http", ".http file"),
        json: msg("request.export.json", "JSON array"),
      }[kind] };
    }), prefs.exportFormat, function (value) { prefs.exportFormat = value; });
    kindSelect.setAttribute("data-testid", "request-export-format");
    toolbar.appendChild(kindSelect);
    var styleChoice = styleSelect(prefs.style, function (value) { prefs.style = value; render(); });
    styleChoice.setAttribute("data-testid", "request-table-style");
    toolbar.appendChild(styleChoice);
    function exported() { return R.exportText(visible(), prefs.exportFormat, prefs.style); }
    var copyAll = BI.ui.copyButton(msg("request.export_copy", "Copy visible requests"),
      msg("aria.request_export_copy", "Copy every request the filter shows"), exported);
    copyAll.setAttribute("data-testid", "request-export-copy");
    toolbar.appendChild(copyAll);
    var save = el("button", "bi-btn", msg("request.export_save", "Save visible requests"));
    save.type = "button";
    save.setAttribute("data-testid", "request-export-save");
    bindAttr(save, "aria-label", msg("aria.request_export_save", "Save every request the filter shows to a file"));
    save.addEventListener("click", function () {
      var file = EXPORT_FILES[prefs.exportFormat] || EXPORT_FILES.curl;
      BI.ui.download(file.name, exported(), file.type);
    });
    toolbar.appendChild(save);
    block.appendChild(toolbar);
    var count = el("div", "bi-result-count");
    count.setAttribute("role", "status");
    count.setAttribute("aria-live", "polite");
    count.setAttribute("data-testid", "request-count");
    block.appendChild(count);
    var host = el("div");
    block.appendChild(host);

    function haystack(entry) {
      if (entry.search === null) {
        entry.search = [entry.method, entry.url, entry.request && entry.request.template, entry.finding.title,
          entry.finding.extracted_value].concat(entry.targets).filter(isText).join(" ").toLowerCase();
      }
      return entry.search;
    }
    function visible() {
      return entries.filter(function (entry) { return !state.query || haystack(entry).indexOf(state.query) >= 0; });
    }
    function render() {
      var matching = visible(), page = matching.slice(0, state.shown);
      bindText(count, msg("request.count", "{count} requests", null, matching.length));
      copyAll.disabled = save.disabled = !matching.length;
      host.textContent = "";
      host.appendChild(BI.ui.table([
        msg("table.method", "Method"), msg("request.col.url", "URL"), msg("request.col.headers", "Headers"),
        msg("request.col.body", "Body"), msg("table.confidence", "Confidence"),
        msg("request.col.targets", "Targets"), msg("request.col.actions", "Actions"),
      ], page.map(function (entry) {
        var request = entry.request || {};
        var label = entry.finding.title || entry.url;
        var actions = el("span", "bi-req-actions");
        actions.setAttribute("data-copy-host", "");
        var copy = BI.ui.copyButton(msg("request.copy_curl", "Copy curl"),
          msg("aria.copy_request_curl", "Copy curl for {title}", { title: label }),
          function () { return entryText(entry, "curl", prefs.style) || ""; });
        copy.disabled = entryText(entry, "curl", prefs.style) === null;
        actions.appendChild(copy);
        var open = el("button", "bi-btn", msg("request.open", "Open"));
        open.type = "button";
        bindAttr(open, "aria-label", msg("aria.open_request", "Open details for {title}", { title: label }));
        open.addEventListener("click", function () { openFindingAt(entry.index); });
        actions.appendChild(open);
        var weakest = weakestConfidence(request.confidence);
        return [
          methodTag(entry.method), codeCell(present(entry.url, "http", request, prefs.style, null)),
          String(list(request.headers).length), bodyKindLabel((request.body || {}).kind),
          weakest ? confidenceLabel(weakest) : "-", entry.targets.length ? entry.targets.join(", ") : "-",
          actions,
        ];
      }), msg("request.table_no_match", "No request matches the filter."), { label: title }));
      if (matching.length > page.length) {
        var more = el("button", "bi-btn bi-print-hide", msg("request.show_more", "Show {count} more", null,
          Math.min(PAGE_SIZE, matching.length - page.length)));
        more.type = "button";
        more.addEventListener("click", function () { state.shown += PAGE_SIZE; render(); });
        host.appendChild(more);
      }
    }
    filter.addEventListener("input", function () {
      state.query = filter.value.trim().toLowerCase(); state.shown = PAGE_SIZE; render();
    });
    render();
    return block;
  };

  // ------------------------------------------------------------------ attack surface: base URL table

  R.baseUrlTable = function (model) {
    var rows = list(((model && model.catalogs) || {}).base_urls);
    if (!rows.length) { return null; }
    var block = el("div", "bi-data-block");
    block.setAttribute("data-testid", "base-url-table");
    var title = msg("base_url.table_heading", "Base URL definitions");
    block.appendChild(el("h3", "bi-sub", title));
    block.appendChild(BI.ui.table([
      msg("field.definition", "Definition"), msg("request.template", "Template"),
      msg("request.col.variants", "Variants"), msg("request.col.url", "URL"), msg("table.location", "Location"),
    ], rows.map(function (row) {
      var urls = list(row.urls);
      var total = typeof row.absolute_total === "number" ? row.absolute_total : urls.length;
      return [
        row.definition_target || "-", codeCell(row.template || row.value), String(row.variant_count || 0),
        urls.length ? msg("base_url.url_summary", "{url} ({count} total)", { url: urls[0].url }, total) : "-",
        (row.file || "-") + (row.line ? ":" + row.line : ""),
      ];
    }), null, {
      label: title,
      rowLabel: function (_, index) {
        return BI.i18n.value(msg("aria.open_base_url", "Open base URL definition {index}", { index: index + 1 }));
      },
      onRowClick: function (_, index) { openFindingAt(rows[index].finding_index); },
    }));
    return block;
  };
})(window.BI = window.BI || {});
