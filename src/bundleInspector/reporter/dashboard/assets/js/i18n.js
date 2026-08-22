/* BundleInspector dashboard - self-contained runtime localization (BI.i18n). */
(function (BI) {
  "use strict";
  var I = BI.i18n = BI.i18n || {};
  var catalogs = { en: {}, ko: {} };
  var selection = "en", locale = "en", storageKey = "", available = false;
  var numberFormat = null, dateFormat = null, pluralRules = null;
  var PLACEHOLDER = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

  function normalize(value) {
    if (typeof value !== "string") { return null; }
    var normalized = value.trim().toLowerCase().replace(/_/g, "-");
    if (normalized === "auto") { return normalized; }
    var primary = normalized.split("-", 1)[0];
    return primary === "en" || primary === "ko" ? primary : null;
  }

  function browserLocale() {
    var candidates = [];
    try {
      if (window.navigator && Array.isArray(window.navigator.languages)) {
        candidates = window.navigator.languages.slice();
      }
      if (window.navigator && window.navigator.language) {
        candidates.push(window.navigator.language);
      }
    } catch (error) { candidates = []; }
    for (var index = 0; index < candidates.length; index++) {
      var candidate = normalize(candidates[index]);
      if (candidate === "en" || candidate === "ko") { return candidate; }
    }
    return "en";
  }

  function resolve(value) {
    var normalized = normalize(value) || "en";
    return normalized === "auto" ? browserLocale() : normalized;
  }

  function resetIntl() {
    numberFormat = null; dateFormat = null; pluralRules = null;
  }

  function pluralCategory(count) {
    if (typeof count !== "number" || !isFinite(count)) { return "other"; }
    if (!pluralRules && typeof Intl === "object" && typeof Intl.PluralRules === "function") {
      try { pluralRules = new Intl.PluralRules(locale); } catch (error) { pluralRules = false; }
    }
    if (pluralRules) {
      try { return pluralRules.select(count) === "one" ? "one" : "other"; }
      catch (error) { return count === 1 ? "one" : "other"; }
    }
    return count === 1 ? "one" : "other";
  }

  function renderMessage(message, params, count) {
    if (message && typeof message === "object" && !Array.isArray(message)) {
      message = message[pluralCategory(count)] || message.other || message.one;
    }
    if (typeof message !== "string") { return null; }
    var missing = false, values = params || {};
    var rendered = message.replace(PLACEHOLDER, function (_, name) {
      if (!Object.prototype.hasOwnProperty.call(values, name)) { missing = true; return ""; }
      return String(values[name]);
    });
    return missing ? null : rendered;
  }

  I.t = function (key, params, count, fallback) {
    var values = {};
    Object.keys(params || {}).forEach(function (name) {
      values[name] = I.isMessage(params[name]) ? I.value(params[name])
        : (typeof params[name] === "number" ? I.number(params[name]) : params[name]);
    });
    if (count != null && !Object.prototype.hasOwnProperty.call(values, "count")) {
      values.count = I.number(count);
    }
    var localized = catalogs[locale] && catalogs[locale][key];
    var english = catalogs.en && catalogs.en[key];
    var candidates = [localized, english, fallback, key];
    for (var index = 0; index < candidates.length; index++) {
      var rendered = renderMessage(candidates[index], values, count);
      if (rendered != null) { return rendered; }
    }
    return String(key);
  };

  I.message = function (key, fallback, params, count) {
    return { _biI18nMessage: true, key: key, fallback: fallback, params: params, count: count };
  };

  I.isMessage = function (value) {
    return Boolean(value && typeof value === "object" && value._biI18nMessage === true);
  };

  I.value = function (value) {
    return I.isMessage(value)
      ? I.t(value.key, value.params, value.count, value.fallback)
      : String(value == null ? "" : value);
  };

  function enumKey(namespace, value) {
    var suffix = String(value == null ? "" : value).trim().toLowerCase()
      .replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
    return String(namespace || "enum") + "." + suffix;
  }

  I.enumLabel = function (namespace, value, fallback) {
    var raw = String(value == null ? "" : value);
    return I.t(enumKey(namespace, raw), null, null, fallback == null ? raw : fallback);
  };

  I.enumMessage = function (namespace, value, fallback) {
    var raw = String(value == null ? "" : value);
    return I.message(enumKey(namespace, raw), fallback == null ? raw : fallback);
  };

  I.searchAliases = function (key, fallback, params, count) {
    var aliases = [], seen = {};
    function add(value) {
      if (typeof value !== "string") { return; }
      var normalized = value.trim().toLowerCase();
      if (!normalized || seen[normalized]) { return; }
      seen[normalized] = true; aliases.push(normalized);
    }
    add(fallback);
    Object.keys(catalogs).forEach(function (catalogLocale) {
      var message = catalogs[catalogLocale] && catalogs[catalogLocale][key];
      add(renderMessage(message, params || {}, count));
    });
    return aliases.join(" ");
  };

  I.enumAliases = function (namespace, value, fallback) {
    var raw = String(value == null ? "" : value);
    return I.searchAliases(enumKey(namespace, raw), raw + " " + (fallback || ""));
  };

  function mark(node) {
    node.setAttribute("data-bi-i18n", "");
    if (!node._biI18nBindings) { node._biI18nBindings = { attrs: {} }; }
    return node._biI18nBindings;
  }

  function renderBindings(node) {
    var bindings = node && node._biI18nBindings;
    if (!bindings) { return; }
    if (bindings.text) { node.textContent = I.value(bindings.text); }
    Object.keys(bindings.attrs || {}).forEach(function (name) {
      node.setAttribute(name, I.value(bindings.attrs[name]));
    });
  }

  I.bindText = function (node, key, fallback, params, count) {
    mark(node).text = I.message(key, fallback, params, count);
    renderBindings(node);
    return node;
  };

  I.bindMessage = function (node, message) {
    if (!I.isMessage(message)) {
      node.textContent = String(message == null ? "" : message);
      return node;
    }
    mark(node).text = message;
    renderBindings(node);
    return node;
  };

  I.bindAttr = function (node, name, key, fallback, params, count) {
    mark(node).attrs[name] = I.message(key, fallback, params, count);
    renderBindings(node);
    return node;
  };

  I.bindAttrMessage = function (node, name, message) {
    if (!I.isMessage(message)) {
      node.setAttribute(name, String(message == null ? "" : message));
      return node;
    }
    mark(node).attrs[name] = message;
    renderBindings(node);
    return node;
  };

  I.refresh = function () {
    Array.prototype.forEach.call(document.querySelectorAll("[data-bi-i18n]"), renderBindings);
  };

  I.number = function (value) {
    if (typeof value !== "number" || !isFinite(value)) { return "0"; }
    if (!numberFormat && typeof Intl === "object" && typeof Intl.NumberFormat === "function") {
      try {
        numberFormat = new Intl.NumberFormat(locale, { maximumFractionDigits: 20 });
      } catch (error) { numberFormat = false; }
    }
    if (numberFormat) {
      try { return numberFormat.format(value); } catch (error) { return String(value); }
    }
    return String(value);
  };

  I.date = function (value) {
    if (!value || typeof value !== "string") { return "-"; }
    var parsed = new Date(value);
    if (!isFinite(parsed.getTime())) { return value; }
    if (!dateFormat && typeof Intl === "object" && typeof Intl.DateTimeFormat === "function") {
      try {
        dateFormat = new Intl.DateTimeFormat(locale, {
          year: "numeric", month: "2-digit", day: "2-digit",
          hour: "2-digit", minute: "2-digit", second: "2-digit",
          hour12: false, timeZone: "UTC", timeZoneName: "short",
        });
      } catch (error) { dateFormat = false; }
    }
    if (dateFormat) {
      try { return dateFormat.format(parsed); } catch (error) { return value; }
    }
    return value.replace("T", " ").replace(/\.\d+.*$/, "").replace(/Z$/, " UTC");
  };

  function applyDocument() {
    document.documentElement.setAttribute("lang", locale);
    document.title = I.t("app.title", null, null, "BundleInspector Dashboard");
  }

  function readStoredSelection() {
    if (!storageKey) { return null; }
    try { return normalize(window.localStorage.getItem(storageKey)); }
    catch (error) { return null; }
  }

  function writeStoredSelection(value) {
    if (!storageKey) { return; }
    try { window.localStorage.setItem(storageKey, value); } catch (error) { /* file:// may block */ }
  }

  I.init = function (contract, reportId) {
    available = Boolean(contract && contract.schema === 1
      && contract.catalogs && contract.catalogs.en && contract.catalogs.ko
      && Array.isArray(contract.supported_locales)
      && contract.supported_locales.indexOf("en") >= 0
      && contract.supported_locales.indexOf("ko") >= 0);
    catalogs = available ? contract.catalogs : { en: {}, ko: {} };
    storageKey = "bundleInspector.dashboard.locale.v1:" + String(reportId || "unknown");
    var artifactDefault = available ? normalize(contract.default_locale) : "en";
    selection = readStoredSelection() || artifactDefault || "en";
    locale = resolve(selection);
    resetIntl(); applyDocument();
    return locale;
  };

  I.setLocale = function (value) {
    var normalized = normalize(value);
    if (!available || !normalized) { return false; }
    var nextLocale = resolve(normalized);
    if (normalized === selection && nextLocale === locale) { return false; }
    selection = normalized; locale = nextLocale;
    resetIntl(); writeStoredSelection(selection); applyDocument(); I.refresh();
    window.dispatchEvent(new CustomEvent("bundleinspector:localechange", {
      detail: { locale: locale, selection: selection },
    }));
    return true;
  };

  I.locale = function () { return locale; };
  I.selection = function () { return selection; };
  I.hasCatalogs = function () { return available; };
  I.normalize = normalize;
})(window.BI = window.BI || {});
