/* BundleInspector dashboard - shared UI building blocks (BI.ui). */
(function (BI) {
  "use strict";
  var el = BI.fmt.el;
  var UI = BI.ui = BI.ui || {};
  function msg(key, fallback, params, count) {
    return BI.i18n ? BI.i18n.message(key, fallback, params, count) : fallback;
  }
  function bindAttr(node, name, message) {
    if (BI.i18n && BI.i18n.bindAttrMessage) { BI.i18n.bindAttrMessage(node, name, message); }
    else { node.setAttribute(name, String(message)); }
  }

  UI.tag = function (text, cls) { return el("span", "bi-tag" + (cls ? " " + cls : ""), text); };

  UI.kpi = function (label, value, accent, onActivate) {
    var box = el(onActivate ? "button" : "div", "bi-kpi" + (onActivate ? " bi-kpi-action" : ""));
    if (onActivate) {
      box.type = "button";
      box.addEventListener("click", onActivate);
      bindAttr(box, "aria-label", msg("aria.kpi", "{label}: {value}", {
        label: label, value: typeof value === "number" ? value : String(value == null ? 0 : value),
      }));
    }
    box.appendChild(el("div", "bi-kpi-label", label));
    var shown = (typeof value === "number") ? BI.fmt.num(value) : String(value == null ? "0" : value);
    box.appendChild(el("div", "bi-kpi-value" + (accent ? " bi-accent" : ""), shown));
    return box;
  };

  UI.sevLabel = function (sev) {
    var lab = el("span", "bi-sev-label bi-sev-" + sev);
    lab.appendChild(el("span", "bi-bar"));
    var fallback = sev ? sev.charAt(0).toUpperCase() + sev.slice(1) : "Info";
    lab.appendChild(el("span", null, msg("severity." + sev, fallback)));
    return lab;
  };

  UI.partyTag = function (isFirstParty) {
    return isFirstParty === false
      ? UI.tag(msg("party.third_party", "Third-party"), "bi-vendor")
      : UI.tag(msg("party.first_party", "First-party"), "bi-firstparty");
  };

  // A static (non-virtualized) table for small collections. headers: [str]; rows: [[cell]].
  // A cell is a Node, a string, or {node, cls}.
  UI.table = function (headers, rows, empty, options) {
    options = options || {};
    if (!rows.length) {
      var noData = el("div", "bi-empty", empty || msg("empty.no_data", "No data."));
      noData.setAttribute("role", "status");
      return noData;
    }
    var wrap = el("div", "bi-scroll-x");
    var t = el("table", "bi-table");
    if (options.label) { bindAttr(t, "aria-label", options.label); }
    var thead = el("thead"), htr = el("tr");
    headers.forEach(function (h) {
      var th = el("th", null, h);
      th.setAttribute("scope", "col");
      htr.appendChild(th);
    });
    thead.appendChild(htr); t.appendChild(thead);
    var tb = el("tbody");
    rows.forEach(function (cells, rowIndex) {
      var tr = el("tr");
      if (options.onRowClick) {
        tr.className = "bi-table-action";
        tr.tabIndex = 0;
        if (options.rowLabel) { tr.setAttribute("aria-label", options.rowLabel(cells, rowIndex)); }
        tr.addEventListener("click", function () { options.onRowClick(cells, rowIndex); });
        tr.addEventListener("keydown", function (event) {
          if (event.key === "Enter" || event.key === " ") {
            event.preventDefault(); options.onRowClick(cells, rowIndex);
          }
        });
      }
      cells.forEach(function (c) {
        var td = el("td");
        if (c && c.nodeType) { td.appendChild(c); }
        else if (c && c.node) { td.appendChild(c.node); if (c.cls) { td.className = c.cls; } }
        else if (BI.i18n && BI.i18n.isMessage && BI.i18n.isMessage(c)) {
          BI.i18n.bindMessage(td, c);
        }
        else { td.textContent = c == null ? "" : String(c); }
        tr.appendChild(td);
      });
      tb.appendChild(tr);
    });
    t.appendChild(tb); wrap.appendChild(t); return wrap;
  };

  // Polite status region for one surface: inside an open dialog (whose background is inert) or
  // on the page.
  function liveRegion(anchor) {
    var host = (anchor && anchor.closest && anchor.closest("[role='dialog']")) || document.body;
    for (var i = 0; i < host.children.length; i++) {
      if (host.children[i].classList.contains("bi-live")) { return host.children[i]; }
    }
    var region = el("div", "bi-live bi-sr-only");
    region.setAttribute("role", "status");
    region.setAttribute("aria-live", "polite");
    region.setAttribute("aria-atomic", "true");
    region.setAttribute("data-testid", "live-status");
    host.appendChild(region);
    return region;
  }

  // Announce a message to screen readers. The region is emptied first so a repeated message is
  // announced again.
  UI.announce = function (message, anchor) {
    var region = liveRegion(anchor);
    var text = BI.i18n && BI.i18n.value ? BI.i18n.value(message) : String(message);
    region.textContent = "";
    window.setTimeout(function () { region.textContent = text; }, 30);
  };

  function copyHost(anchor) {
    return (anchor && anchor.closest && anchor.closest("[data-copy-host]")) || (anchor && anchor.parentNode);
  }

  // Second copy route: a hidden textarea and document.execCommand("copy"). Focus returns to
  // where it was.
  function copyWithCommand(text, anchor) {
    var area = document.createElement("textarea");
    area.value = text;
    area.readOnly = true;
    area.tabIndex = -1;
    area.setAttribute("aria-hidden", "true");
    area.className = "bi-copy-buffer";
    var host = (anchor && anchor.closest && anchor.closest("[role='dialog']")) || document.body;
    var focused = document.activeElement;
    host.appendChild(area);
    var copied = false;
    try {
      area.focus();
      area.select();
      area.setSelectionRange(0, text.length);
      copied = typeof document.execCommand === "function" && document.execCommand("copy") === true;
    } catch (error) {
      copied = false;
    }
    area.remove();
    if (focused && focused.focus) { focused.focus(); }
    return copied;
  }

  // Last route: the text opens selected below its copy control, for a manual copy.
  function openManualCopy(text, anchor) {
    var host = copyHost(anchor);
    var box = el("div", "bi-copy-manual");
    box.setAttribute("data-testid", "manual-copy");
    box.appendChild(el("p", "bi-note", msg("copy.manual",
      "Copying was blocked. The text below is selected; copy it with the keyboard.")));
    var area = el("textarea", "bi-copy-area");
    area.value = text;
    area.readOnly = true;
    area.rows = Math.min(12, text.split("\n").length + 1);
    bindAttr(area, "aria-label", msg("aria.copy_manual_text", "Text to copy"));
    box.appendChild(area);
    var close = el("button", "bi-btn", msg("action.close", "Close"));
    close.type = "button";
    bindAttr(close, "aria-label", msg("aria.copy_manual_close", "Close the text to copy"));
    close.addEventListener("click", function () {
      box.remove();
      if (anchor && anchor.focus) { anchor.focus(); }
    });
    box.appendChild(close);
    if (host && host.parentNode) {
      var existing = host.nextSibling;
      if (existing && existing.classList && existing.classList.contains("bi-copy-manual")) { existing.remove(); }
      host.parentNode.insertBefore(box, host.nextSibling);
    } else {
      document.body.appendChild(box);
    }
    area.focus();
    area.select();
  }

  // Copy `text`: the Clipboard API first, then execCommand, then a selected text area for a manual
  // copy (F02 §15.4). The outcome is announced through a polite live region.
  UI.copyText = function (text, anchor) {
    text = String(text == null ? "" : text);
    function copied() { UI.announce(msg("copy.done", "Copied to the clipboard."), anchor); }
    function fallback() {
      if (copyWithCommand(text, anchor)) { copied(); return; }
      openManualCopy(text, anchor);
      UI.announce(msg("copy.failed", "Copying failed. The text is shown selected for a manual copy."), anchor);
    }
    var clipboard = navigator.clipboard;
    if (!clipboard || typeof clipboard.writeText !== "function") { fallback(); return; }
    var pending;
    try {
      pending = clipboard.writeText(text);
    } catch (error) {
      fallback();
      return;
    }
    if (pending && typeof pending.then === "function") { pending.then(copied, fallback); }
    else { copied(); }
  };

  // A copy button. `getText` is read at click time; `ariaLabel` names what is copied.
  UI.copyButton = function (label, ariaLabel, getText) {
    var button = el("button", "bi-btn bi-copy-btn", label);
    button.type = "button";
    bindAttr(button, "aria-label", ariaLabel || label);
    button.addEventListener("click", function (event) {
      event.stopPropagation();
      UI.copyText(getText(), button);
    });
    return button;
  };

  // Save `text` as a file through a Blob URL and a[download]; the dashboard never navigates.
  UI.download = function (filename, text, type) {
    var blob = new Blob([text], { type: type || "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.hidden = true;
    link.download = filename;
    link.href = url;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 0);
  };
})(window.BI = window.BI || {});
