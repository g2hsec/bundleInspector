"""Global names and marks of a page that the browser has open.

The names are fixed and only versions are read with them: `__NUXT__` or `drupalSettings` may hold a
token. Getters are not run. The page can still replace what the script uses, so its answer is checked
again (`decode_runtime_signals`).
"""

from __future__ import annotations

import re

RUNTIME_SIGNALS_SCRIPT = r"""
() => {
  const describe = Object.getOwnPropertyDescriptor;
  const own = (target, name) => {
    try {
      if (target === null || (typeof target !== "object" && typeof target !== "function")) return undefined;
      const entry = describe(target, name);
      return entry && "value" in entry ? entry.value : undefined;
    } catch { return undefined; }
  };
  const version = (value) =>
    typeof value === "string" && value.length <= 32 && /^\d/.test(value) ? value : null;
  const found = [];
  const add = (name, value) => { if (found.length < 48) found.push([name, version(value)]); };

  const paths = {
    React: ["version"], ReactDOM: ["version"], Vue: ["version"], angular: ["version", "full"], jQuery: ["fn", "jquery"],
    next: ["version"], drupalSettings: [], __svelte: [],
    __NEXT_DATA__: [], __next_f: [], __NUXT__: [], __remixContext: [], __reactRouterContext: [], webpackJsonp: [],
    TURBOPACK: [], __VUE__: [], wpApiSettings: [], livewireScriptConfig: [], xeVid: [], g5_url: [],
  };
  for (const name of Object.keys(paths)) {
    let value = own(window, name);
    if (value === undefined || value === null) continue;
    for (const step of paths[name]) value = own(value, step);
    add(name, value);
  }
  if (own(own(window, "Drupal"), "settings")) add("Drupal.settings", null);
  let prefixed = 0;
  for (const name of Object.keys(window)) {
    if (prefixed < 4 && /^(?:webpackChunk|__sveltekit_)[\w$@.-]{0,64}$/.test(name)) { prefixed += 1; add(name, null); }
  }

  const nodes = [document.body, ...document.querySelectorAll("body > *, #app, #root, #__next, #__nuxt, [data-v-app], [ng-version]")].slice(0, 64);
  const seen = new Set();
  const mark = (name, value) => { if (!seen.has(name)) { seen.add(name); add(name, value); } };
  for (const node of nodes) {
    if (!node) continue;
    const app = own(node, "__vue_app__");
    if (app) mark("dom:vue_app", own(app, "version"));
    if (own(node, "__vue__")) mark("dom:vue2", null);
    if (Object.keys(node).some((key) => key.startsWith("__reactContainer$"))) mark("dom:react_root", null);
    const ng = node.getAttribute("ng-version");
    if (ng) mark("dom:ng_version", ng);
  }
  return found;
}
"""
MAX_RUNTIME_SIGNALS = 48
_NAMES = frozenset(
    "React ReactDOM Vue angular jQuery next drupalSettings Drupal.settings __svelte __NEXT_DATA__ __next_f"
    " __NUXT__ __remixContext __reactRouterContext webpackJsonp TURBOPACK __VUE__ wpApiSettings"
    " livewireScriptConfig xeVid g5_url dom:vue_app dom:vue2 dom:react_root dom:ng_version".split()
)
_PREFIX = re.compile(r"(?:webpackChunk|__sveltekit_)[\w$@.-]{0,64}", re.ASCII)
_VERSION = re.compile(r"\d{1,4}(?:\.\d{1,5}){1,3}(?:[-+][0-9A-Za-z.]{1,20})?", re.ASCII)


def decode_runtime_signals(payload: object) -> list[str]:
    """``name`` or ``name version`` lines; what a page returns is untrusted."""
    found: set[str] = set()
    for item in payload[:MAX_RUNTIME_SIGNALS] if isinstance(payload, list) else []:
        if not (isinstance(item, list) and len(item) == 2 and isinstance(item[0], str)):
            continue
        name, value = item
        if name not in _NAMES and not _PREFIX.fullmatch(name):
            continue
        known = isinstance(value, str) and _VERSION.fullmatch(value)
        found.add(f"{name} {value}" if known else name)
    return sorted(found)
