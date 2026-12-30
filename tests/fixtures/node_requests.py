"""Which requests a script really sends, observed in Node.

``requests_in_node`` runs each source once with ``fetch``, ``axios`` and ``$.post`` replaced by
recorders. A name the source does not define is a *stand-in*: it can be called, constructed, read
and iterated (one item), is truthy, and calls every function it is given or that is assigned to an
``on...`` property once, later. So `emitter.on("x", resolve)` and `script.onload = resolve` settle.

``script_requests_in_node`` runs each source as a classic script of its own page: a top-level `var`
is a property of `window`, and axios instances read their `defaults` when a request is sent.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence

_DRIVER = r"""
const cases = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const settle = () => new Promise(done => setImmediate(done));
(async () => {
  const out = [];
  for (const [source, falsy] of cases) {
    const sent = []; let budget = 40;
    const later = (f, ...a) => { if (budget-- > 0) queueMicrotask(() => { try { f(...a) } catch {} }) };
    const standIn = new Proxy(function () {}, {
      get: (t, key) => key === "then" ? undefined : key === "length" ? 1
        : key === Symbol.iterator ? function* () { yield standIn }
        : key === Symbol.asyncIterator ? undefined
        : key === Symbol.toPrimitive ? () => "u" : standIn,
      set: (t, key, value) => { if (typeof value === "function" && String(key).startsWith("on")) later(value, standIn); return true },
      has: () => true, ownKeys: () => ["k", "prototype"],
      getOwnPropertyDescriptor: (t, key) => key === "prototype" ? Reflect.getOwnPropertyDescriptor(t, key)
        : { value: standIn, enumerable: true, configurable: true, writable: true },
      apply: (t, self, args) => {
        for (const a of args.flatMap(a => Object.prototype.toString.call(a) === "[object Arguments]" ? [...a] : [a]))
          if (typeof a === "function" && a !== standIn) later(a, standIn);
        return standIn;
      },
      construct: () => standIn,
    });
    const record = (method, url, body) => { sent.push([method, String(url), body === undefined ? null : String(body)]); return Promise.resolve(standIn) };
    const client = base => ({
      get: url => record("GET", base + url), post: (url, data) => record("POST", base + url, JSON.stringify(data)),
      create: config => client((config && config.baseURL) || ""),
    });
    const known = {
      fetch: (url, init) => record(((init && init.method) || "GET").toUpperCase(), url, init && init.body),
      axios: client(""), setTimeout: f => { later(f); return 1 }, requestAnimationFrame: f => later(f),
      window: standIn, document: standIn, undefined: undefined,
    };
    for (const name of falsy) known[name] = 0;
    const scope = new Proxy(known, {
      has: (t, key) => typeof key === "string",
      get: (t, key) => key === Symbol.unscopables ? undefined : key in t ? t[key] : key in globalThis ? globalThis[key] : standIn,
    });
    try { new Function("__scope", "with (__scope) { return (function () {\n" + source + "\n}).call(__scope.window) }")(scope) } catch {}
    for (let i = 0; i < 6; i++) await settle();
    out.push(sent);
  }
  process.stdout.write(JSON.stringify(out)); process.exit(0);
})();
process.on("unhandledRejection", () => {});
"""


def requests_in_node(
    sources: Sequence[str], *, falsy: Sequence[str] = (),
) -> list[list[tuple[str, str, str | None]]]:
    """The ``(method, URL, body)`` rows each source sends, in order; ``falsy`` names hold 0."""
    completed = subprocess.run(
        ["node", "-e", _DRIVER], input=json.dumps([[source, list(falsy)] for source in sources]),
        check=True, capture_output=True, encoding="utf-8", timeout=60,
    )
    return [[(row[0], row[1], row[2]) for row in rows] for rows in json.loads(completed.stdout)]


_SCRIPT_DRIVER = r"""
const vm = require("node:vm");
const cases = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const out = [];
for (const source of cases) {
  const sent = [];
  const record = url => { sent.push(String(url)); return new Promise(() => {}) };
  const client = defaults => ({
    defaults, get(url) { return record((this.defaults.baseURL || "") + url) },
    create: config => client({ ...config }),
  });
  const page = vm.createContext({ fetch: url => record(url), axios: client({}), $: { ajax: config => record(config.url) } });
  vm.runInContext("var window = globalThis, self = globalThis;", page);
  try { vm.runInContext(source, page) } catch (error) { sent.push("error: " + error.message) }
  out.push(sent);
}
process.stdout.write(JSON.stringify(out));
"""


def script_requests_in_node(sources: Sequence[str]) -> list[list[str]]:
    """The URLs each classic script requests while it runs, in order."""
    completed = subprocess.run(
        ["node", "-e", _SCRIPT_DRIVER], input=json.dumps(list(sources)),
        check=True, capture_output=True, encoding="utf-8", timeout=60,
    )
    return [[str(url) for url in urls] for urls in json.loads(completed.stdout)]
