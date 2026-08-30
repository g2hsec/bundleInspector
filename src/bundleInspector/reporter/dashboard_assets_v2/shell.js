(function () {
  "use strict";

  var MANIFEST_SCHEMA = "bundleinspector.report-manifest/v2";
  var CHUNK_SCHEMA = "bundleinspector.report-chunk/v2";
  var KINDS = ["metadata", "assets", "findings", "correlations", "clusters"];
  var MAX_CHUNK_BYTES = 8 * 1024 * 1024;
  var MAX_PAGE_RECORDS = 8192;
  var MAX_CACHE_PAGES = 2;
  var MAX_CACHE_BYTES = 2 * MAX_CHUNK_BYTES;
  var MAX_CHUNKS = 4096;
  var MAX_DEPTH = 64;
  var MAX_NODES = 250000;
  var UI_PAGE_RECORDS = 50;
  var cache = new Map();
  var cacheBytes = 0;
  var descriptorIndex = new Map();
  var findingDescriptors = [];
  var operationSequence = 0;
  var searchTimer = null;
  var activeApi = null;
  var activeManifest = null;
  var activeOrdinals = null;
  var activeQuery = "";
  var currentUiPage = 1;

  function fail() { throw new Error("Authenticated dashboard package unavailable."); }
  function object(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }
  function exactKeys(value, expected) {
    if (!object(value)) { return false; }
    var actual = Object.keys(value).sort();
    var wanted = expected.slice().sort();
    return actual.length === wanted.length
      && actual.every(function (key, index) { return key === wanted[index]; });
  }
  function uint(value, minimum, maximum) {
    return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
  }
  function lowerHex(value) { return typeof value === "string" && /^[0-9a-f]{64}$/.test(value); }
  function portable(value, allowEmpty) {
    return typeof value === "string"
      && ((allowEmpty && value === "") || /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value));
  }
  function countMap(value) {
    return object(value) && Object.keys(value).every(function (key) {
      return key.length > 0 && uint(value[key], 0, Number.MAX_SAFE_INTEGER);
    });
  }

  function validSummary(value) {
    var keys = ["findings_by_category", "findings_by_severity", "findings_by_tier",
      "total_clusters", "total_correlations", "total_findings", "total_js_files"];
    return exactKeys(value, keys)
      && uint(value.total_js_files, 0, Number.MAX_SAFE_INTEGER)
      && uint(value.total_findings, 0, Number.MAX_SAFE_INTEGER)
      && uint(value.total_correlations, 0, Number.MAX_SAFE_INTEGER)
      && uint(value.total_clusters, 0, Number.MAX_SAFE_INTEGER)
      && countMap(value.findings_by_category)
      && countMap(value.findings_by_severity)
      && countMap(value.findings_by_tier);
  }

  function validCounts(value) {
    var keys = ["assets", "clusters", "correlations", "findings", "metadata"];
    return exactKeys(value, keys)
      && value.metadata === 1
      && keys.every(function (key) {
        return uint(value[key], key === "metadata" ? 1 : 0, Number.MAX_SAFE_INTEGER);
      });
  }

  function validDescriptor(value) {
    var keys = ["byte_length", "commit_nonce", "kind", "ordinal_end", "ordinal_start",
      "record_count", "schema_revision", "sha256"];
    return exactKeys(value, keys)
      && KINDS.indexOf(value.kind) >= 0
      && uint(value.ordinal_start, 0, Number.MAX_SAFE_INTEGER)
      && uint(value.ordinal_end, 1, Number.MAX_SAFE_INTEGER)
      && uint(value.record_count, 1, MAX_PAGE_RECORDS)
      && value.ordinal_end - value.ordinal_start === value.record_count
      && uint(value.byte_length, 1, MAX_CHUNK_BYTES)
      && lowerHex(value.sha256)
      && value.schema_revision === CHUNK_SCHEMA
      && lowerHex(value.commit_nonce);
  }

  function validateManifest(value) {
    var keys = ["chunks", "commit_nonce", "generation_sequence", "job_id",
      "logical_byte_length", "logical_sha256", "record_counts", "report_id",
      "schema_revision", "summary", "total_chunk_bytes"];
    if (!exactKeys(value, keys)
      || value.schema_revision !== MANIFEST_SCHEMA
      || !portable(value.job_id, true)
      || !portable(value.report_id, false)
      || !uint(value.generation_sequence, 1, Number.MAX_SAFE_INTEGER)
      || !lowerHex(value.commit_nonce)
      || !uint(value.logical_byte_length, 1, Number.MAX_SAFE_INTEGER)
      || !lowerHex(value.logical_sha256)
      || !uint(value.total_chunk_bytes, 1, Number.MAX_SAFE_INTEGER)
      || !validSummary(value.summary)
      || !validCounts(value.record_counts)
      || !Array.isArray(value.chunks)
      || value.chunks.length < 1
      || value.chunks.length > MAX_CHUNKS) { fail(); }

    var expected = { metadata: 0, assets: 0, findings: 0, correlations: 0, clusters: 0 };
    var nextDescriptorIndex = new Map();
    var nextFindingDescriptors = [];
    var previousKind = -1;
    var totalBytes = 0;
    var metadataChunks = 0;
    value.chunks.forEach(function (descriptor) {
      if (!validDescriptor(descriptor) || descriptor.commit_nonce !== value.commit_nonce) { fail(); }
      var kindIndex = KINDS.indexOf(descriptor.kind);
      if (kindIndex < previousKind || descriptor.ordinal_start !== expected[descriptor.kind]) { fail(); }
      previousKind = kindIndex;
      expected[descriptor.kind] = descriptor.ordinal_end;
      totalBytes += descriptor.byte_length;
      if (!Number.isSafeInteger(totalBytes) || totalBytes > value.total_chunk_bytes) { fail(); }
      if (descriptor.kind === "metadata") { metadataChunks += 1; }
      var key = descriptorKey(descriptor);
      if (nextDescriptorIndex.has(key)) { fail(); }
      nextDescriptorIndex.set(key, descriptor);
      if (descriptor.kind === "findings") { nextFindingDescriptors.push(descriptor); }
    });
    if (metadataChunks !== 1 || totalBytes !== value.total_chunk_bytes) { fail(); }
    KINDS.forEach(function (kind) {
      if (expected[kind] !== value.record_counts[kind]) { fail(); }
    });
    descriptorIndex = nextDescriptorIndex;
    findingDescriptors = nextFindingDescriptors;
    return value;
  }

  function descriptorKey(descriptor) {
    return descriptor.kind + ":" + String(descriptor.ordinal_start);
  }
  function chunkName(descriptor) {
    var start = descriptor.ordinal_start.toString(16).padStart(16, "0");
    var end = descriptor.ordinal_end.toString(16).padStart(16, "0");
    return descriptor.kind + "-" + start + "-" + end + ".json";
  }
  function findDescriptor(kind, ordinalStart) {
    if (KINDS.indexOf(kind) < 0 || !uint(ordinalStart, 0, Number.MAX_SAFE_INTEGER)) { fail(); }
    var match = descriptorIndex.get(kind + ":" + String(ordinalStart));
    if (!match) { fail(); }
    return match;
  }

  async function readBounded(response, expectedBytes) {
    if (!response.ok || !response.body || typeof response.body.getReader !== "function") { fail(); }
    var reader = response.body.getReader();
    var chunks = [];
    var total = 0;
    while (true) {
      var next = await reader.read();
      if (next.done) { break; }
      if (!(next.value instanceof Uint8Array)) { await reader.cancel(); fail(); }
      total += next.value.byteLength;
      if (total > expectedBytes || total > MAX_CHUNK_BYTES) { await reader.cancel(); fail(); }
      chunks.push(next.value);
    }
    if (total !== expectedBytes) { fail(); }
    var payload = new Uint8Array(total);
    var offset = 0;
    chunks.forEach(function (chunk) { payload.set(chunk, offset); offset += chunk.byteLength; });
    return payload;
  }

  async function sha256(payload) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) { fail(); }
    var digest = await globalThis.crypto.subtle.digest("SHA-256", payload);
    return Array.from(new Uint8Array(digest)).map(function (value) {
      return value.toString(16).padStart(2, "0");
    }).join("");
  }

  function validatePage(value, descriptor) {
    var keys = ["commit_nonce", "kind", "ordinal_end", "ordinal_start", "record_count",
      "records", "schema_revision"];
    if (!exactKeys(value, keys)
      || value.kind !== descriptor.kind
      || value.ordinal_start !== descriptor.ordinal_start
      || value.ordinal_end !== descriptor.ordinal_end
      || value.record_count !== descriptor.record_count
      || value.schema_revision !== descriptor.schema_revision
      || value.commit_nonce !== descriptor.commit_nonce
      || !Array.isArray(value.records)
      || value.records.length !== descriptor.record_count) { fail(); }
    return value;
  }

  function deepFreeze(value, state, depth) {
    if (depth > MAX_DEPTH || state.nodes >= MAX_NODES) { fail(); }
    state.nodes += 1;
    if (value !== null && typeof value === "object") {
      Object.keys(value).forEach(function (key) { deepFreeze(value[key], state, depth + 1); });
      Object.freeze(value);
    }
    return value;
  }

  function evictCache() {
    while (cache.size > MAX_CACHE_PAGES || cacheBytes > MAX_CACHE_BYTES) {
      var first = cache.keys().next().value;
      var entry = cache.get(first);
      cache.delete(first);
      cacheBytes -= entry.bytes;
    }
  }

  async function readPage(manifest, kind, ordinalStart) {
    var descriptor = findDescriptor(kind, ordinalStart);
    var key = descriptorKey(descriptor);
    if (cache.has(key)) {
      var cached = cache.get(key);
      cache.delete(key);
      cache.set(key, cached);
      return cached.page;
    }
    var url = new URL("chunks/" + chunkName(descriptor), globalThis.location.href);
    if ((url.protocol !== "https:" && url.protocol !== "http:")
      || url.origin !== globalThis.location.origin) { fail(); }
    var response;
    try {
      response = await fetch(url.href, { credentials: "same-origin", cache: "no-store", redirect: "error" });
    } catch (_) { fail(); }
    var payload = await readBounded(response, descriptor.byte_length);
    if (await sha256(payload) !== descriptor.sha256) { fail(); }
    var decoded;
    try { decoded = new TextDecoder("utf-8", { fatal: true }).decode(payload); } catch (_) { fail(); }
    var page;
    try { page = JSON.parse(decoded); } catch (_) { fail(); }
    validatePage(page, descriptor);
    deepFreeze(page, { nodes: 0 }, 0);
    if (cache.has(key)) {
      cacheBytes -= cache.get(key).bytes;
      cache.delete(key);
    }
    cache.set(key, { page: page, bytes: descriptor.byte_length });
    cacheBytes += descriptor.byte_length;
    evictCache();
    return page;
  }

  function showSummary(manifest) {
    var summary = document.getElementById("summary");
    summary.textContent = manifest.summary.total_findings + " findings across "
      + manifest.summary.total_js_files + " JavaScript assets.";
    summary.hidden = false;
  }

  function descriptorContaining(ordinal) {
    if (!uint(ordinal, 0, Number.MAX_SAFE_INTEGER)) { fail(); }
    var low = 0;
    var high = findingDescriptors.length - 1;
    while (low <= high) {
      var middle = Math.floor((low + high) / 2);
      var descriptor = findingDescriptors[middle];
      if (ordinal < descriptor.ordinal_start) { high = middle - 1; }
      else if (ordinal >= descriptor.ordinal_end) { low = middle + 1; }
      else { return descriptor; }
    }
    fail();
  }

  function resultCount(ordinals) {
    return ordinals === null ? activeManifest.record_counts.findings : ordinals.length;
  }

  function pageCount(count) {
    return count === 0 ? 0 : Math.ceil(count / UI_PAGE_RECORDS);
  }

  function beginOperation(message) {
    operationSequence += 1;
    document.getElementById("records").setAttribute("aria-busy", "true");
    document.getElementById("status").textContent = message;
    document.getElementById("findings-previous").disabled = true;
    document.getElementById("findings-next").disabled = true;
    document.getElementById("findings-page").disabled = true;
    return operationSequence;
  }

  function updateControls(count, page) {
    var pages = pageCount(count);
    var previous = document.getElementById("findings-previous");
    var next = document.getElementById("findings-next");
    var selector = document.getElementById("findings-page");
    var findingCount = document.getElementById("finding-count");
    var first = count === 0 ? 0 : ((page - 1) * UI_PAGE_RECORDS) + 1;
    var last = Math.min(page * UI_PAGE_RECORDS, count);

    previous.disabled = pages === 0 || page <= 1;
    next.disabled = pages === 0 || page >= pages;
    selector.disabled = pages === 0;
    selector.min = "1";
    selector.max = String(Math.max(1, pages));
    selector.value = String(page);
    findingCount.dataset.count = String(count);
    findingCount.textContent = count === 0
      ? "Showing 0 of 0 findings."
      : "Showing " + String(first) + "-" + String(last) + " of " + String(count)
        + " findings (page " + String(page) + " of " + String(pages) + ").";
  }

  function commitRecords(encodedRecords, ordinals, query, count, page) {
    var records = document.getElementById("records");
    var fragment = document.createDocumentFragment();
    encodedRecords.forEach(function (encoded) {
      var item = document.createElement("pre");
      item.textContent = encoded;
      fragment.appendChild(item);
    });
    records.replaceChildren(fragment);
    records.dataset.page = String(page);
    records.hidden = false;
    activeOrdinals = ordinals;
    activeQuery = query;
    currentUiPage = page;
    updateControls(count, page);
  }

  function settleOperation(token) {
    if (token !== operationSequence) { return false; }
    document.getElementById("records").setAttribute("aria-busy", "false");
    document.getElementById("pages").hidden = false;
    document.getElementById("status").textContent = "Authenticated report ready.";
    return true;
  }

  function ordinalsForPage(ordinals, page, count) {
    var pages = pageCount(count);
    if (!uint(page, 1, Math.max(1, pages)) || (pages === 0 && page !== 1)) { fail(); }
    var start = (page - 1) * UI_PAGE_RECORDS;
    var end = Math.min(start + UI_PAGE_RECORDS, count);
    var selected = [];
    for (var index = start; index < end; index += 1) {
      selected.push(ordinals === null ? index : ordinals[index]);
    }
    return selected;
  }

  async function loadUiPage(api, ordinals, page, token) {
    var count = resultCount(ordinals);
    var selected = ordinalsForPage(ordinals, page, count);
    var encodedRecords = [];
    var index = 0;
    while (index < selected.length) {
      if (token !== operationSequence) { return null; }
      var descriptor = descriptorContaining(selected[index]);
      var chunk = await api.readPage("findings", descriptor.ordinal_start);
      if (token !== operationSequence) { return null; }
      while (index < selected.length && selected[index] < descriptor.ordinal_end) {
        if (selected[index] < descriptor.ordinal_start) { fail(); }
        var record = chunk.records[selected[index] - descriptor.ordinal_start];
        var encoded = JSON.stringify(record, null, 2);
        if (typeof encoded !== "string") { fail(); }
        encodedRecords.push(encoded);
        index += 1;
      }
    }
    return { count: count, encodedRecords: encodedRecords, page: page };
  }

  async function showUiPage(ordinals, query, page) {
    var token = beginOperation("Loading authenticated findings.");
    try {
      var loaded = await loadUiPage(activeApi, ordinals, page, token);
      if (loaded === null || token !== operationSequence) { return; }
      commitRecords(loaded.encodedRecords, ordinals, query, loaded.count, loaded.page);
      settleOperation(token);
    } catch (_) { closeDashboard(); }
  }

  function yieldToBrowser() {
    return new Promise(function (resolve) { globalThis.setTimeout(resolve, 0); });
  }

  async function scanFindings(query, token) {
    var ordinals = [];
    var firstPageRecords = [];
    for (var descriptorIndexValue = 0;
      descriptorIndexValue < findingDescriptors.length;
      descriptorIndexValue += 1) {
      if (token !== operationSequence) { return null; }
      var descriptor = findingDescriptors[descriptorIndexValue];
      var chunk = await activeApi.readPage("findings", descriptor.ordinal_start);
      if (token !== operationSequence) { return null; }
      for (var recordIndex = 0; recordIndex < chunk.records.length; recordIndex += 1) {
        if ((recordIndex & 255) === 0 && token !== operationSequence) { return null; }
        var record = chunk.records[recordIndex];
        var searchable = JSON.stringify(record);
        if (typeof searchable !== "string") { fail(); }
        if (searchable.toLowerCase().indexOf(query) >= 0) {
          ordinals.push(descriptor.ordinal_start + recordIndex);
          if (firstPageRecords.length < UI_PAGE_RECORDS) {
            var encoded = JSON.stringify(record, null, 2);
            if (typeof encoded !== "string") { fail(); }
            firstPageRecords.push(encoded);
          }
        }
      }
      await yieldToBrowser();
    }
    return { encodedRecords: firstPageRecords, ordinals: ordinals };
  }

  async function applySearch(value) {
    var query = String(value).toLowerCase();
    if (query.trim() === "") {
      document.getElementById("finding-search").value = "";
      await showUiPage(null, "", 1);
      return;
    }
    var token = beginOperation("Searching authenticated findings.");
    try {
      var result = await scanFindings(query, token);
      if (result === null || token !== operationSequence) { return; }
      commitRecords(result.encodedRecords, result.ordinals, query, result.ordinals.length, 1);
      settleOperation(token);
    } catch (_) { closeDashboard(); }
  }

  function clearSearchTimer() {
    if (searchTimer !== null) {
      globalThis.clearTimeout(searchTimer);
      searchTimer = null;
    }
  }

  function scheduleSearch() {
    clearSearchTimer();
    searchTimer = globalThis.setTimeout(function () {
      searchTimer = null;
      applySearch(document.getElementById("finding-search").value);
    }, 150);
  }

  function requestedPage() {
    var value = Number(document.getElementById("findings-page").value);
    var pages = pageCount(resultCount(activeOrdinals));
    if (!Number.isSafeInteger(value) || value < 1 || value > pages) {
      document.getElementById("findings-page").value = String(currentUiPage);
      return;
    }
    showUiPage(activeOrdinals, activeQuery, value);
  }

  function bindControls() {
    var search = document.getElementById("finding-search");
    search.addEventListener("input", scheduleSearch);
    search.addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        clearSearchTimer();
        applySearch(search.value);
      }
    });
    document.getElementById("search-clear").addEventListener("click", function () {
      clearSearchTimer();
      search.value = "";
      showUiPage(null, "", 1);
    });
    document.getElementById("findings-previous").addEventListener("click", function () {
      if (currentUiPage > 1) {
        showUiPage(activeOrdinals, activeQuery, currentUiPage - 1);
      }
    });
    document.getElementById("findings-next").addEventListener("click", function () {
      if (currentUiPage < pageCount(resultCount(activeOrdinals))) {
        showUiPage(activeOrdinals, activeQuery, currentUiPage + 1);
      }
    });
    document.getElementById("findings-page").addEventListener("change", requestedPage);
    document.getElementById("findings-page").addEventListener("keydown", function (event) {
      if (event.key === "Enter") {
        event.preventDefault();
        requestedPage();
      }
    });
  }

  function closeDashboard() {
    operationSequence += 1;
    clearSearchTimer();
    delete globalThis.BundleInspectorDashboardV2;
    activeApi = null;
    activeManifest = null;
    activeOrdinals = null;
    cache.clear();
    cacheBytes = 0;
    document.getElementById("summary").hidden = true;
    document.getElementById("pages").hidden = true;
    var records = document.getElementById("records");
    records.replaceChildren();
    records.hidden = true;
    records.setAttribute("aria-busy", "false");
    records.removeAttribute("data-page");
    document.getElementById("finding-count").dataset.count = "0";
    document.getElementById("status").textContent = "Authenticated dashboard package unavailable.";
  }

  async function initialize() {
    if (globalThis.location.protocol !== "https:" && globalThis.location.protocol !== "http:") { fail(); }
    var island = document.getElementById("bundleinspector-manifest-v2");
    if (!island) { fail(); }
    var manifest = validateManifest(JSON.parse(island.textContent));
    deepFreeze(manifest, { nodes: 0 }, 0);
    var api = Object.freeze({
      manifest: manifest,
      readPage: function (kind, ordinalStart) { return readPage(manifest, kind, ordinalStart); }
    });
    activeManifest = manifest;
    activeApi = api;
    globalThis.BundleInspectorDashboardV2 = api;
    showSummary(manifest);
    bindControls();
    var token = beginOperation("Validating report package");
    var loaded = await loadUiPage(api, null, 1, token);
    if (loaded === null || token !== operationSequence) { return; }
    commitRecords(loaded.encodedRecords, null, "", loaded.count, loaded.page);
    settleOperation(token);
  }

  initialize().catch(function () { closeDashboard(); });
}());
