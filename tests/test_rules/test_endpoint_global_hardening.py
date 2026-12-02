"""Browser-global provenance regressions that require exact JavaScript state semantics."""

from __future__ import annotations

from functools import partial

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.endpoints import EndpointDetector

_HOSTS = ("window", "globalThis", "self")
_NATIVES = ("fetch", "Request", "URL", "XMLHttpRequest")


def _analyze(source: str) -> dict[str, RuleResult]:
    parsed = parse_js(source)
    assert parsed.success
    ir = build_ir(parsed.ast, "fixture.js", "hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="hash",
        source_content=source,
    )
    return {
        finding.extracted_value: finding
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    }


def _use(native: str, target: str, url: str, suffix: str, *, transport: str = "fetch") -> tuple[str, str]:
    if native == "fetch":
        return f'({target})("{url}");', url
    if native == "Request":
        return f'{transport}(new ({target})("{url}"));', url
    if native == "URL":
        return (
            f'{transport}(new ({target})("{url}", "https://api.example"));',
            f"https://api.example{url}",
        )
    return (
        f"""
        const xhr{suffix} = new ({target})();
        xhr{suffix}.open("POST", "{url}");
        xhr{suffix}.send();
        """,
        url,
    )


@pytest.mark.parametrize("host", _HOSTS)
@pytest.mark.parametrize("native", _NATIVES)
def test_computed_global_native_keys_follow_current_lexical_value(
    host: str,
    native: str,
) -> None:
    # Constructor calls and the unknown global setter may replace fetch. Only
    # the saved transport is stable while this test changes constructor slots.
    use = partial(_use, transport="SavedFetch")
    killed, killed_url = use(native, native, "/api/computed-killed", "Killed")
    stale, stale_url = use(native, native, "/api/computed-stale", "Stale")
    restored, restored_url = use(
        native,
        f"{host}[key]",
        "/api/computed-restored",
        "Restored",
    )
    later, later_url = use(
        native,
        f"{host}[laterKey]",
        "/api/computed-later-native",
        "Later",
    )
    findings = _analyze(
        f"""
        const SavedFetch = fetch;
        const SavedNative = {host}.{native};
        let key = "{native}";
        {host}[key] = customNative;
        {killed}

        key = "other";
        {host}[key] = SavedNative;
        {stale}

        key = "{native}";
        {host}[key] = SavedNative;
        {restored}

        let laterKey = "other";
        laterKey = "{native}";
        {later}
        """
    )

    assert killed_url not in findings
    assert stale_url not in findings
    assert restored_url in findings
    assert later_url in findings


@pytest.mark.parametrize("host", _HOSTS)
@pytest.mark.parametrize("native", _NATIVES)
def test_computed_global_native_keys_do_not_bypass_tdz_or_unknown_join(
    host: str,
    native: str,
) -> None:
    tdz_use, tdz_url = _use(native, native, "/api/computed-tdz", "Tdz")
    joined_use, joined_url = _use(
        native,
        native,
        "/api/computed-unknown-join",
        "Joined",
    )
    findings = _analyze(
        f"""
        const SavedNative = {host}.{native};
        {host}.{native} = customNative;
        {host}[futureKey] = SavedNative;
        const futureKey = "{native}";
        {tdz_use}

        let branchKey = "{native}";
        if (runtimeFlag) {{
            branchKey = "other";
        }}
        {host}[branchKey] = SavedNative;
        {joined_use}
        """
    )

    assert tdz_url not in findings
    assert joined_url not in findings


@pytest.mark.parametrize("native", _NATIVES)
def test_qualified_and_unqualified_global_native_names_share_one_slot(
    native: str,
) -> None:
    use = partial(_use, transport="SavedFetch")
    first_killed, first_killed_url = use(
        native, native, "/api/cross-slot-killed-qualified", "KilledQualified"
    )
    first_restored, first_restored_url = use(
        native,
        f"globalThis.{native}",
        "/api/cross-slot-restored-unqualified",
        "RestoredUnqualified",
    )
    second_killed, second_killed_url = use(
        native,
        f"self.{native}",
        "/api/cross-slot-killed-unqualified",
        "KilledUnqualified",
    )
    second_restored, second_restored_url = use(
        native, native, "/api/cross-slot-restored-qualified", "RestoredQualified"
    )
    findings = _analyze(
        f"""
        const SavedFetch = fetch;
        const SavedNative = {native};
        window.{native} = customNative;
        {first_killed}

        {native} = SavedNative;
        {first_restored}

        {native} = customNative;
        {second_killed}

        self.{native} = SavedNative;
        {second_restored}
        """
    )

    assert first_killed_url not in findings
    assert second_killed_url not in findings
    assert first_restored_url in findings
    assert second_restored_url in findings


def test_lexical_native_shadows_remain_independent_from_browser_global_slots() -> None:
    findings = _analyze(
        """
        {
            const fetch = customFetch;
            fetch("/api/lexical-fetch");
            window.fetch("/api/global-fetch");
        }
        function localRequest(Request) {
            const SavedFetch = fetch;
            const SavedRequest = globalThis.Request;
            fetch(new Request("/api/lexical-request"));
            SavedFetch(new SavedRequest("/api/global-request"));
        }
        """
    )

    assert set(findings) == {"/api/global-fetch", "/api/global-request", "${dynamic}"}
    assert findings["${dynamic}"].confidence.value == "low"


@pytest.mark.parametrize("native", _NATIVES)
def test_destructuring_defaults_run_only_for_exact_missing_or_undefined(
    native: str,
) -> None:
    wrong_native = "Request" if native == "fetch" else "fetch"
    positive_fragments: list[str] = []
    positive_urls: list[str] = []
    negative_fragments: list[str] = []
    negative_urls: list[str] = []
    for target, url, suffix in (
        ("missingAlias", "/api/default-object-missing", "ObjectMissing"),
        ("arrayAlias", "/api/default-array-missing", "ArrayMissing"),
        ("assignedAlias", "/api/default-assignment-missing", "AssignmentMissing"),
        ("undefinedAlias", "/api/default-explicit-undefined", "Undefined"),
    ):
        fragment, expected = _use(native, target, url, suffix)
        positive_fragments.append(fragment)
        positive_urls.append(expected)
    for target, url, suffix in (
        ("presentAlias", "/api/default-present-custom", "Present"),
        ("wrongAlias", "/api/default-present-wrong", "Wrong"),
        ("unknownAlias", "/api/default-unknown-source", "Unknown"),
        ("nullAlias", "/api/default-present-null", "Null"),
    ):
        fragment, expected = _use(native, target, url, suffix)
        negative_fragments.append(fragment)
        negative_urls.append(expected)

    findings = _analyze(
        f"""
        const {{slot: missingAlias = {native}}} = {{}};
        {positive_fragments[0]}
        const [arrayAlias = {native}] = [];
        {positive_fragments[1]}
        let assignedAlias;
        ({{slot: assignedAlias = {native}}} = {{}});
        {positive_fragments[2]}
        const {{slot: undefinedAlias = {native}}} = {{slot: undefined}};
        {positive_fragments[3]}

        const {{slot: presentAlias = {native}}} = {{slot: customNative}};
        {negative_fragments[0]}
        const {{slot: wrongAlias = {native}}} = {{slot: {wrong_native}}};
        {negative_fragments[1]}
        const {{slot: unknownAlias = {native}}} = runtimeSource;
        {negative_fragments[2]}
        const {{slot: nullAlias = {native}}} = {{slot: null}};
        {negative_fragments[3]}
        """
    )

    assert set(positive_urls) <= set(findings)
    assert set(negative_urls).isdisjoint(findings)


@pytest.mark.parametrize("host", _HOSTS)
@pytest.mark.parametrize("native", _NATIVES)
def test_destructuring_default_member_targets_restore_only_when_missing(
    host: str,
    native: str,
) -> None:
    restored_use, restored_url = _use(
        native, native, "/api/default-target-restored", "TargetRestored"
    )
    present_use, present_url = _use(
        native, native, "/api/default-target-present", "TargetPresent"
    )
    findings = _analyze(
        f"""
        const SavedNative = {native};
        {host}.{native} = customNative;
        ({{slot: {host}.{native} = SavedNative}} = {{}});
        {restored_use}

        {host}.{native} = customNative;
        ({{slot: {host}.{native} = SavedNative}} = {{slot: customNative}});
        {present_use}
        """
    )

    assert restored_url in findings
    assert present_url not in findings


def test_switch_and_try_join_identical_native_state_on_every_reachable_exit() -> None:
    findings = _analyze(
        """
        const SavedFetch = fetch;
        switch (mode) {
            case "one":
                window.fetch = customFetch;
                break;
            default:
                self.fetch = customFetch;
        }
        fetch("/api/switch-all-killed");

        globalThis.fetch = customFetch;
        switch (mode) {
            case "one":
                window.fetch = SavedFetch;
                break;
            default:
                self.fetch = SavedFetch;
        }
        const switchRestored = fetch;
        switchRestored("/api/switch-all-restored");

        try {
            window.fetch = customFetch;
        } catch (error) {
            self.fetch = customFetch;
        }
        fetch("/api/try-all-killed");

        window.fetch = customFetch;
        try {
            globalThis.fetch = SavedFetch;
        } catch (error) {
            self.fetch = SavedFetch;
        }
        const tryRestored = fetch;
        tryRestored("/api/try-all-restored");

        window.fetch = customFetch;
        switch (mode) {
            case "one":
                window.fetch = SavedFetch;
                break;
            default:
                self.fetch = customFetch;
        }
        fetch("/api/switch-divergent");
        """
    )

    assert set(findings) == {
        "/api/switch-all-restored",
        "/api/try-all-restored",
    }


@pytest.mark.parametrize("host", _HOSTS)
@pytest.mark.parametrize("native", _NATIVES)
def test_delete_global_native_members_kills_shared_provenance(
    host: str,
    native: str,
) -> None:
    use = partial(_use, transport="SavedFetch")
    direct_use, direct_url = use(native, native, "/api/delete-direct", "DeleteDirect")
    computed_use, computed_url = use(
        native, native, "/api/delete-computed", "DeleteComputed"
    )
    restored_use, restored_url = use(
        native,
        f"globalThis.{native}",
        "/api/delete-restored",
        "DeleteRestored",
    )
    findings = _analyze(
        f"""
        const SavedFetch = fetch;
        const SavedNative = {native};
        delete {host}.{native};
        try {{ {direct_use} }} catch {{}}
        {host}.{native} = SavedNative;

        const key = "{native}";
        delete {host}[key];
        try {{ {computed_use} }} catch {{}}
        self.{native} = SavedNative;
        {restored_use}
        """
    )

    assert direct_url not in findings
    assert computed_url not in findings
    assert restored_url in findings


def test_unknown_computed_delete_conservatively_kills_every_tracked_native() -> None:
    findings = _analyze(
        """
        delete window[runtimeKey];
        fetch("/api/delete-unknown-fetch");
        fetch(new Request("/api/delete-unknown-request"));
        fetch(new URL("/api/delete-unknown-url", "https://api.example"));
        const xhr = new XMLHttpRequest();
        xhr.open("GET", "/api/delete-unknown-xhr");
        xhr.send();
        """
    )

    assert not findings


def test_unshadowed_object_and_reflect_mutations_share_global_native_state() -> None:
    findings = _analyze(
        """
        const SavedFetch = fetch;
        const SavedRequest = Request;
        const SavedURL = URL;
        const SavedXHR = XMLHttpRequest;

        Object.assign(window, {
            fetch: customFetch,
            Request: CustomRequest,
            URL: CustomURL,
            XMLHttpRequest: CustomXHR
        });
        fetch("/api/assign-killed-fetch");
        fetch(new Request("/api/assign-killed-request"));
        fetch(new URL("/api/assign-killed-url", "https://api.example"));
        const killedXhr = new XMLHttpRequest();
        killedXhr.open("GET", "/api/assign-killed-xhr");
        killedXhr.send();

        Object.assign(globalThis, {
            fetch: SavedFetch,
            Request: SavedRequest,
            URL: SavedURL,
            XMLHttpRequest: SavedXHR
        });
        fetch("/api/assign-restored-fetch");
        fetch(new Request("/api/assign-restored-request"));
        fetch(new URL("/api/assign-restored-url", "https://api.example"));
        const restoredXhr = new XMLHttpRequest();
        restoredXhr.open("POST", "/api/assign-restored-xhr");
        restoredXhr.send();

        Object.defineProperty(window, "fetch", {value: customFetch});
        fetch("/api/define-property-killed");
        Object.defineProperty(self, "fetch", {value: SavedFetch});
        fetch("/api/define-property-restored");

        Object.defineProperties(window, {
            Request: {value: CustomRequest},
            URL: {get() { return SavedURL; }}
        });
        const GetterURL = URL;
        SavedFetch(new Request("/api/define-properties-killed-request"));
        SavedFetch(new GetterURL("/api/define-properties-killed-url", "https://api.example"));
        Object.defineProperties(self, {
            Request: {value: SavedRequest},
            URL: {value: SavedURL}
        });
        SavedFetch(new Request("/api/define-properties-restored-request"));
        SavedFetch(new URL("/api/define-properties-restored-url", "https://api.example"));

        Reflect.set(window, "XMLHttpRequest", CustomXHR);
        const reflectedKilled = new XMLHttpRequest();
        reflectedKilled.open("GET", "/api/reflect-killed");
        reflectedKilled.send();
        Reflect.set(globalThis, "XMLHttpRequest", SavedXHR);
        const reflectedRestored = new XMLHttpRequest();
        reflectedRestored.open("DELETE", "/api/reflect-restored");
        reflectedRestored.send();
        """
    )

    assert set(findings) == {
        "/api/assign-restored-fetch",
        "/api/assign-restored-request",
        "https://api.example/api/assign-restored-url",
        "/api/assign-restored-xhr",
        "/api/define-property-restored",
        # The getter returns SavedURL, so this formerly named "killed" call is native.
        "https://api.example/api/define-properties-killed-url",
        "/api/define-properties-restored-request",
        "https://api.example/api/define-properties-restored-url",
        "/api/reflect-restored",
        "${dynamic}",
    }
    assert findings["${dynamic}"].confidence.value == "low"


def test_unknown_or_shadowed_global_mutation_intrinsics_revoke_exposed_native_state() -> None:
    findings = _analyze(
        """
        const SavedFetch = fetch;
        window.fetch = customFetch;
        Object.defineProperty(window, runtimeKey, {value: SavedFetch});
        fetch("/api/unknown-key-no-restore");
        Object.assign(window, {...runtimeSource});
        fetch("/api/unknown-spread-no-restore");

        window.fetch = SavedFetch;
        {
            const Object = localObject;
            const Reflect = localReflect;
            Object.assign(window, {fetch: customFetch});
            Reflect.set(window, "fetch", customFetch);
        }
        fetch("/api/shadowed-intrinsics-unknown-global");
        SavedFetch("/api/shadowed-intrinsics-saved-native");
        window.fetch = SavedFetch;
        fetch("/api/shadowed-intrinsics-restored-global");
        """
    )

    # Shadowed mutation helpers are opaque and receive the real global object.
    # Saved function values survive slot replacement and can explicitly restore it.
    assert set(findings) == {
        "/api/shadowed-intrinsics-saved-native",
        "/api/shadowed-intrinsics-restored-global",
    }
