"""Fixed pre-optimization digest, budget, and subclass behavior contracts."""

from __future__ import annotations

import pytest

from bundleInspector.parser.js_string_codec import canonical_ast_structural_digest

# Generated from git show HEAD:src/bundleInspector/parser/js_string_codec.py.
# HEAD: a3f855dae38095b05269b562f901b07937b646fc
# Source SHA256: 3d220a0a05aecfb25d71923d66dfd01e8e9c567f99f5f10089d3b7ac81493265
SEAL = "_bundleinspector_ast_structural_sha256"


def _fixture(name):
    if name in ("alias", "distinct"):
        shared = {"v": [1, "x"]}
        return {"a": shared, "b": shared if name == "alias" else {"v": [1, "x"]}}
    if name == "list_cycle":
        cycle = []
        cycle.append(cycle)
        return {"x": cycle}
    if name == "dict_cycle":
        cycle = {}
        cycle["self"] = cycle
        return cycle
    return {
        "mixed": {
            "s": "h\u00e9\U0001f600\ud800",
            "n": None,
            "b": [True, False],
            "v": [0, -2, 1.5, -0.0, 10**70],
        },
        "boundaries": {
            "a" * 63: "x" * 63,
            "b" * 64: "\u00e9" * 32,
            "c" * 128: "\U0001f600" * 32,
            "d": "\ud800" * 21,
            "e": "\ud800" * 21 + "x",
            "f": "\ud800" * 42 + "xx",
        },
        "sorted": {"z": [1, 2], "a": "ok"},
        "sorted_reversed": {"a": "ok", "z": [1, 2]},
        "list_reversed": {"z": [2, 1], "a": "ok"},
        "without_seal": {"x": 1},
        "root_seal": {"x": 1, SEAL: "ignored"},
        "nested_seal": {"x": {SEAL: "included"}},
        "nested_no_seal": {"x": {}},
        "invalid_key": {1: "x"},
        "mixed_keys": {"x": 1, 2: "y"},
        "invalid_tuple": {"x": (1,)},
        "invalid_bytes": {"x": b"x"},
        "invalid_object": {"x": object()},
    }[name]


GOLDENS = {
    "mixed": (
        "f44236890b90fa6a532118dfae3199dca0a79abdb13cb06c2aa0aae0068d4e9b",
        17,
        None,
    ),
    "boundaries": (
        "dbd2fadbd30daab6725180be5a1327c9cdbd720137cfe64f92eee87293f2207a",
        22,
        None,
    ),
    "sorted": (
        "8ac36d73d6c3f95b865894d005b3c73a6716bfadb1e743e7f45ae90b40d9cdb1",
        7,
        None,
    ),
    "sorted_reversed": (
        "8ac36d73d6c3f95b865894d005b3c73a6716bfadb1e743e7f45ae90b40d9cdb1",
        7,
        None,
    ),
    "list_reversed": (
        "af459cc44894f2e1f938f41418ac8c7212428cd43025e5cf3142881263c53f6e",
        7,
        None,
    ),
    "without_seal": (
        "96a218e8e08ae4c0977d6b25cbbb44139132a67f1dd92c4d3199e6718af5fed7",
        3,
        None,
    ),
    "root_seal": (
        "96a218e8e08ae4c0977d6b25cbbb44139132a67f1dd92c4d3199e6718af5fed7",
        3,
        None,
    ),
    "nested_seal": (
        "9b56418265f2bf965566beedf9efc7062ebaec7336eea4bd44aaa2414867be2e",
        5,
        None,
    ),
    "nested_no_seal": (
        "f2320ab160f8ef39905681b427ba4b3e021f6852b2635a147713e52e0f3766c6",
        3,
        None,
    ),
    "alias": (
        "f01ddeec39f810937162cfc6fd854a4a373f00026165fdc1a0d41c2445699278",
        9,
        None,
    ),
    "distinct": (
        "5463121726789a81280f94ad65350c8d90716fbdd43defa84dbecbb170f0a742",
        13,
        None,
    ),
    "list_cycle": (None, 4, "cycle"),
    "dict_cycle": (None, 3, "cycle"),
    "invalid_key": (None, 1, "invalid_structure"),
    "mixed_keys": (None, 1, "invalid_structure"),
    "invalid_tuple": (None, 3, "invalid_structure"),
    "invalid_bytes": (None, 3, "invalid_structure"),
    "invalid_object": (None, 3, "invalid_structure"),
}


@pytest.mark.parametrize(("name", "expected"), GOLDENS.items(), ids=list(GOLDENS))
def test_structural_digest_matches_pristine_golden(name, expected):
    result = canonical_ast_structural_digest(_fixture(name))
    assert (result.sha256, result.work, result.reason) == expected


@pytest.mark.parametrize(
    ("cap", "expected"),
    [
        (0, (None, 1, "work_cap")),
        (-1, (None, 1, "work_cap")),
        (3, (None, 4, "work_cap")),
        (4, ("83cbf8a317493be4ad8279fd9ec463594829b6c0b568d94f4d73a5ba9737d70d", 4, None)),
        (None, ("83cbf8a317493be4ad8279fd9ec463594829b6c0b568d94f4d73a5ba9737d70d", 4, None)),
    ],
    ids=["zero", "negative", "one-under", "exact", "unlimited"],
)
def test_structural_digest_preserves_exact_cap_results(cap, expected):
    result = canonical_ast_structural_digest({"x": "a" * 64}, max_work=cap)
    assert (result.sha256, result.work, result.reason) == expected


class _TrackedString(str):
    def __new__(cls, value, label, calls):
        instance = super().__new__(cls, value)
        instance.label = label
        instance.calls = calls
        return instance

    def encode(self, encoding="utf-8", errors="strict"):
        self.calls.append((self.label, encoding, errors))
        return super().encode(encoding, errors)


@pytest.mark.parametrize(
    ("cap", "expected", "labels"),
    [
        (
            None,
            ("81242665205eb3d7c620fe2ba346b33bcca86567b372efaf86d62b2764acc8ea", 6, None),
            ["key", "key", "value", "value"],
        ),
        (
            6,
            ("81242665205eb3d7c620fe2ba346b33bcca86567b372efaf86d62b2764acc8ea", 6, None),
            ["key", "key", "value", "value"],
        ),
        (5, (None, 6, "work_cap"), ["key", "key", "value"]),
        (3, (None, 4, "work_cap"), ["key"]),
    ],
    ids=["unlimited", "exact", "value-cap", "key-cap"],
)
def test_structural_digest_keeps_subclass_encode_order(cap, expected, labels):
    calls = []
    payload = {_TrackedString("k" * 128, "key", calls): _TrackedString("v" * 64, "value", calls)}
    result = canonical_ast_structural_digest(payload, max_work=cap)
    assert (result.sha256, result.work, result.reason) == expected
    assert calls == [(label, "utf-8", "surrogatepass") for label in labels]
