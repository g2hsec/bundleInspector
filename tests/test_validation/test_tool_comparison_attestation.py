"""Trusted witnesses can close comparison gates; artifact declarations cannot."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bundleInspector.validation import tool_comparison_evidence as evidence
from tests.test_validation.test_tool_comparison_evidence import _json, _rebind
from tests.test_validation.test_tool_comparison_input_replay import _freeze_inputs
from tests.test_validation.test_tool_comparison_measured_lanes import _measured_lane_pack

DOMAIN = b"bundleInspector/comparison-attestation/v1\x00"


def _attested_pack(tmp_path, *, regressed=False, synthetic=False, with_keys=False):
    value, pack, root = _measured_lane_pack(tmp_path, "B-SECRET", regressed=regressed)

    def put(document):
        raw = document if isinstance(document, bytes) else _json(document)
        digest = hashlib.sha256(raw).hexdigest()
        (root / (digest + ".artifact")).write_bytes(raw)
        return digest

    _freeze_inputs(value, pack, root, put)
    oracle = json.loads((root / (value["oracle_manifest_sha256"] + ".artifact")).read_bytes())
    oracle["label_population"] = "independent_declared"
    value.update(label_population="independent_declared", evidence_kind="synthetic" if synthetic else "declared",
                 oracle_manifest_sha256=put(oracle))
    value["independence_review_sha256"] = put({
        "schema_revision": "comparison-label-review-v1", "oracle_manifest_sha256": value["oracle_manifest_sha256"],
        "input_manifest_sha256": value["candidate"]["run"]["input_manifest_sha256"],
        "reviewer_ids": ["independent-reviewer"], "tool_contributor_ids": ["developer"],
        "adapter_contributor_ids": ["adapter-author"], "disposition": "independent_declared",
    })
    _rebind(value, pack)
    for attempt in pack["attempts"]:
        observed = json.loads((root / (attempt["observation_sha256"] + ".artifact")).read_bytes())
        observed["tool_contract_sha256"] = attempt["tool_contract_sha256"]
        attempt["observation_sha256"] = put(observed)
    keys = {name: Ed25519PrivateKey.generate() for name in ("observer-key", "reviewer-key")}
    policy = {
        "schema_revision": "comparison-trust-policy-v1", "manifest_sha256": pack["manifest_sha256"],
        "principals": [
            {"key_id": "observer-key", "principal_id": "execution-observer", "role": "execution-observer",
             "public_key_hex": keys["observer-key"].public_key().public_bytes_raw().hex()},
            {"key_id": "reviewer-key", "principal_id": "independent-reviewer", "role": "independent-label-reviewer",
             "public_key_hex": keys["reviewer-key"].public_key().public_bytes_raw().hex()},
        ],
    }
    signatures = []
    for key_id, kind in (("observer-key", "execution"), ("reviewer-key", "independent-label-review")):
        statement = {
            "schema_revision": "comparison-attestation-statement-v1", "kind": kind,
            "manifest_sha256": pack["manifest_sha256"],
            "evidence_sha256": evidence.evidence_digest(evidence.ComparisonEvidenceV1.model_validate(pack)),
            "trust_policy_sha256": evidence.evidence_digest(policy),
            "independence_review_sha256": value["independence_review_sha256"],
            "assertion": ("observed-complete-protocol-and-calibrated-measurements-v1" if kind == "execution"
                          else "reviewed-independent-labels-and-contributor-roles-v1"),
        }
        signatures.append({"key_id": key_id, "statement": statement,
                           "signature_hex": keys[key_id].sign(DOMAIN + _json(statement)).hex()})
    attestations = {"schema_revision": "comparison-attestations-v1", "signatures": signatures}
    result = value, pack, root, policy, attestations
    return (*result, keys) if with_keys else result


@pytest.mark.parametrize("regressed,expected", [(False, "SUPERIOR"), (True, "INFERIOR")])
def test_trusted_complete_comparison_has_a_scoped_final_decision(tmp_path, regressed, expected):
    value, pack, root, policy, attestations = _attested_pack(tmp_path, regressed=regressed)
    result = evidence.validate_comparison_evidence(value, pack, root, trust_policy=policy, attestations=attestations)
    assert result["blockers"] == []
    assert result["claim_status"] == result["statistics"]["status"] == expected
    assert result["label_status"] == "TRUSTED_INDEPENDENT_REVIEW_ATTESTED"
    assert result["attestation"]["status"] == "VERIFIED_UNDER_SUPPLIED_TRUST_POLICY"
    assert result["attestation"]["trust_policy_sha256"] == evidence.evidence_digest(policy)
    assert not result["execution_authorized"] and not result["release_approved"]
    assert expected in result["claim"] and "synthetic-stripe" not in json.dumps(result)


def test_signatures_do_not_promote_synthetic_evidence(tmp_path):
    value, pack, root, policy, attestations = _attested_pack(tmp_path, synthetic=True)
    result = evidence.validate_comparison_evidence(value, pack, root, trust_policy=policy, attestations=attestations)
    assert result["claim_status"] == "INCONCLUSIVE"
    assert result["blockers"] == ["SYNTHETIC_EVIDENCE_ONLY"]


@pytest.mark.parametrize("mutation", [
    "signature", "unknown_key", "statement_manifest", "statement_evidence", "statement_review", "statement_policy",
    "wrong_assertion", "wrong_role", "policy_manifest", "duplicate_key", "duplicate_principal", "duplicate_public_key",
    "missing_reviewer", "duplicate_signature", "uppercase_signature", "observer_is_author", "reviewer_not_declared",
])
def test_tampering_and_ambiguous_trust_fail_closed(tmp_path, mutation):
    value, pack, root, policy, attestations = _attested_pack(tmp_path)
    signed = attestations["signatures"][0]
    if mutation == "signature":
        signed["signature_hex"] = "00" * 64
    elif mutation == "unknown_key":
        signed["key_id"] = "not-trusted"
    elif mutation.startswith("statement_"):
        field = {"manifest": "manifest_sha256", "evidence": "evidence_sha256",
                 "review": "independence_review_sha256", "policy": "trust_policy_sha256"}[mutation[10:]]
        signed["statement"][field] = "0" * 64
    elif mutation == "wrong_assertion":
        signed["statement"]["assertion"] = "reviewed-independent-labels-and-contributor-roles-v1"
    elif mutation == "wrong_role":
        policy["principals"][0]["role"] = "independent-label-reviewer"
    elif mutation == "policy_manifest":
        policy["manifest_sha256"] = "0" * 64
    elif mutation.startswith("duplicate_") and mutation != "duplicate_signature":
        field = {"duplicate_key": "key_id", "duplicate_principal": "principal_id",
                 "duplicate_public_key": "public_key_hex"}[mutation]
        policy["principals"][1][field] = policy["principals"][0][field]
    elif mutation == "missing_reviewer":
        attestations["signatures"].pop()
    elif mutation == "duplicate_signature":
        attestations["signatures"].append(copy.deepcopy(signed))
    elif mutation == "uppercase_signature":
        signed["signature_hex"] = signed["signature_hex"].upper()
    elif mutation == "observer_is_author":
        policy["principals"][0]["principal_id"] = "fixture-author"
    else:
        policy["principals"][1]["principal_id"] = "unlisted-reviewer"
    with pytest.raises(ValueError):
        evidence.validate_comparison_evidence(value, pack, root, trust_policy=policy, attestations=attestations)


@pytest.mark.parametrize("supplied", ["policy", "attestations"])
def test_partial_trust_arguments_do_not_silently_downgrade(tmp_path, supplied):
    value, pack, root, policy, attestations = _attested_pack(tmp_path)
    kwargs = {"trust_policy": policy} if supplied == "policy" else {"attestations": attestations}
    with pytest.raises(ValueError, match="together"):
        evidence.validate_comparison_evidence(value, pack, root, **kwargs)


def _resign(pack, policy, attestations, keys):
    for signed in attestations["signatures"]:
        signed["statement"]["evidence_sha256"] = evidence.evidence_digest(
            evidence.ComparisonEvidenceV1.model_validate(pack),
        )
        signed["statement"]["trust_policy_sha256"] = evidence.evidence_digest(policy)
        signed["signature_hex"] = keys[signed["key_id"]].sign(DOMAIN + _json(signed["statement"])).hex()


@pytest.mark.parametrize("principal,field,new_value,error", [
    (0, "principal_id", "fixture-author", "observer_roles_overlap"),
    (0, "principal_id", "developer", "observer_roles_overlap"),
    (0, "role", "independent-label-reviewer", "role_mismatch"),
    (1, "principal_id", "unlisted-reviewer", "reviewer_not_declared"),
])
def test_valid_signatures_cannot_assert_conflicting_roles(tmp_path, principal, field, new_value, error):
    value, pack, root, policy, attestations, keys = _attested_pack(tmp_path, with_keys=True)
    policy["principals"][principal][field] = new_value
    _resign(pack, policy, attestations, keys)
    with pytest.raises(ValueError, match=error):
        evidence.validate_comparison_evidence(value, pack, root, trust_policy=policy, attestations=attestations)


def test_signed_incomplete_observation_still_blocks_a_comparative_claim(tmp_path):
    value, pack, root, policy, attestations, keys = _attested_pack(tmp_path, with_keys=True)
    attempt = next(item for item in pack["attempts"] if item["pair_id"].startswith("measured-"))
    observed = json.loads((root / (attempt["observation_sha256"] + ".artifact")).read_bytes())
    observed["process_tree_sampling_complete"] = False
    raw = _json(observed)
    attempt["observation_sha256"] = hashlib.sha256(raw).hexdigest()
    (root / (attempt["observation_sha256"] + ".artifact")).write_bytes(raw)
    _resign(pack, policy, attestations, keys)
    result = evidence.validate_comparison_evidence(value, pack, root, trust_policy=policy, attestations=attestations)
    assert result["claim_status"] not in {"SUPERIOR", "EQUIVALENT", "NONINFERIOR"}
    assert result["blockers"]


def test_signed_cli_path_and_its_error_output_remain_bounded_and_raw_free(tmp_path, capsys):
    from scripts.compare_tools import main

    value, pack, root, policy, attestations = _attested_pack(tmp_path)
    documents = {"manifest": value, "evidence": pack, "trust-policy": policy, "attestations": attestations}
    argv = ["--artifacts", str(root)]
    for flag, document in documents.items():
        path = tmp_path / (flag + ".json")
        path.write_bytes(_json(document))
        argv.extend(["--" + flag, str(path)])
    assert main(argv) == 0
    assert json.loads(capsys.readouterr().out)["claim_status"] == "SUPERIOR"
    attestations["signatures"][0]["signature_hex"] = "00" * 64
    (tmp_path / "attestations.json").write_bytes(_json(attestations))
    with pytest.raises(SystemExit) as caught:
        main(argv)
    assert caught.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "rejected" in captured.err and "synthetic-stripe" not in captured.err


def test_trust_documents_reject_duplicate_keys_and_oversize_input(tmp_path):
    from bundleInspector.validation.tool_comparison_attestation import (
        MAX_ATTESTATION_BYTES,
        load_comparison_trust_document,
    )

    path = tmp_path / "bad.json"
    for raw in (b'{"principals":[],"principals":[]}', b" " * (MAX_ATTESTATION_BYTES + 1)):
        path.write_bytes(raw)
        with pytest.raises(ValueError):
            load_comparison_trust_document(path, policy=True)
