"""Check native obligations; declarations, refusals and mock runs earn no coverage."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit, parse_qsl, unquote

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO.parent
CONTRACTS = REPO / "tests/fixtures/native-operation-contracts.json"
APPLET_HOST_TARGET = "native_applet_host_worker"
CADRA_ROLE = "cadra_upload_peer"
CADRA_COMMAND = ["cargo", "test", "--lib", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
APPLET_HOST_ROLE = "cotest_managed_applet_host_worker"
APPLET_HOST_OPERATIONS = {
    "ak.edge.applet.configuration.command.execute.v1",
    "ak.edge.applet.transaction.command.submit.v1",
}


def read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def canonical_digest(value) -> str:
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_fence():
    result = {}
    repositories = [(path.name, path) for path in ROOT.iterdir() if (path / ".git").exists()]
    savfox = ROOT.parent / "savfox-ai/savfox"
    if (savfox / ".git").exists():
        repositories.append(("savfox", savfox))
    for name, root in repositories:
        if name == "cowork":
            continue
        paths = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                               cwd=root, check=True, capture_output=True).stdout.decode("utf-8").split("\0")
        for relative in paths:
            path = root / relative
            if relative and path.is_file() and (path.suffix in {".rs", ".toml", ".lock", ".json", ".sql", ".md", ".py", ".ps1", ".ts", ".mjs", ".yml", ".yaml", ".sh", ".txt"} or path.name == "Dockerfile" or path.name.endswith(".dockerignore")):
                result[f"{name}/{relative}"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def current_operation_closures():
    """Derive the recursive operation inventory from the current formal catalog."""
    import sys
    sys.path.insert(0, str(ROOT / "arkret/tools/checks"))
    import check_operation_closures as closure
    catalog = read(closure.CONTRACT)
    rows = closure.operation_closures(catalog)
    return {row["operation"]: row["sha256"] for row in rows}


def declarations(document=None):
    document = read(CONTRACTS) if document is None else document
    rows = document["operations"]
    require(set(document) == {"cases", "operations"}, "native inventory has redundant or unknown root fields")
    identifiers = [row["operation_id"] for row in rows]
    require(len(set(identifiers)) == len(rows), "duplicate native obligation")
    import sys
    sys.path.insert(0, str(ROOT / "inkson/tools"))
    from check_mock_operation_review import verify_contract_bindings
    review = read(ROOT / "inkson/tests/contract/mock-operation-review.json")
    try:
        verify_contract_bindings(review)
    except AssertionError as error:
        raise ValueError(str(error)) from error
    required = {row["operation_id"] for row in review["operations"]
                if row["verification_need"] in {"native_authority", "native_evidence_fixture"}}
    require(set(identifiers) == required, "native obligation inventory omits a current authority requirement")
    artifacts = ROOT / "arkret/spec/v1/artifacts/registry"
    registry = {row["operation"]: row for row in
                read(artifacts / "contract-registry.json")["operation_registry"]["operations"]}
    errors = {row["operation"]: row for row in
              read(artifacts / "operations-error-mapping.json")["operations"]}
    closures = current_operation_closures()
    require(set(closures) == set(registry), "incomplete recursive operation closure")
    cases = document["cases"]
    for identifier, case in cases.items():
        require(re.fullmatch(r"[a-z][a-z0-9_]*", identifier), "invalid native case name")
        require(re.fullmatch(r"[a-z][a-z0-9_]*", case["target"]), "invalid native test target")
        test = (REPO / "tests" / (case["target"] + ".rs")).read_text(encoding="utf-8")
        require("#[ignore" not in test and f"async fn {case['test']}(" in test,
                f"native case has no mandatory named test: {identifier}")
        require(f"native_operation_contracts::{identifier}().await" in test,
                f"native case does not call its domain proof: {identifier}")
        require(Path(case["artifact"]).name == case["artifact"], "native artifact escapes evidence directory")
    for row in rows:
        identifier = row["operation_id"]
        require(identifier in registry and identifier in errors, f"unregistered operation: {identifier}")
        require(set(row) == {"operation_id", "native_case"}, f"native inventory repeats canonical contract fields: {identifier}")
        require(row["native_case"] is None or row["native_case"] in cases,
                f"native obligation has no implemented case: {identifier}")
    # Runtime validation derives bindings from the one canonical registry.
    enriched = []
    for row in rows:
        operation = registry[row["operation_id"]]
        method, path = operation["http"].split(" ", 1)
        enriched.append({**row, "method": method, "path": path,
                         "operation_closure_sha256": closures[row["operation_id"]],
                         "request_schema_ref": operation.get("request_schema_ref"),
                         "response_schema_ref": operation.get("response_schema_ref"),
                         "success_shape_kind": operation["success_shape_kind"]})
    return {**document, "operations": enriched}


def decoded_bytes(value):
    require(isinstance(value, str) and "=" not in value, "invalid native base64url original")
    raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    require(base64.urlsafe_b64encode(raw).decode().rstrip("=") == value,
            "noncanonical native base64url original")
    return raw


def decoded_json(value):
    return json.loads(decoded_bytes(value))


def sealed_credential(value):
    return isinstance(value, str) and re.fullmatch(r"sg1:[A-Za-z0-9+/]+={0,2}", value) is not None


def verify_executed_artifact(result, path):
    require(result.get("evidence_sha256", {}).get(path.name) == hashlib.sha256(path.read_bytes()).hexdigest(),
            f"native evidence differs from the executed artifact: {path.name}")


def sealed_registration_matches(lease, response):
    outcome = lease["register_outcome"]
    return (isinstance(outcome, dict) and set(outcome) == {"sealed", "outcome_digest"} and
            isinstance(outcome["sealed"], str) and bool(outcome["sealed"]) and
            outcome["outcome_digest"] == "sha256:" + canonical_digest(response))


def account_identity_creation(evidence):
    originals = evidence["authority_originals"]
    observations = evidence["observations"]
    by_id = {row["operation_id"]: row for row in observations["exchanges"]}
    handoff = by_id["ak.gate.account.authentication_handoff.exchange.create.v1"]
    register = by_id["ak.gate.account.command.register.v1"]
    onboarding = by_id["ak.gate.account.read.onboarding.v1"]["response_body"]
    require(onboarding == evidence["onboarding"] and
            onboarding["handoff_request_id"] == handoff["request_body"]["request_id"] and
            onboarding["account_subject"] == handoff["response_body"]["account_subject"] and
            onboarding["binding"] == {"state": "bound", "principal_id": register["request_body"]["identity_creation"]["control_proof"]["principal_id"],
                                       "did": register["request_body"]["identity_creation"]["control_proof"]["did"],
                                       "principal_control_realm_id": evidence["station_readback"]["principal_control_realm_id"]},
            "onboarding projection is not the exact accepted account binding")
    require(decoded_json(originals["handoff_original_bytes_base64url"]) ==
            originals["handoff_original"] == handoff["response_body"], "handoff original changed")
    lease = originals["identity_creation_lease"]
    hosting = lease["hosting_receipt"]
    creation = register["request_body"]["identity_creation"]
    require(set(hosting) == {"anchor", "status", "accepted_at"} and
            hosting["status"] in ("accepted", "duplicate") and bool(hosting["accepted_at"]) and
            hosting["anchor"] == creation["principal_registration_anchor"] and
            "sha256:" + canonical_digest(hosting["anchor"]) == creation["control_proof"]["registration_anchor_digest"],
            "Station hosting receipt differs from the exact registration anchor")
    require(lease["state"] == "completed" and
            bool(lease["pcr_genesis_outcome"]) and sealed_registration_matches(lease, register["response_body"]),
            "native identity creation lacks the full accepted saga")
    require(any(row["lease_id"] == register["request_body"]["identity_creation"]["identity_creation_lease_handle"] and
                row["request_digest"]=="sha256:"+canonical_digest(register["request_body"]) and
                row["consumed_at"] for row in originals["identity_binding_challenges"]),
            "native challenge was not consumed by the registration")
    proofs = observations["accepted_identity_material"]
    require(any(proof["register_response"] == register["response_body"] and
                proof["register_request"] == register["request_body"] and
                proof["native_history_base64url"] and proof["station_resolution"]
                for proof in proofs), "HTTP success has no independently verified identity original")
    sessions = originals["issued_session_originals"]
    require(len(sessions) == 1, "registration replay minted another issuer credential")
    stored = sessions[0]
    issued = register["response_body"]["issued_session"]
    initial = register["request_body"]["identity_creation"]["initial_session"]
    account = evidence["station_readback"]["account_id"]
    issuer = account["station_id"]
    canonical = lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    secret = issued["session_grant"]
    require(isinstance(secret, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) is not None,
            "registration returned a noncanonical opaque credential")
    secret_bytes = base64.b64decode(secret + "=", altchars=b"-_", validate=True)
    require(len(secret_bytes) == 32 and base64.urlsafe_b64encode(secret_bytes).decode().rstrip("=") == secret and
            sealed_credential(stored["session_grant"]) and
            stored["credential_digest"] == "\\x" + hashlib.sha256(secret.encode("ascii")).hexdigest(),
            "issuer session original or exact opaque digest changed")
    encoded_metadata = stored["canonical_metadata"]
    require(isinstance(encoded_metadata, str) and encoded_metadata.startswith("\\x"),
            "registration omitted the issuer canonical metadata original")
    original_bytes = bytes.fromhex(encoded_metadata[2:])
    metadata = json.loads(original_bytes)
    require(canonical(metadata) == original_bytes, "registration metadata original is not canonical")
    require(re.fullmatch(r"ak:session_grant:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", metadata["id"]) is not None and
            "ak:session_grant:" + stored["grant_id"] == metadata["id"] == issued["session_grant_id"] and
            stored["issuer_id"] == metadata["issuer_id"] == issued["issuer_id"] == issuer and
            metadata["account_id"] == issued["account_id"] == account and
            account["principal_id"] == register["request_body"]["identity_creation"]["control_proof"]["principal_id"] and
            stored["audience_id"] == metadata["audience_id"] == issued["audience_id"] == initial["audience_id"] == issuer,
            "registration receipt has no independent issuer/Account/audience/UUIDv7 binding")
    holder = json.loads(initial["session_public_key"])
    holder_jkt = base64.urlsafe_b64encode(hashlib.sha256(canonical(
        {key: holder[key] for key in ("crv", "kty", "x")})).digest()).decode().rstrip("=")
    require(holder["kty"] == "OKP" and holder["crv"] == "Ed25519" and
            stored["session_public_key"] == metadata["session_public_key"] == issued["session_public_key"] == initial["session_public_key"] and
            metadata["cnf_jkt"] == holder_jkt and
            stored["device_id"] == metadata["device_id"] == issued["device_id"] == initial["device_id"] and
            metadata["holder_binding"] == {"kind": "human_device", "device_binding": initial["device_id"]} and
            metadata["device_binding"]["device_id"] == initial["device_id"] and
            metadata["device_binding"]["authorization_event_id"] == evidence["station_readback"]["founding_device_authorize_event"]["event_id"] and
            metadata["device_binding"]["device_generation"] == 1 and
            metadata["credential_class"] == stored["credential_class"] == "standard" and
            metadata.get("proof_kind") == "account_handoff" and metadata.get("scope_details") is None,
            "registration changed the original holder or accepted founding Device")
    require(metadata["scopes"] == issued["granted_scope"] == stored["scope_list"] ==
            ["ak.self.account.read.viewer.v1", "ak.self.committed_event.read.scan.v1"] and
            metadata["expires_at"] == issued["expires_at"] and
            datetime.fromisoformat(metadata["not_before"].replace("Z", "+00:00")) <
            datetime.fromisoformat(metadata["expires_at"].replace("Z", "+00:00")) and
            metadata["session_chain_handle"] == stored["session_chain_handle"] and stored["lifecycle_state"] == "active" and
            stored["successor_grant_id"] is None and issued.get("previous_session_grant_id") is None,
            "registration changed the initial scope, validity or independent issuer chain")
    audit = evidence["station_readback"]
    commits = audit["genesis_commits"]
    events = creation["pcr_genesis_unit"]["events"]
    require(audit["principal_control_realm_id"] == creation["control_proof"]["pcr_realm_id"]
            and events == [audit["principal_genesis_event"], audit["founding_device_authorize_event"],
                           audit["initial_recovery_policy_event"]]
            and [event["kind"] for event in events] == ["ak.realm.create", "ak.device.authorize", "ak.policy.set"]
            and commits == register["response_body"]["pcr_genesis_commits"] and len(commits) == 3
            and len({row["commit_id"] for row in commits}) == 3
            and all(row["stream_position"] == i and row["event_id"] == events[i]["event_id"]
                    and row["stream_ref"] == commits[0]["stream_ref"]
                    and row["stream_ref"]["realm_id"] == audit["principal_control_realm_id"]
                    and row["previous_commit_id"] == (commits[i-1]["commit_id"] if i else None)
                    for i, row in enumerate(commits)), "Station audit must pair all three consecutive founding commits")
    live = [row for row in observations["exchanges"] if row["operation_id"] == handoff["operation_id"]]
    require(len(live) >= 2 and live[0]["request_json_base64url"] == live[1]["request_json_base64url"] and
            live[0]["response_body"] == live[1]["response_body"] and
            datetime.fromisoformat(live[1]["observed_at"].replace("Z", "+00:00")) <=
            datetime.fromisoformat(register["observed_at"].replace("Z", "+00:00")),
            "creation replay must recover the same live grant before registration consumes it")
    require({row["operation_id"] for row in evidence["exact_replays"]} ==
            {handoff["operation_id"], register["operation_id"]}, "exact terminal replays absent")
    for replay in evidence["exact_replays"]:
        require(200 <= replay["status"] < 300 and
                decoded_json(replay["decoded_response_bytes_base64url"]) == by_id[replay["operation_id"]]["response_body"],
                "native replay did not return the accepted original")


def dpop_offset_ms(iat, observed_ms):
    return (iat - observed_ms // 1000) * 1000


def session_clock_evidence(evidence, refresh, exchanges, old, new):
    registry = read(ROOT / "arkret/spec/v1/artifacts/registry/contract-registry.json")["protocol_time_tolerance_registry"]
    scenarios = {row["scenario_id"]: row for row in registry["scenarios"]}
    limits = {row["tolerance_id"]: row["value"] for row in registry["tolerances"] if row["unit"] == "milliseconds"}
    device = scenarios["ak.time_tolerance.accepted_device_possession.v1"]
    dpop = scenarios["ak.time_tolerance.dpop.v1"]
    device_limit = limits[device["tolerance_id"]]
    transport_limit = limits[dpop["tolerance_id"]]
    lifetime = device["window"]["max_lifetime_ms"]
    require(device["direction"] == "future_only" and device["window"]["expiry"] == "strict" and
            dpop["direction"] == "symmetric_timestamp" and dpop["window"]["precision_ms"] == 1000 and
            dpop["window"]["expiry"] == "none" and dpop["window"]["min_inclusive"] and
            dpop["window"]["min_delta_ms"] == -transport_limit and dpop["window"]["max_lifetime_ms"] is None,
            "native session checks require the registered Device and DPoP time domains")

    def fresh_transport(iat, observed):
        return dpop["window"]["min_delta_ms"] <= dpop_offset_ms(iat, observed) <= transport_limit

    def ms(value):
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(instant.tzinfo == timezone.utc and instant.microsecond % 1000 == 0,
                "session clock evidence is not a UTC millisecond timestamp")
        return (instant - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)

    for metadata, operation in ((old, "issue"), (new, "refresh")):
        rows = exchanges[operation]
        proof = rows[0]["request_body"]["accepted_device_possession_proof"]
        cut = ms(metadata["not_before"])
        start, end = ms(proof["issued_at"]), ms(proof["expires_at"])
        require(0 < end - start <= lifetime and start - cut <= device_limit and cut < end,
                "Device original was not valid at first admission")
        # The issuer checks the frozen inner original once. Each attempt carries
        # a fresh HTTP proof for the exact same opaque credential.
        seen = set()
        for index, row in enumerate(rows):
            headers = row["explicit_request_headers"]
            authorization = headers["authorization"]
            token = authorization.removeprefix("DPoP ")
            require(authorization == "DPoP " + token and token and
                    ("sha256:" + hashlib.sha256(token.encode("ascii")).hexdigest() == proof["account_handoff_grant_digest"]
                     if operation == "issue" else token == exchanges["issue"][0]["response_body"]["session_grant"]),
                    "session operation did not present its exact handoff or predecessor via Authorization")
            protected, payload, signature = headers["dpop"].split(".")
            header, claims = decoded_json(protected), decoded_json(payload)
            jwk = json.loads(metadata["session_public_key"])
            require(header["typ"] == "dpop+jwt" and header["alg"] == "Ed25519" and len(decoded_bytes(signature)) == 64 and
                    all(header["jwk"][key] == jwk[key] for key in ("kty", "crv", "x")) and
                    claims["htu"] == row["url"] and claims["htm"] == row["method"] == "POST" and
                    decoded_bytes(claims["ath"]) == hashlib.sha256(token.encode("ascii")).digest() and
                    claims["jti"] and claims["jti"] not in seen,
                    "session DPoP did not bind the actual holder, credential, target and fresh attempt")
            seen.add(claims["jti"])
            reference = cut if index == 0 else ms(row["observed_at"])
            require(type(claims["iat"]) is int and fresh_transport(claims["iat"], reference),
                    "successful session request did not carry fresh DPoP")

    clock = evidence["refresh_clock"]
    proof = refresh["accepted_device_possession_proof"]
    cut = ms(new["not_before"])
    start = ms(proof["issued_at"])
    deadline = ms(old["expires_at"])
    require(type(clock["device_lead_ms"]) is int and clock["device_lead_ms"] == start - cut and
            0 < start - cut <= device_limit and
            ms(proof["expires_at"]) == min(start + lifetime, deadline),
            "refresh did not exercise the independent Device window and predecessor deadline")
    future, expired, fast = (clock[key] for key in ("device_future", "device_expired", "dpop_future"))
    for row, reason in ((future, "proof_invalid"), (expired, "proof_invalid"), (fast, None)):
        require(row["status"] == 401 and row["code"] == "signature_invalid" and
                row["reason_code"] == reason and type(row["dpop_iat"]) is int and
                re.fullmatch(r"sha256:[0-9a-f]{64}", row["request_digest"]) and
                ms(row["issued_at"]) < ms(row["expires_at"]) == min(ms(row["issued_at"]) + lifetime, deadline),
                "invalid first-admission control or wrong refusal layer")
    require(len({row["request_digest"] for row in (future, expired, fast)}) == 3 and
            ms(future["issued_at"]) - cut > device_limit and ms(expired["expires_at"]) <= cut and
            all(fresh_transport(row["dpop_iat"], cut) for row in (future, expired)),
            "fresh transport did not isolate future and expired Device refusals")
    # The immediately preceding expired probe ends at the real signing clock.
    # Probe the middle of the current Device window. DPoP and Device use
    # independent signing instants even when both share a tolerance.
    require(ms(expired["expires_at"]) <= start - device_limit // 2 <= cut and
            fast["request_digest"] == "sha256:" + canonical_digest(refresh) and
            all(fast[field] == proof[field] for field in ("issued_at", "expires_at")) and
            dpop_offset_ms(fast["dpop_iat"], cut) > transport_limit,
            "fast DPoP did not fail on the same valid Device original accepted with fresh DPoP")


def session_issuer_operation(phase, ledger, request, holder_jkt, body):
    proof = request["accepted_device_possession_proof"]
    require(proof["holder_jkt"] == holder_jkt, "issuer operation changed its verified holder")
    if phase == "issued":
        intent = {"request": request, "holder_jkt": holder_jkt}
        identity = "sha256:" + canonical_digest({"proof_kind": "account_handoff",
                                                 "account_id": proof["account_id"],
                                                 "request_id": proof["request_id"]})
    else:
        require(phase == "refreshed", "unknown issuer operation")
        # The stored intent is the complete signed body. Only the replay key uses
        # the refresh request domain separator (key-management §6.3).
        intent = request
        signed = json.dumps(request, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(b"ak.session_grant_refresh.request.v1\n" + signed).hexdigest()
        identity = "refresh:" + proof["predecessor_session_grant_ref"]["id"] + ":sha256:" + digest
    require(ledger["request_identity"] == identity and
            ledger["canonical_intent"].startswith("\\x" + b"sg1:".hex()) and
            ledger["canonical_intent_digest"] == "\\x" + canonical_digest(intent) and
            ledger["outcome_digest"] == "\\x" + canonical_digest(body),
            "issuer operation changed its exact request/holder binding or canonical outcome")


def account_device_sessions(evidence):
    account_logout(evidence["logout"], evidence)
    originals = evidence["authority_originals"]
    account = evidence["station_readback"]["account_id"]
    issuer = account["station_id"]
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    canonical = lambda value: json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    digest = lambda value: "sha256:" + hashlib.sha256(value).hexdigest()
    require(originals["total_grants"] == 3 and originals["issued"]["grant"]["lifecycle_state"] == "superseded" and
            originals["refreshed"]["grant"]["lifecycle_state"] == "active", "native grant lineage or replay count changed")
    requests = {}
    outcomes = {}
    metadata_by_phase = {}
    exchanges = {}
    for phase, operation in (("issued", "ak.gate.account.session_grant.command.issue.v1"),
                             ("refreshed", "ak.gate.account.session_grant.command.refresh.v1")):
        original = originals[phase]
        responses = [row for row in evidence["observations"]["exchanges"] if row["operation_id"] == operation]
        exchanges["issue" if phase == "issued" else "refresh"] = responses
        require(len(responses) == 2 and len({row["request_json_base64url"] for row in responses}) == 1,
                "native session operation did not replay the frozen request")
        request = decoded_json(responses[0]["request_json_base64url"])
        require(all(row["request_body"] == request for row in responses), "session request observation changed its canonical original")
        requests[phase] = request
        body = responses[0]["response_body"]
        outcomes[phase] = body
        sealed = decoded_bytes(original["canonical_outcome_base64url"])
        secret = body["session_grant"]
        grant = original["grant"]
        ledger = original["operation"]
        require(sealed.startswith(b"sg1:") and secret.encode("ascii") not in sealed and
                ledger["canonical_outcome"] == "\\x" + sealed.hex() and
                decoded_bytes(original["outcome_digest"]).hex() == canonical_digest(body) and all(row["response_body"] == body for row in responses) and
                ledger["state"] == "committed" and ledger["operation_kind"] == ("issue" if phase == "issued" else "refresh") and
                sealed_credential(grant["session_grant"]),
                "native response lost its immutable issuer original")
        verified = evidence[phase + "_verification"]
        metadata = verified["metadata"]
        metadata_by_phase[phase] = metadata
        require(decoded_json(original["canonical_metadata_base64url"]) == original["metadata"] == metadata and
                base64.urlsafe_b64encode(canonical(metadata)).decode().rstrip("=") == original["canonical_metadata_base64url"],
                "issuer metadata was changed or is not the exact canonical original")
        require(re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) is not None and
                base64.urlsafe_b64encode(base64.b64decode(secret + "=", altchars=b"-_", validate=True)).decode().rstrip("=") == secret and
                re.fullmatch(r"ak:session_grant:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", metadata["id"]) is not None,
                "issued U or independently allocated record UUIDv7 is not canonical")
        require(verified["credential_digest"] == digest(secret.encode("ascii")) and
                grant["credential_digest"] == "\\x" + hashlib.sha256(secret.encode("ascii")).hexdigest() and
                grant["issuer_id"] == ledger["issuer_id"] == metadata["issuer_id"] == body["issuer_id"] == issuer and
                "ak:session_grant:" + grant["grant_id"] == metadata["id"] == body["session_grant_id"] and
                ledger["result_grant_id"] == ledger["reserved_grant_id"] == grant["grant_id"] and
                sealed_credential(ledger["reserved_session_grant"]) and
                ledger["reserved_credential_digest"] == grant["credential_digest"] and grant["issuance_operation_id"] == ledger["id"],
                "opaque credential is not bound to the exact issuer operation and independent record")
        public_jwk = json.loads(metadata["session_public_key"])
        require(public_jwk["kty"] == "OKP" and public_jwk["crv"] == "Ed25519" and
                metadata["cnf_jkt"] == verified["holder_jkt"] == base64.urlsafe_b64encode(
                    hashlib.sha256(canonical({key: public_jwk[key] for key in ("crv", "kty", "x")})).digest()).decode().rstrip("="),
                "metadata public key and actual holder thumbprint differ")
        device = metadata["device_binding"]
        proof = request["accepted_device_possession_proof"]
        require(metadata["credential_class"] == grant["credential_class"] == "standard" and
                metadata["holder_binding"] == {"kind": "human_device", "device_binding": metadata["device_id"]} and
                metadata.get("scope_details") is None and metadata.get("proof_kind") == "account_handoff" and
                metadata["account_id"] == body["account_id"] == proof["account_id"] == account and
                metadata["audience_id"] == body["audience_id"] == grant["audience_id"] == proof["audience_id"] == issuer and
                metadata["device_id"] == body["device_id"] == grant["device_id"] == device["device_id"] == proof["device_id"] and
                (request["device_id"] == proof["device_id"] if phase == "refreshed" else "device_id" not in request) and
                device["device_generation"] > 0 and
                device["authorization_event_id"] == evidence["station_readback"]["founding_device_authorize_event"]["event_id"] and
                verified["station_viewer"]["principal_id"] == account["principal_id"] and
                metadata["session_public_key"] == body["session_public_key"] == grant["session_public_key"] and
                metadata["session_chain_handle"] == grant["session_chain_handle"] == ledger["session_chain_handle"] and
                metadata["scopes"] == body["granted_scope"] == grant["scope_list"] ==
                ["ak.self.account.read.viewer.v1", "ak.self.committed_event.read.scan.v1"] and
                metadata["cnf_jkt"] == proof["holder_jkt"],
                "native session has no exact accepted Device and Station consumer closure")
        require(instant(metadata["not_before"]) <= instant(verified["verified_at"]) < instant(metadata["expires_at"]) and
                instant(metadata["expires_at"]) == instant(body["expires_at"]) == instant(grant["expires_at"]) == instant(ledger["grant_expires_at"]) and
                instant(metadata["not_before"]) == instant(ledger["grant_not_before"]),
                "native session expiry or accepted-device proof window changed")
        session_issuer_operation(phase, ledger, request, verified["holder_jkt"], body)
    issued = outcomes["issued"]
    refreshed = outcomes["refreshed"]
    old = metadata_by_phase["issued"]
    new = metadata_by_phase["refreshed"]
    refresh = requests["refreshed"]
    proof = refresh["accepted_device_possession_proof"]
    ref = {"issuer_id": old["issuer_id"], "id": old["id"]}
    require(issued.get("previous_session_grant_id") is None and refreshed["previous_session_grant_id"] == old["id"] and
            old["id"] != new["id"] and issued["session_grant"] != refreshed["session_grant"] and
            originals["issued"]["grant"]["successor_grant_id"] == originals["refreshed"]["grant"]["grant_id"] and
            originals["refreshed"]["operation"]["target_session_grant_id"] == originals["issued"]["grant"]["grant_id"] and
            originals["refreshed"]["operation"]["operation_selector"] == {"predecessor_grant_id": old["id"]} and
            old["session_anchor_at"] == new["session_anchor_at"] and
            all(old.get(field) == new.get(field) for field in ("issuer_id", "account_id", "audience_id", "device_id", "session_public_key", "cnf_jkt", "session_chain_handle", "scopes", "scope_details", "credential_class", "holder_binding", "device_binding", "proof_kind")),
            "refresh changed its exact predecessor, minted duplicate authority or widened immutable bindings")
    require(requests["issued"]["accepted_device_possession_proof"]["purpose"] == "session_grant_issue" and
            proof["purpose"] == "session_grant_refresh" and proof["predecessor_session_grant_ref"] == ref and
            set(refresh) == {"device_id", "audience_id", "accepted_device_possession_proof"} and
            refresh["audience_id"] == new["audience_id"] and
            proof["session_intent_digest"] == "sha256:" + canonical_digest({"operation": "refresh_session_grant", "session_grant_digest": digest(issued["session_grant"].encode("ascii")),
                "predecessor_session_grant_ref": ref, "principal_id": account["principal_id"], "device_id": new["device_id"], "audience_id": new["audience_id"], "holder_jkt": new["cnf_jkt"]}),
            "refresh PoP omitted its original issuer reference, exact opaque predecessor or signed intent")
    session_clock_evidence(evidence, refresh, exchanges, old, new)
    require(bool(evidence["observations"]["accepted_identity_material"]), "native Device prerequisite absent")


def account_device_pairing(evidence):
    originals = evidence["authority_originals"]
    before = evidence["before_claim"]
    require(before["record"]["state"] == "ready_for_claim" and before["record"]["code_consumed_at"] is None and
            originals["record"]["state"] == "authorized" and originals["record"]["admission_state"] == "completed",
            "pairing lacked a genuine claimable target and subsequent PCR admission")
    for phase in ("stage", "finalize", "authorization_submission", "commit", "admission"):
        require(decoded_json(originals[phase]["bytes_base64url"]) == originals[phase]["value"], "pairing original changed")
    response = originals["finalize"]["value"]
    rows = [row for row in evidence["observations"]["exchanges"]
            if row["operation_id"] == "ak.gate.account.device_pairing.command.create.v1"]
    require(set(response) == {"device_pairing_request_id", "pairing_code", "gate_audience_uri", "server_nonce", "expires_at"}
            and len(rows) == 3 and len({row["request_json_base64url"] for row in rows}) == 1 and
            all(row["response_body"] == response for row in rows), "pairing create did not replay its exact original")
    exchanges = evidence["observations"]["exchanges"]
    require(exchanges.index(rows[1]) < next(i for i, row in enumerate(exchanges)
            if row["operation_id"] == "ak.gate.account.device_pairing.command.approve.v1")
            < max(i for i, row in enumerate(exchanges) if row["operation_id"] == rows[-1]["operation_id"]),
            "pairing create did not replay after admission")
    claims = [row for row in evidence["observations"]["exchanges"]
              if row["operation_id"] == "ak.gate.account.device_pairing.command.claim_code.v1"]
    candidate_pop = originals["record"]["candidate_pop"]
    require(len(claims) == 1 and claims[0]["response_body"] == evidence["claimed"] and
            evidence["claimed"]["target_proof"] == originals["record"]["target_proof"] and
            evidence["claimed"]["candidate_pop"] == candidate_pop and
            bool(candidate_pop and candidate_pop.get("candidate_pop_signature")),
            "code claim changed its actual target proof or candidate PoP")
    create_body = decoded_json(rows[0]["request_json_base64url"])
    target = evidence["claimed"]["target_proof"]
    subject = candidate_pop["endpoint_subject"]
    bootstrap = evidence["claimed"]["bootstrap"]
    require(set(create_body) <= {"target_proof", "candidate_pop", "device_metadata", "display_name"}
            and set(create_body.get("device_metadata", {})) <= {"platform", "app_id", "app_version"}
            and create_body["candidate_pop"] == candidate_pop and create_body["target_proof"] == target
            and target["client_nonce"] == bootstrap["client_nonce"]
            and target["device_id"] == subject["device_id"]
            and bootstrap["new_device_public_key"] == {"device_id": subject["device_id"], "kty": "OKP",
                "algorithm": "Ed25519", "key": subject["signing_key"]}
            and set(evidence["approval_request"]) == {"pairing_code", "authorize_event", "device_pairing_request_id", "claim_request_id"}
            and evidence["approval_request"]["claim_request_id"] == claims[0]["explicit_request_headers"]["idempotency-key"]
            and evidence["approval_request"]["pairing_code"] == response["pairing_code"]
            and evidence["approval_request"]["device_pairing_request_id"] == response["device_pairing_request_id"],
            "pairing request repeated or replaced frozen proof fields")
    cert = evidence["approval_request"]["authorize_event"]["event"]["payload"]["endpoint_capability_certificate"]
    pop_fields = ("account_id", "device_generation", "endpoint_subject", "candidate_issued_at", "candidate_pop_signature")
    require(all(cert[k] == candidate_pop[k] for k in pop_fields) and bool(cert.get("issuer_signature")),
            "accepted authorization substituted a candidate PoP field or signature")
    require(originals["authorization_submission"]["value"] == evidence["approval_request"]["authorize_event"] and
            originals["authorization_submission"]["value"]["event"] == evidence["station_readback"]["event"] and
            originals["commit"]["value"] == evidence["station_readback"]["commit"] and
            originals["record"]["authorized_event_ref"] == originals["admission"]["value"]["authorized_event_id"] ==
            evidence["station_readback"]["event"]["event_id"] == originals["commit"]["value"]["event_id"] and
            originals["record"]["authorized_device_id"] == originals["admission"]["value"]["device_id"],
            "pairing authority and Station disagree on the accepted original")
    require(bool(evidence["observations"]["accepted_identity_material"]), "pairing controller has no admitted PCR prerequisite")


def survivor_reconfirmation(evidence):
    rows = evidence["observations"]["exchanges"]
    registration, = [row for row in rows if row["operation_id"] == "ak.self.endpoint_reconfirmation.command.register.v1"]
    initial, confirmed = [row for row in rows if row["operation_id"] == "ak.gate.station.endpoint_reconfirmation.command.exchange.v1"]
    candidate = registration["request_body"]["candidate"]
    prior = evidence["survivor"]["event"]["payload"]["endpoint_capability_certificate"]
    require(candidate["endpoint_subject"] == prior["endpoint_subject"] and
            candidate["account_id"] == prior["account_id"] and
            candidate["device_generation"] == prior["device_generation"] + 1 and
            prior["candidate_pop_signature"] and prior["issuer_signature"],
            "survivor lacks an accepted certificate from the preceding generation")
    pending = registration["response_body"]
    final = confirmed["response_body"]
    # The response only carries the original candidate, never a digest mirror.
    digest = "sha256:" + canonical_digest(candidate)
    submit = confirmed["request_body"]
    bundle = pending["current_endpoint_auth_bundle"]
    require(set(pending) == {"candidate", "current_endpoint_auth_bundle"} and
            pending == initial["response_body"] and pending["candidate"] == candidate and
            candidate["device_generation"] >= 2 and bundle["account_id"] == candidate["account_id"] and
            bundle["capability_certificates"] == [] and
            len(bundle["generation_entries"]) == candidate["device_generation"] and
            bundle["generation_entries"][-1]["certificate"]["device_generation"] == candidate["device_generation"] and
            not {"candidate_digest", "candidate_pop_signature"}.intersection(initial["request_body"]) and
            submit.get("candidate_digest") == digest and submit.get("candidate_pop_signature") and
            final == {**pending, "candidate_pop_signature": submit["candidate_pop_signature"]} and
            registration["explicit_request_headers"].get("idempotency-key") == digest and
            initial["request_body"]["nonce"] != submit["nonce"],
            "survivor confirmation replaced its original candidate or current authority")
    for row in (initial, confirmed):
        request = row["request_body"]
        require(row["explicit_request_headers"].get("idempotency-key") == "sha256:" + canonical_digest(request) and
                request["account_id"] == candidate["account_id"] and
                request["endpoint_subject"] == candidate["endpoint_subject"] and request["holder_signature"] and
                not {"authorization", "dpop", "signature", "signature-input"}.intersection(row["explicit_request_headers"]),
                "survivor exchange requires independent holder custody")


def account_policy_recovery(evidence):
    survivor_reconfirmation(evidence)
    originals = evidence["authority_originals"]
    exchanges = evidence["observations"]["exchanges"]
    creates = [row for row in exchanges if row["operation_id"] == "ak.self.security_transaction.command.create.v1"]
    require(len(creates) >= 2 and all(row["request_body"] == creates[0]["request_body"] and
            row["response_body"] == creates[0]["response_body"] for row in creates),
            "Recovery response loss did not replay one complete frozen create")
    transaction = evidence["transaction"]
    receipt = transaction["recovery_receipt"]
    completion = transaction["completion_attestation"]
    require(decoded_json(originals["transaction_request_bytes"]) == originals["transaction_request"] == creates[0]["request_body"] ==
            {"kind": "recovery", "recovery_receipt": receipt}, "Recovery lost its sole complete signed R")
    require(originals["transaction"]["kind"] == "recovery" and originals["transaction"]["recovery_completion"] == transaction == {**creates[0]["response_body"], "recovery_receipt": receipt} and "recovery_receipt" not in creates[0]["response_body"],"Recovery changed its immutable closure")
    request = evidence["completion_request"]
    require(set(request) == {"transaction_id", "initial_session", "accepted_device_possession_proof", "receipt_digest"} and
            request["transaction_id"] == receipt["transaction_id"] == completion["transaction_id"] and
            request["receipt_digest"] == completion["terminal_receipt_digest"] == "sha256:" + canonical_digest(receipt),
            "completion request has another R, redundant witness or incorrect whole-body digest")
    require(originals["issuance"]["canonical_request_digest"] == "sha256:" + canonical_digest(request) and
            originals["issuance_outcome_digest"] == canonical_digest(evidence["issued"]),
            "Recovery issuer request or outcome digest differs from the replayed originals")
    sessions = originals["sessions"]
    require(len(sessions) == 1 and sessions[0]["state"] == "completed" and sessions[0]["proof_payload"] is not None and
            sessions[0]["session_grant_issuer_id"] == receipt["session_grant_ref"]["issuer_id"] and
            sessions[0]["session_grant_id"] == receipt["session_grant_ref"]["id"],
            "Recovery lost its durably verified original issuer-scoped session")
    account = receipt["account_id"]
    issuer = receipt["session_grant_ref"]["issuer_id"]
    require(transaction["transaction_id"] == completion["transaction_id"] == receipt["transaction_id"] == evidence["issued"]["transaction_id"] and
            transaction["account_id"] == completion["account_id"] == account and
            completion["recovery_session_id"] == receipt["recovery_session_id"] and
            completion["terminal_receipt_id"] == receipt["receipt_id"] and
            completion["replacement_device_id"] == receipt["new_device_id"] and
            completion["new_device_generation"] == receipt["new_device_generation"] == receipt["previous_device_generation"] + 1,
            "Recovery closure changed its Account/session/receipt/candidate/generation")
    pair = receipt["recovery_unit"]["events"]
    require(len(pair) == 2 and all(set(slot) == {"event"} and bool(slot["event"].get("producer_proof")) for slot in pair) and
            [slot["event"]["kind"] for slot in pair] == ["ak.device.reanchor", "ak.device.authorize"] and
            bool(receipt["signature_proof"]["signature"]), "Recovery stripped full EAS or admitted an unregistered generic approval carrier")
    for index, (member, ref_member) in enumerate((("reanchor", "reanchor_event_ref"), ("authorize", "device_authorization_event_ref"))):
        view, reference = evidence[member], completion[ref_member]
        commit = view["commit"]
        require(view["event"] == pair[index]["event"] and view["event"]["event_id"] == reference["event_id"] == commit["event_id"] and
                commit["commit_id"] == reference["commit_id"] and commit["stream_ref"] == reference["stream_ref"] and
                commit["stream_position"] == reference["stream_position"] and commit["stream_ref"] == evidence["policy"]["commit"]["stream_ref"],
                "Recovery C does not bind the two actual accepted PCR originals")
    require(evidence["reanchor"]["commit"]["previous_commit_id"] == receipt["recovery_unit"]["predecessor_commit_id"] and
            evidence["authorize"]["commit"]["previous_commit_id"] == evidence["reanchor"]["commit"]["commit_id"] and
            completion["reanchor_event_ref"]["stream_ref"] == completion["device_authorization_event_ref"]["stream_ref"] and
            completion["reanchor_event_ref"]["stream_position"] + 1 == completion["device_authorization_event_ref"]["stream_position"],
            "Recovery pair did not atomically extend the independent PCR predecessor")
    issued = evidence["issued"]["issued_session"]
    metadata = evidence["metadata"]
    secret = issued["session_grant"]
    require(decoded_json(originals["metadata_bytes"]) == originals["metadata"] == metadata and
            sealed_credential(originals["grant"]["session_grant"]) and
            originals["grant"]["issuer_id"] == metadata["issuer_id"] == issued["issuer_id"] == issuer and
            "ak:session_grant:" + originals["grant"]["grant_id"] == metadata["id"] == issued["session_grant_id"] and
            originals["grant"]["credential_digest"] == "\\x" + hashlib.sha256(secret.encode("ascii")).hexdigest(),
            "completion credential is not the issuer's exact opaque record")
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", secret) is not None and
            base64.urlsafe_b64encode(base64.b64decode(secret + "=", altchars=b"-_", validate=True)).decode().rstrip("=") == secret and
            re.fullmatch(r"ak:session_grant:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", metadata["id"]) is not None,
            "completion U or independent UUIDv7 identity is not canonical")
    proof = request["accepted_device_possession_proof"]
    initial = request["initial_session"]
    require(metadata["credential_class"] == "standard" and metadata["holder_binding"]["kind"] == "human_device" and
            metadata["account_id"] == issued["account_id"] == account and
            metadata["device_id"] == issued["device_id"] == initial["device_id"] == receipt["new_device_id"] and
            metadata["cnf_jkt"] == proof["holder_jkt"] and metadata["session_public_key"] == issued["session_public_key"] == initial["session_public_key"] and
            metadata["scopes"] == issued["granted_scope"] and metadata["expires_at"] == issued["expires_at"] and
            metadata["device_binding"]["authorization_event_id"] == completion["device_authorization_event_ref"]["event_id"] and
            metadata["device_binding"]["device_generation"] == completion["new_device_generation"] and
            proof["purpose"] == "recovery_completion_grant_issue" and proof["account_id"] == account and
            proof["session_intent_digest"] == "sha256:" + canonical_digest({
                "transaction_id": receipt["transaction_id"], "receipt_digest": completion["terminal_receipt_digest"],
                "initial_session": initial}),
            "completion metadata or fresh accepted-device PoP changed its actual native authority")
    ledger = originals["issuance"]
    require(ledger["issuer_id"] == issuer and ledger["principal_id"] == account["principal_id"] and
            ledger["account_station_id"] == account["station_id"] and ledger["transaction_id"] == receipt["transaction_id"] and
            ledger["terminal_receipt_digest"] == completion["terminal_receipt_digest"] and
            ledger["reanchor_ref"] == completion["reanchor_event_ref"] and ledger["device_authorization_ref"] == completion["device_authorization_event_ref"],
            "completion issuer business key is not full issuer/Account/transaction with one original closure")
    require(bool(evidence["observations"]["accepted_identity_material"]), "Recovery has no admitted identity prerequisite")


def matches_registered_path(template, path):
    parts = re.split(r"(\{[a-zA-Z_][a-zA-Z0-9_]*\})", template)
    pattern = "".join(r"[^/]+" if part.startswith("{") and part.endswith("}") else re.escape(part) for part in parts)
    return re.fullmatch(pattern, path) is not None


def backup_challenge_combinations(evidence, exchanges):
    combination = evidence["challenge_once"]
    require(bool(combination["database"]["database"]) and combination["database"]["server_port"] > 0 and
            urlsplit(combination["origin"]).scheme == "https" and
            combination["authority"] == evidence["unlock_challenge"]["service_id"],
            "backup combination requires an actual owned authority database")
    expected_holder = combination["unlock"]["expected_holder"]
    require(expected_holder["session_grant_ref"] == combination["accepted_session_grant_ref"] and
            combination["authenticated_actor"] == evidence["envelope"]["actor_id"],
            "backup holder/Account differs from the actual accepted host session")
    for lane, method, suffix, operation, expected_status in [
        ("unlock", "POST", "/unlock", "ak.self.keys.backup.command.unlock.v1", 200),
        ("delete", "POST", "/erase", "ak.self.keys.backup.command.erase.v1", 204),
    ]:
        case = combination[lane]
        challenge, request = case["challenge"], case["request"]
        proof = request["proof"]
        require(challenge["service_id"] == combination["authority"] and
                challenge["account_id"] == evidence["unlock_challenge"]["account_id"] and
                urlsplit(challenge["audience"]).netloc == urlsplit(combination["origin"]).netloc,
                "backup challenge changed authority/public-origin audience")
        issued = [row for row in exchanges if row["operation_id"] ==
                  f"ak.self.keys.backup.{lane}_challenge.command.issue.v1" and row["response_status"] == 200 and
                  row["request_body"]["request_id"] == challenge["request_id"] and row["response_body"] == challenge]
        require(len(issued) == 1 and "nonce" not in challenge,
                "backup combination has no exact actual challenge issuance original")
        body_digest = "sha256:" + canonical_digest(request)
        concurrent = case["concurrency"]
        requests = concurrent["requests"] + case["replay_requests"]
        require(len(concurrent["requests"]) == len(case["replay_requests"]) == 2 and
                len({row["dpop_sha256"] for row in requests}) == 4 and
                all(row["body_sha256"] == body_digest and row["body_bytes"] > 0 and
                    row["method"] == method and
                    urlsplit(row["url"]).netloc == urlsplit(combination["origin"]).netloc and
                    urlsplit(row["url"]).path == "/_arkret/self/keys/backups" + ("/" + challenge["backup_id"] if lane=="unlock" else "") + suffix
                    for row in requests),
                "backup retry changed exact body/authority or reused an outer DPoP")
        for row in requests:
            jwk = row["dpop_public_jwk"]
            require(jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519" and "d" not in jwk,
                    "backup request did not retain its actual public Ed25519 DPoP key")
            public = base64.b64decode(jwk["x"] + "=", altchars=b"-_", validate=True)
            require(len(public) == 32 and base64.urlsafe_b64encode(public).decode().rstrip("=") == jwk["x"],
                    "backup DPoP public coordinate is not canonical Ed25519")
            # RFC 7638, independently recomputed from the actual signed request
            # header's public JWK, not a returned ledger's self-description.
            thumbprint_members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
            thumbprint = base64.urlsafe_b64encode(bytes.fromhex(canonical_digest(thumbprint_members))).decode().rstrip("=")
            require(row["dpop_jkt"] == expected_holder["cnf_jkt"] == thumbprint,
                    "backup request/replay changed the actual accepted DPoP holder")
        require(concurrent["statuses"] == [expected_status, expected_status] and
                len(concurrent["backend_forwarded_before"]) == len(concurrent["backend_forwarded_after"]) == 2 and
                all(after == before + 1 for before, after in zip(concurrent["backend_forwarded_before"], concurrent["backend_forwarded_after"])),
                "backup race did not execute once on each actual service instance")
        require(len(case["replay_backend_before"]) == len(case["replay_backend_after"]) == 2 and
                all(after == before + 1 for before, after in zip(case["replay_backend_before"], case["replay_backend_after"])),
                "backup replay did not reach both actually reopened service instances")
        first, both = concurrent["first_wait"], concurrent["both_wait"]
        first_pids = {row["pid"] for row in first["waiters"]}
        both_pids = {row["pid"] for row in both["waiters"]}
        require(first["barrier_pid"] == both["barrier_pid"] and len(first_pids) >= 1 and
                len(both_pids) >= 2 and first_pids <= both_pids and
                all(row["wait_event_type"] == "Lock" and bool(row["blocking_pids"]) for row in both["waiters"]),
                "backup race lacks two real PostgreSQL connections at the held challenge cut")
        # Retain the actual blocking graph, not just a count or timing claim.
        reachable = {both["barrier_pid"]}
        while True:
            expanded = reachable | {row["pid"] for row in both["waiters"] if set(row["blocking_pids"]) & reachable}
            if expanded == reachable:
                break
            reachable = expanded
        require(both_pids <= reachable, "backup waiter graph is unrelated to its real SQL barrier")
        processes = case["processes"]
        before, after = processes["before"], processes["after"]
        digests = processes["configuration_before"] + processes["configuration_after"]
        require(len(before) == len(after) == 2 and before[0]["pid"] != before[1]["pid"] and
                after[0]["pid"] != after[1]["pid"] and len(digests) == 4 and len(set(digests)) == 1 and
                re.fullmatch(r"sha256:[0-9a-f]{64}", digests[0]) is not None,
                "backup reopen lacks shared immutable authority configuration/two processes")
        for original, reopened in zip(before, after):
            require(original["pid"] > 0 and reopened["pid"] > 0 and
                    bool(original["os_process"]) and bool(reopened["os_process"]) and
                    (original["pid"] != reopened["pid"] or original["os_process"] != reopened["os_process"]) and
                    original["executable"] == reopened["executable"] and original["sha256"] == reopened["sha256"] and
                    original["origin"] == reopened["origin"] == combination["origin"],
                    "backup restart did not replace its exact owned native process")
        require(len(processes["response_loss"]) == 2 and
                all(row["upstream"] == f"real TLS Station {method} accepted" and row["network_error"] and
                    "zero response bytes" in row["downstream"] for row in processes["response_loss"]),
                "backup restart lacks real zero-response caller observations")
        require(case["accepted"] == case["replayed"], "backup reopen repeated a consumption/debit/terminal outcome")
        matching = [row for row in exchanges if row["operation_id"] == operation and row["request_body"] == request and row["response_status"] == expected_status]
        require(len(matching) == 4, "backup combination lacks the two actual concurrent and two reopened standard HTTP exchanges")
        if lane == "unlock":
            outcome = case["outcome"]
            require(outcome == evidence["envelope"] == case["accepted"]["backup"] and
                    case["outcome_digest"] == "sha256:" + canonical_digest(outcome) and
                    all(row["response_body"] == outcome for row in matching),
                    "backup restart changed the exact encrypted unlock original")
            entries = case["accepted"]["entries"]
            old = case["before"]["entries"]
            charge = len(json.dumps(outcome, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())
            require(len(old) == len(entries) == 1 and old[0]["consumed_at"] is None and old[0]["request_digest"] is None and
                    case["before"]["authority"]["challenge"] == case["accepted"]["authority"]["challenge"] == challenge and
                    entries[0]["consumed_at"] is not None and entries[0]["request_digest"] == body_digest and
                    case["charge"] == entries[0]["charge"] == case["before"]["authority"]["remaining_bytes"] == charge and
                    case["accepted"]["authority"]["remaining_bytes"] == 0 and
                    proof["challenge_token"] == challenge["challenge_token"],
                    "two-instance unlock did not consume/debit exactly once")
            holder = json.loads(entries[0]["holder"])
            require(holder == expected_holder and set(holder["session_grant_ref"]) == {"issuer_id", "id"} and
                    holder["session_grant_ref"]["issuer_id"] == combination["authority"] and
                    re.fullmatch(r"ak:session_grant:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", holder["session_grant_ref"]["id"]) is not None and
                    bool(holder["cnf_jkt"]), "unlock ledger lost its exact full issuer/holder binding")
            for field, value in challenge.items():
                if field not in {"request_id", "operation"}:
                    require(proof.get(field) == value, "combined unlock changed exact challenge member " + field)
        else:
            receipts = case["accepted"]["receipts"]
            expected_receipt = {"authenticated_actor": combination["authenticated_actor"],
                                "request_hash": body_digest, "operation": "ak.self.keys.backup.command.erase",
                                "idempotency_key": "ak.self.keys.backup.command.erase.v1:" + challenge["backup_id"] + ":" + request["request_id"]}
            require(case["before"]["backups"] == [case["envelope"]] and case["before"]["receipts"] == [] and
                    case["before"]["challenge"]["consumed_at"] is None and case["accepted"]["backups"] == [] and
                    case["before"]["challenge"]["challenge"] == case["accepted"]["challenge"]["challenge"] == challenge and
                    case["accepted"]["challenge"]["consumed_at"] is not None and len(receipts) == 1 and
                    receipts[0]["response_status"] == 204 and receipts[0]["response_body"] is None and
                    case["expected_receipt"] == expected_receipt and case["envelope"]["actor_id"] == combination["authenticated_actor"] and
                    all(receipts[0][key] == value for key, value in expected_receipt.items()) and
                    case["outcome"] == {"status": 204, "body_bytes": 0} and
                    all(row["response_body"] is None for row in matching) and
                    proof["kind"] == "recovery_unlock" and
                    "recovery_session_id" not in proof and
                    bool(proof["proof"].get("signature")) and "jws" not in proof["proof"],
                    "two-instance delete lost its exact consumed challenge/empty204 receipt/recovery source")


def account_private_storage(evidence):
    exchanges = evidence["observations"]["exchanges"]
    approvals = [row for row in exchanges if row["operation_id"] == "ak.gate.account.recovery_policy_approval.command.issue.v1"]
    require(len(approvals) == 1, "missing or ambiguous recovery policy approval")
    approved = approvals[0]["response_body"]
    event = evidence["recovery_policy"]["event"]
    require(approved["core"]["target"] == approvals[0]["request_body"] and
            approved["core"]["target"]["event_id"] == event["event_id"] and
            approved["core"]["account_id"] == event["actor_id"]["account_id"] and
            approved["core"]["target"]["realm_id"] == event["scope_ref"]["realm_id"] and
            bool(approved["signature"]), "approval does not bind the admitted policy and PCR")
    actor_private(evidence["private_route"])
    route = evidence["private_route"]
    private_replays = [row for row in evidence["observations"]["exchanges"]
                       if row["operation_id"] == "ak.self.actor_private_events.command.submit.v1"
                       and row["request_body"] == route["request"]]
    require(len(private_replays) == 2 and
            all(row["response_body"] == route["response"] for row in private_replays),
            "private route was not read twice through its own authenticated replay operation")
    envelope = evidence["envelope"]
    require(evidence["before"]["backup"]["payload"] == envelope == evidence["unlocked"] and
            envelope["encryption"]["recipient_kind"] == "passphrase_kdf" and
            bool(envelope["encryption"]["kdf"]) and bool(envelope["ciphertext"]),
            "backup contract lacks the accepted actual encrypted original")
    require(evidence["before"]["delete_backup"]["payload"] == evidence["deletion_envelope"] and
            evidence["deletion_envelope"]["backup_id"] != envelope["backup_id"] and
            evidence["accepted_pointer"]["event"]["payload"]["active_series_id"] == envelope["series_id"],
            "unlock lacks an accepted active pointer or deletion targets the active envelope")
    require(bool(evidence["before"]["unlock_authorities"]) and bool(evidence["before"]["unlock_entries"]),
            "unlock lacks native challenge and consumption originals")
    require(evidence["recovery_session"]["state"] == "verified" and
            evidence["delete_request"]["proof"]["kind"] == "recovery_unlock" and
            "recovery_session_id" not in evidence["delete_request"]["proof"] and
            bool(evidence["delete_request"]["proof"]["proof"].get("signature")) and
            "jws" not in evidence["delete_request"]["proof"]["proof"],
            "delete lacks a real separately verified recovery factor")
    rollback = evidence["rollback_probe"]
    require(rollback["status"] == 500 and rollback["before"] == rollback["after"] and
            rollback["before"]["backups"] == [evidence["deletion_envelope"]] and
            rollback["before"]["challenge"]["consumed_at"] is None and rollback["before"]["receipts"] == [],
            "failed receipt persistence did not atomically roll back the real delete")
    require(evidence["sdk_delete_replay_verified"] is True, "SDK did not consume the actual empty native delete replay")
    receipts = evidence["accepted_delete"]["receipts"]
    require(len(receipts) == 1 and receipts[0]["response_body"] is None and receipts[0]["response_status"] == evidence["deleted"] == evidence["delete_replay"] == 204 and
            evidence["accepted_delete"]["backups"] == [] and
            evidence["accepted_delete"]["challenge"]["consumed_at"] is not None,
            "accepted delete has no atomic terminal original and exact replay")
    trusted=evidence["trusted_request"]["proof"]
    services=[entry for method in evidence["recovery_policy"]["event"]["payload"]["value"]["methods"]
              if method["kind"]=="trusted_recovery_service" for entry in method["services"]]
    require(trusted["kind"]=="trusted_recovery_service" and "recovery_session_id" not in trusted and
            sum(entry["service_id"]==trusted["recovery_service_id"] and entry["authorization_verification_method"]==trusted["recovery_service_proof"]["verification_method"] for entry in services)==1 and
            bool(trusted["initiating_device_proof"].get("signature")) and "jws" not in trusted["initiating_device_proof"] and
            bool(trusted["recovery_service_proof"].get("signature")) and "jws" not in trusted["recovery_service_proof"] and
            evidence["recovery_session"]["proof_summary"]["kind"]=="recovery_unlock",
            "trusted delete lacks an explicit accepted delegation and independent recovery factor")
    trusted_receipts=evidence["trusted_original"]["receipts"]
    require(len(trusted_receipts)==1 and trusted_receipts[0]["response_body"] is None and trusted_receipts[0]["response_status"]==evidence["trusted_deleted"]==204 and
            evidence["trusted_original"]["backups"]==[], "trusted delete lacks its durable accepted original")
    require(evidence["after"]["backup_count"] == 0 and evidence["deleted"] == 204 and
            evidence["after"]["delete_challenge"]["challenge"] == evidence["delete_challenge"] and
            evidence["after"]["delete_challenge"]["consumed_at"] is not None,
            "backup deletion lacks its accepted challenge or durable effect")
    required = set(evidence["scope"])
    exchanges = [row for row in evidence["observations"]["exchanges"] if row["operation_id"] in required]
    deletions=[row for row in exchanges if row["operation_id"]=="ak.self.keys.backup.command.erase.v1"]
    require(any(row["request_body"]==evidence["delete_request"] and row["response_body"] is None and row["response_status"]==evidence["deleted"] for row in deletions) and
            any(row["request_body"]==evidence["trusted_request"] and row["response_body"] is None and row["response_status"]==evidence["trusted_deleted"] for row in deletions),
            "delete authority branch evidence differs from its actual requests")
    original_unlocks = [row for row in exchanges if row["operation_id"] == "ak.self.keys.backup.command.unlock.v1" and
                        row["request_body"]["proof"]["challenge_token"] == evidence["unlock_challenge"]["challenge_token"] and
                        row["response_status"] == 200]
    require(bool(original_unlocks) and all(row["response_body"] == envelope for row in original_unlocks),
            "private storage evidence changed the actual requests or responses")
    challenge = evidence["unlock_challenge"]
    proof = original_unlocks[0]["request_body"]["proof"]
    require("nonce" not in challenge and "nonce" not in proof and "authority" not in proof and
            proof["challenge_token"] == challenge["challenge_token"], "ordinary backup unlock retained an independent nonce or changed its sole challenge")
    for field, value in challenge.items():
        if field not in {"request_id", "operation"}:
            require(proof.get(field) == value, "ordinary backup proof changed exact issued challenge member " + field)
    for value, size in ((challenge["challenge_token"], 22), (challenge["challenge"], 43)):
        require(len(value) == size and re.fullmatch(r"[A-Za-z0-9_-]+", value) is not None and
                base64.urlsafe_b64encode(base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)).decode().rstrip("=") == value,
                "backup challenge token or challenge is not canonical base64url")
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(0 < (instant(challenge["expires_at"]) - instant(challenge["issued_at"])).total_seconds() <= 300,
            "ordinary backup challenge exceeded its exact 300-second lifetime")
    require("nonce" not in evidence["delete_challenge"], "backup delete retained an independent nonce")
    grant_ref = evidence["recovery_session"]["session_grant_ref"]
    require(set(grant_ref) == {"issuer_id", "id"} and bool(grant_ref["issuer_id"]) and
            re.fullmatch(r"ak:session_grant:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", grant_ref["id"]) is not None,
            "backup Recovery session lost its independent full issuer reference")
    require(bool(evidence["observations"]["accepted_identity_material"]), "private storage has no admitted identity prerequisite")
    backup_challenge_combinations(evidence, exchanges)


def mls_interop(evidence):
    def exchange(key):
        rows = [x for x in evidence["observations"]["exchanges"] if x["operation_id"] == "ak." + key + ".v1"]
        require(len(rows) == 1, f"expected one real {key} exchange")
        return rows[0]
    local = exchange("self.mls.first_leaf.command.reconcile")
    peer = exchange("peer.mls.first_leaf.command.reconcile")
    require(local["request_body"]["leaf_allocation"] == local["response_body"] == peer["response_body"] ==
            evidence["claim_request"]["leaf_allocation"] and
            local["request_body"]["caller"] == local["response_body"]["target"] and
            peer["request_body"]["caller"]["actor_id"] == evidence["genesis"]["actor_id"] and
            "leaf_allocation" not in peer["request_body"] and
            all(local["request_body"][key] == peer["request_body"][key]
                for key in ("realm_id", "target_membership_commit_id")),
            "first-leaf publication and retrieval changed a signed selector")
    local = exchange("self.mls.removal_target.read.resolve")
    peer = exchange("peer.mls.removal_target.read.resolve")
    require(local["request_body"] == peer["request_body"] and
            local["response_body"] == peer["response_body"] and
            local["response_body"]["current_mls_commit_event_id"] == evidence["committed"]["event"]["event_id"] and
            local["response_body"]["removal_leaf_indices"] == [], "different removal target cuts")
    finality = exchange("peer.mls.claim_finality.read.resolve")
    require(finality["response_body"] == evidence["finality"] and
            finality["response_body"]["proof"]["claim_attestation"] == finality["request_body"]["claim_attestation"] ==
            evidence["claim"]["claims"][0]["claim_attestation"] and
            finality["response_body"]["proof"]["commit_event_id"] == evidence["committed"]["event"]["event_id"],
            "missing exact finality for the consumed claim")
    disposed = exchange("self.keys.keypackage_disposal.read.resolve")
    require(disposed["response_body"]["disposable"] is True and
            disposed["request_body"]["keypackage_ref"] == disposed["response_body"]["keypackage_ref"] ==
            evidence["revoke_request"]["keypackage_refs"][0], "disposal did not resolve the revoked original")
    binding = evidence["mimi_control"]["binding_commit"]
    snapshot, entries = snapshot_pages(evidence["peer_reads"]["bootstrap"]["snapshot"])
    commit = binding["commit"]
    value = dict(binding["event"]["payload"])
    room = value.pop("mimi_room_uri")
    require(snapshot["realm_id"] == binding["event"]["scope_ref"]["realm_id"] and
            any(head["stream_ref"] == commit["stream_ref"] and
                (head["stream_position"] > commit["stream_position"] or
                 (head["stream_position"] == commit["stream_position"] and head["commit_id"] == commit["commit_id"]))
                for head in snapshot["visible_stream_heads"]), "bootstrap does not cover the accepted binding stream")
    expected = {"selector": {"kind": "mimi_room_binding", "mimi_room_uri": room},
                "revision": {"commit_id": commit["commit_id"], "stream_position": commit["stream_position"]},
                "value": value}
    require(expected in entries,
            "bootstrap omitted or changed the actual accepted MIMI binding Current")
    mimi_message(evidence["mimi_message"])
    mimi_notify(evidence["mimi_notify"], evidence["mimi_message"], binding, evidence["observations"])
    watch_current(evidence["watch_current"])
    media_token(evidence["media_token"])
    peer_invite(evidence["peer_invite"])
    originals = evidence["authority_originals"]
    require(originals["claim"]["state"] == "consumed" and originals["claim"]["outcome"] == evidence["claim"] and
            originals["claim"]["consume_receipt"] is not None and originals["revoked_package"]["claimed_by_mls_group_id"] == "revoked" and
            originals["revoked_package"]["claim_expires_at_unix_ms"] is None,
            "MLS lifecycle lacks its exact consumed claim original or revoke effect")
    binding = originals["welcome_binding"]
    welcome = evidence["welcome"]
    require(binding["welcome_id"] == welcome["welcome_id"] and
            binding["commit_event_ref"] == evidence["committed"]["event"]["event_id"] == welcome["commit_event_id"] and
            evidence["committed"]["event"] == evidence["submission"]["commit_event"] and
            evidence["submission"]["welcomes"] == [welcome], "claim Welcome is not the actual admitted Add original")
    require(evidence["query"] == evidence["claim"] and evidence["restored_epoch"] == 1 and
            re.fullmatch(r"sha256:[a-f0-9]{64}", evidence["durable_snapshot_digest"]) is not None,
            "MLS recipient lacks its original claim or restored durable group")
    require(len(evidence["observations"]["accepted_identity_material"]) == 2,
            "MLS lifecycle requires two genuinely admitted and issued member identities")
    by_id = {row["operation_id"]: row for row in evidence["observations"]["exchanges"]}
    for operation, member in (("ak.self.keys.keypackages.command.claim.v1", "claim_request"),
                              ("ak.self.keys.keypackages.command.consume.v1", "consume_request"),
                              ("ak.self.keys.keypackages.command.revoke.v1", "revoke_request")):
        require(by_id[operation]["request_body"] == evidence[member], "MLS operation changed its actual valid request")

    peer_membership_reads(evidence["peer_reads"], evidence["realm_genesis"], evidence["observations"])
    peer_signal(evidence["signal"], evidence["observations"])
    mimi_control(evidence["mimi_control"])
    mimi_claim(evidence["mimi_control"]["claim_material"])
    require(evidence["mimi_control"]["claim_material"]["room"]==evidence["mimi_control"]["binding_commit"]["event"]["payload"]["mimi_room_uri"],"MIMI claim substituted its accepted room")


def snapshot_pages(stored):
    manifest, pages = stored["manifest"], stored["pages"]
    require(set(stored) == {"manifest", "pages"} and isinstance(pages, list) and pages and
            all(isinstance(page, list) for page in pages) and
            manifest["total_entry_count"] == str(sum(map(len, pages))) and
            manifest["page_digests"] == ["sha256:" + canonical_digest(page) for page in pages],
            "snapshot pages differ from the signed manifest")
    return manifest, [entry for page in pages for entry in page]


def verify_bootstrap_pages(request, response, exchanges):
    manifest, pages = response["snapshot"]["manifest"], response["snapshot"]["pages"]
    rows = [row for row in exchanges if row["operation_id"] == "ak.peer.realm_join.read.bootstrap.v1"]
    bundles = response.get("endpoint_auth_bundles", [])
    if bundles:
        require(len(bundles) == 1 and len(rows) == len(pages) + 2
                and "known_endpoint_bundle_refs" not in request,
                "cold bootstrap must send the genesis bundle before a separate cached lookup")
        ref = response["producer_signer_fact"]["endpoint_bundle_ref"]
        fact = response["producer_signer_fact"]
        if "device_id" in fact:
            instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
            require(instant(fact["accepted_at"]) <= instant(response["authority_bundle"]["genesis_commit"]["committed_at"]),
                    "Human Genesis device authorization cut exceeds same-station Genesis Commit cut")
        elif fact.get("kind") == "agent_runtime":
            require(fact["accepted_at"] == response["authority_bundle"]["genesis_commit"]["committed_at"],
                    "Agent Genesis fact accepted_at differs from Genesis Commit cut")
        require(bundles[0]["endpoint_bundle_ref"] == ref == endpoint_bundle_address(bundles[0]["bundle"]),
                "bootstrap genesis does not bind its original endpoint bundle")
        cached = rows.pop()
        query, answer = cached["request_body"], cached["response_body"]
        fresh_id = query.get("request_id")
        require(fresh_id and fresh_id != request["request_id"] and
                query == dict(request, request_id=fresh_id, known_endpoint_bundle_refs=[ref]) and
                answer["request_id"] == fresh_id and "endpoint_auth_bundles" not in answer and
                answer["producer_signer_fact"] == response["producer_signer_fact"] and
                answer["authority_bundle"]["genesis_commit"] == response["authority_bundle"]["genesis_commit"] and
                answer["authority_bundle"]["genesis_event"] == response["authority_bundle"]["genesis_event"] and
                answer["snapshot"]["manifest"]["realm_id"] == request["realm_id"],
                "cached bootstrap repeated a bundle or changed its request or genesis authority")
    require(len(rows) == 1 + len(pages) and rows[0]["request_body"] == request,
            "bootstrap manifest or continuations missing")
    first = rows[0]["response_body"]
    cursor = first["snapshot"].get("next_cursor")
    require(first == {**response, "snapshot": {"manifest": manifest, "next_cursor": cursor}},
            "assembled bootstrap changed the original manifest")
    for index, (page, row) in enumerate(zip(pages, rows[1:])):
        require(cursor and row["request_body"] == {
            **request, "cursor": cursor, "snapshot_id": manifest["snapshot_id"],
            "governance_generation": manifest["governance_generation"]},
            "bootstrap continuation changed its member, cursor or authority")
        expected = {"snapshot_id": manifest["snapshot_id"], "page_index": index, "entries": page}
        cursor = row["response_body"]["snapshot_page"].get("next_cursor")
        if index + 1 < len(pages):
            expected["next_cursor"] = cursor
        require(row["response_body"] == {"request_id": request["request_id"], "snapshot_page": expected},
                "bootstrap page differs from its authenticated HTTP exchange")


def native_snapshot_receive_cut(evidence):
    response = evidence["bootstrap"]
    assertion = response["authority_bundle"]["current_assertion"]
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    received = instant(evidence["bootstrap_received_at"])
    require(instant(assertion["signature"]["created_at"]) <= received < instant(assertion["expires_at"]) and
            instant(response["snapshot"]["manifest"]["created_at"]) <= received,
            "native snapshot freshness does not use its actual receive cut")


def native_genesis_realm(original):
    event, commit = original["event"], original["commit"]
    realm = "ak:realm:" + event["event_id"].removeprefix("ak:event:")
    require(event["event_id"].startswith("ak:event:") and event["scope_ref"] == {"kind": "realm_genesis"} and
            commit["stream_ref"] == {"kind": "realm", "realm_id": realm}, "native genesis does not derive its exact accepted Realm")
    return realm


def endpoint_bundle_address(bundle):
    tagged = bytes.fromhex("01" + canonical_digest(bundle))
    return "ak:endpoint_bundle:" + base64.urlsafe_b64encode(tagged).decode("ascii")


def selected_endpoint_bundle(keys, row):
    """Bind the attested ref to one exact, content-addressed bundle."""
    ref = row["endpoint_liveness_attestation"]["endpoint_bundle_ref"]
    matches = [item["bundle"] for item in keys.get("endpoint_auth_bundles", [])
               if item.get("endpoint_bundle_ref") == ref]
    require("endpoint_bundle_ref" not in row and len(matches) == 1,
            "peer lookup requires one bundle addressed only by the liveness attestation")
    require(ref == endpoint_bundle_address(matches[0]),
            "peer endpoint bundle does not match its attested content address")
    return matches[0]


def peer_membership_reads(evidence, genesis, observations):
    native_snapshot_receive_cut(evidence)
    request=evidence["bootstrap_request"]
    response=evidence["bootstrap"]
    bundle=response["authority_bundle"]
    snapshot, entries = snapshot_pages(response["snapshot"])
    require(response["request_id"]==request["request_id"] and request["realm_id"]==native_genesis_realm(genesis) and
            request["membership_commit_id"]==evidence["membership"]["commit"]["commit_id"] and
            bundle["genesis_event"]==genesis["event"] and bundle["genesis_commit"]==genesis["commit"] and
            int(bundle["current_assertion"]["current_generation"])==int(snapshot["governance_generation"])==0 and bundle["authority_transitions"]==[] and
            bool(entries) and bool(snapshot["visible_stream_heads"]) and
            snapshot["realm_id"]==request["realm_id"], "peer bootstrap lacks its actual genesis, member and complete authority snapshot")
    nonce=base64.urlsafe_b64encode(hashlib.sha256(request["request_id"].encode()).digest()).decode().rstrip("=")
    require(bundle["current_assertion"]["nonce"]==nonce, "peer bootstrap replaced its request-bound authority nonce")
    preview=evidence["preview"]
    require(preview["request_id"]==evidence["preview_request"]["request_id"] and preview["preview"]["realm_id"]==request["realm_id"] and
            evidence["preview_policy"]["event"]["kind"]=="ak.realm.settings.update" and
            "realm_member" in evidence["preview_policy"]["event"]["payload"]["settings"]["preview_policy"]["audiences"], "peer preview lacks its actual accepted disclosure policy")
    keys=evidence["keys"]
    selected=evidence["keys_request"]
    require(keys["request_id"]==selected["request_id"] and len(keys["device_keys"])==1 and len(keys["device_generations"])==1,
            "peer keys lookup did not disclose the actual selected accepted device")
    entry=keys["device_keys"][0]
    device=evidence["member_device_id"]
    require(entry["account_id"]==evidence["member_account_id"] and set(entry["device_keys"])=={device}, "peer device selectors drifted")
    row=entry["device_keys"][device]
    attestation=row["endpoint_liveness_attestation"]
    bundle=selected_endpoint_bundle(keys, row)
    require(keys["device_generations"][0]["account_id"]==entry["account_id"] and
            bundle["account_id"]==entry["account_id"] and
            attestation["device_authorize_event_id"]==evidence["member_authorize_event_id"] and
            int(bundle["generation_entries"][-1]["certificate"]["device_generation"])==int(keys["device_generations"][0]["generation_state"]["current_device_generation"]) and
            bool(attestation.get("signature")),
            "peer device attestation substituted the original accepted key or generation")
    require(bool(response.get("endpoint_auth_bundles")), "cold peer bootstrap omitted genesis evidence")
    verify_bootstrap_pages(request, response, observations["exchanges"])
    by_id={row["operation_id"]:row for row in observations["exchanges"]}
    for operation, request_member, response_member in [
        ("ak.peer.realm_join.read.preview.v1","preview_request","preview"),
        ("ak.peer.keys.read.lookup.v1","keys_request","keys")]:
        require(by_id[operation]["request_body"]==evidence[request_member] and by_id[operation]["response_body"]==evidence[response_member],
                "peer read proof differs from actual native HTTP bytes")


def peer_signal(evidence, observations):
    require(evidence["status"]==204 and evidence["response_base64url"]=="" and evidence["before"]==evidence["after"],
            "peer Signal did not preserve empty 204 and zero canonical history effects")
    request=evidence["request"]
    require(len(request["signals"])==1 and evidence["received"]==request["signals"][0] and bool(evidence["plaintext_base64url"]),
            "peer Signal has no actual recipient frame and authenticated plaintext")
    sender=evidence["sender_authorize"]["event"]
    authority=evidence["delivery_authority"]
    require(sender["kind"]=="ak.device.authorize" and sender["event_id"]==authority["key"]["authorization_ref"] and
            sender["actor_id"]==request["signals"][0]["sender_actor_id"]==authority["key"]["actor"],
            "peer Signal lost its actual accepted producer authorization")
    matches=[row for row in observations["exchanges"] if row["operation_id"]=="ak.peer.signal.command.relay.v1"]
    require(len(matches)==1 and matches[0]["request_body"]==request and matches[0]["response_status"]==204 and
            matches[0]["decoded_response_bytes_base64url"]=="" and matches[0]["response_body"] is None and
            "idempotency-key" not in matches[0]["explicit_request_headers"],
            "peer Signal proof is not the actual empty single-attempt HTTP exchange")


def account_consent(evidence):
    peer = evidence["peer"]["actor_id"]
    pending = evidence["pending"]
    require(pending == evidence["pending_replay"] and len(pending["quarantine"]) == 1,
            "Consent constant response lacks a stable admitted quarantine original")
    entries = pending["quarantine"][0]["payload"]["quarantine_entries"]
    require(sum(row["source_peer_actor_id"] == peer and row["surface_kind"] == "consent_request" and
                row["consent_scope"] == evidence["request"]["consent_scope"] for row in entries) == 1,
            "Consent quarantine did not admit the actual requester and scope")
    cuts = [row["response"]["current"] for row in evidence["currents"]]
    require(cuts[0]["state"] == "never_written" and cuts[1]["state"] == cuts[2]["state"] == "present" and
            cuts[1]["current_state"]["value"]["permissions"] == evidence["grant"]["payload"]["permissions"] and
            bool(cuts[1]["current_state"]["value"]["permissions"]) and
            cuts[2]["current_state"]["value"]["permissions"] == [],
            "Consent current does not preserve the accepted grant and empty revocation")
    require(len(evidence["after"]["current"]) == 1 and len(evidence["after"]["versions"]) == 2 and
            evidence["grant_commit"]["event"] == evidence["grant"] and
            evidence["revoke_commit"]["event"] == evidence["revoke"] and
            len(evidence["observations"]["accepted_identity_material"]) == 2,
            "Consent lacks both independently admitted identities and immutable accepted versions")
    exchanges = evidence["observations"]["exchanges"]
    holder = evidence["request"]["holder_account_id"]
    pcr_stream = evidence["grant_commit"]["commit"]["stream_ref"]
    nonces = set()
    for cut in evidence["currents"]:
        request, response = cut["request"], cut["response"]
        head = response["effective_stream_head"]
        require(set(response) == {"request_digest", "realm_id",
                                  "effective_stream_head", "current", "evaluated_at", "expires_at"}
                and request["holder_account_id"] == holder
                and request["peer"] == evidence["peer"]
                and request["nonce"] not in nonces
                and response["request_digest"] == "sha256:" + canonical_digest(request)
                and head["stream_ref"] == pcr_stream == {"kind": "realm", "realm_id": response["realm_id"]},
                "Human Consent current is not a closed own-Station cut bound to its exact request and PCR")
        nonces.add(request["nonce"])
        evaluated = datetime.fromisoformat(response["evaluated_at"].replace("Z", "+00:00"))
        expiry = datetime.fromisoformat(response["expires_at"].replace("Z", "+00:00"))
        require(0 < (expiry - evaluated).total_seconds() <= 30, "Human Consent cut has an invalid lease")
        if response["current"]["state"] == "present":
            revision = response["current"]["current_state"]["revision"]
            position, head_position = int(revision["stream_position"]), int(head["stream_position"])
            require(1 <= position <= head_position and
                    (position < head_position or revision["commit_id"] == head["commit_id"]),
                    "Human Consent row revision differs from the accepted PCR cut")
        require(any(row["operation_id"] == "ak.self.consent.read.current.v1" and
                    row["request_body"] == request and row["response_body"] == response
                    for row in exchanges), "Human Consent current differs from its authenticated HTTP exchange")
    for event, accepted in ((evidence["grant"], evidence["grant_commit"]), (evidence["revoke"], evidence["revoke_commit"])):
        require(any(row["operation_id"] == "ak.self.events.command.submit.v1" and
                    row["request_body"].get("event") == event and
                    row["response_body"].get("commit") == accepted["commit"]
                    for row in exchanges), "Consent replacement lacks its exact submitted and accepted original")


def identity_reservations(evidence):
    request=evidence["abandon_request"]
    before=evidence["before"]
    after=evidence["after_abandonment"]
    identifier=request["request_id"].removeprefix("ak:request:")
    terminal=[r for r in after["identity_abandonments"] if r["request_id"]==identifier]
    require(len(terminal)==1 and terminal[0]["outcome"]==evidence["abandoned"]==evidence["abandon_replay"] and
            terminal[0]["request_digest"]=="sha256:"+canonical_digest(request),"abandonment lacks its exact durable terminal original")
    lease=request["identity_creation_lease_handle"]
    frozen=[r for r in before["identity_creation_leases"] if r["lease_id"]==lease]
    require(len(frozen)==1 and not any(r["lease_id"]==lease for r in after["identity_creation_leases"]) and
            evidence["pcr_count_before"]==evidence["pcr_count_after"]==0,
            "abandonment did not release its genuine never-accepted reservation")
    tombstones=[r for r in after["identity_orphan_anchor_tombstones"] if r["principal_id"]==request["principal_id"] and r["did_version_id"]==request["did_version_id"]]
    require(len(tombstones)==1 and tombstones[0]["abandonment_request_id"]==identifier,"abandonment has no exact orphan-anchor tombstone")
    initial=[r for r in before["identity_binding_challenges"] if r["lease_id"]==lease]
    require(len(initial)==1 and initial[0]["request_digest"]=="sha256:"+canonical_digest(evidence["frozen_register"]) and
            frozen[0]["state"]=="reserved" and frozen[0]["pcr_dispatch_request_digest"] is None and
            evidence["interruption"]["type"]=="https://arkret.org/problems/temporarily_unavailable" and
            evidence["interruption"]["reason_code"]=="service_unavailable","registration was not frozen before the Station interruption")
    instant=lambda value:datetime.fromisoformat(value.replace("Z","+00:00"))
    first=min(instant(r["issued_at"]) for r in initial)
    owner=terminal[0]["local_account_id"]
    fresh=evidence["fresh_authentication"]
    grants=[r for r in fresh["account_handoff_grants"] if r["local_account_id"]==owner and r["cnf_jkt"]==terminal[0]["holder_jkt"] and instant(r["issued_at"])>first]
    require(any(any(a["user_session_id"]==g["browser_session_id"] and first<instant(a["created_at"])<=instant(g["issued_at"]) for a in fresh["user_session_authentications"]) and
                any(s["id"]==g["browser_session_id"] and s["user_id"]==owner for s in fresh["user_sessions"]) for g in grants),
            "abandonment used token renewal instead of actual fresh issuer authentication")
    native=evidence["native_request"]
    require(evidence["hosted_history"] == evidence["replayed_history"] == [native["operation"]] and
            evidence["binding_request"]["identity_creation"]["principal_registration_anchor"]["registration_did_operation"] == native,
            "self-hosted registration changed the original method entry or replay")
    bind=evidence["binding_request"];challenge=evidence["binding"]
    # Registration is not counted twice. Still verify its owning issuer, the
    # two complete DPoP exchanges, and their exact published request and result.
    issuer = evidence["processes"][0]["origin"].rstrip("/")
    registrations = [row for row in evidence["observations"]["exchanges"]
                     if row["operation_id"] == "ak.gate.account.command.register.v1"]
    require(sum(row["request_body"] == bind for row in registrations) == 2 and
            all(row["method"] == "POST" and row["url"] == issuer + "/_arkret/gate/account/register" and
                row["response_status"] == 200 and row["explicit_request_headers"]["dpop"] and
                decoded_json(row["request_json_base64url"]) == row["request_body"] and
                decoded_json(row["decoded_response_bytes_base64url"]) == row["response_body"] and
                (row["request_body"] != bind or row["response_body"] == challenge)
                for row in registrations), "registration prerequisite changed its issuer, proof or exact replay")
    creation=bind["identity_creation"]
    records=[r for r in evidence["published_originals"]["identity_creation_leases"] if r["lease_id"]==creation["identity_creation_lease_handle"]]
    anchor=evidence["validated_anchor"]
    require(len(records)==1 and records[0]["state"]=="completed" and
            sealed_registration_matches(records[0], challenge) and evidence["binding_replay"]==challenge and
            records[0]["register_request_digest"]=="sha256:"+canonical_digest(bind) and
            records[0]["principal_registration_anchor"]==creation["principal_registration_anchor"] and
            creation["control_proof"]["did"]==native["did"] and creation["control_proof"]["principal_id"]==anchor["principal_id"] and
            anchor["did_version_id"]==native["operation"]["versionId"] and
            anchor["method_history_head"]=="sha256:"+canonical_digest(native["operation"]) and
            anchor["control_key_digest"]==creation["control_proof"]["control_key_digest"] and
            records[0]["holder_jkt"]==creation["control_proof"]["dpop_jkt"],
            "published registration lacks the actual native method, replay or holder pins")


def mimi_control(evidence):
    request=evidence["binding_request"]
    event=request["room_binding_event"]["event"]
    binding=evidence["binding_commit"]
    require(binding["event"]==event and evidence["bound"]["room_state_event_id"]==event["event_id"] and
            binding["commit"]["event_id"]==event["event_id"],"MIMI binding did not retain the exact caller Event and covering commit")
    require(evidence["receipt"]["accepted"] is True and "room_state_event_id" not in evidence["receipt"] and
            evidence["before_receipt"]==evidence["after_receipt"],"receipt-only update claimed an Event or changed durable native state")
    identifiers=evidence["identifiers"]
    require(set(identifiers)=={"matches"} and
            len(identifiers["matches"])==len(evidence["identifier_request"]["identifiers"]),"MIMI no-discovery response omitted commitments or disclosed proof")
    for requested,matched in zip(evidence["identifier_request"]["identifiers"],identifiers["matches"]):
        require(requested["identifier_commitment"]==matched["identifier_commitment"] and matched["matched"] is False and
                "subject_id" not in matched and "mimi_uri" not in matched,"MIMI manufactured a discovery match or identity handoff")
    request=evidence["consent_request"]
    consent=evidence["correlation"]["consent_id"]
    rows=evidence["after_request"]["mimi_consent_correlations"]
    require(len(rows)==1 and rows[0]["consent_id"]==consent and
            json.loads(rows[0]["requester_actor_id"])==request["requester_actor_id"] and
            json.loads(rows[0]["holder_account_id"])==request["holder_account_id"] and
            rows[0]["purpose"]==request["purpose"] and rows[0]["strand_id"]==request["strand_id"] and
            rows[0]["source_class"]=="service" and rows[0]["source_id"]==evidence["directory"]["service_id"],
            "MIMI consent correlation lacks its exact native requester/holder/source original")
    request=evidence["consent_update"]
    event=request["consent_event"]["event"]
    accepted=evidence["consent_accepted"]
    require(accepted==evidence["consent_replay"] and accepted["consent_id"]==consent==request["consent_id"] and
            accepted["event_id"]==event["event_id"] and evidence["consent_commit"]["event"]==event and
            event["payload"]["peer"]=={"kind":"actor","actor_id":evidence["consent_request"]["requester_actor_id"]} and
            event["actor_id"]["account_id"]==evidence["consent_request"]["holder_account_id"],
            "MIMI consent did not admit the exact holder-signed, beneficiary-bound replacement")
    attempts=evidence["after_update"]["mimi_consent_decision_attempts"]
    require(len(attempts)==1 and attempts[0]["consent_id"]==consent and attempts[0]["event_id"]==event["event_id"] and
            attempts[0]["submission"]==request["consent_event"],"MIMI lacks its durable exact decision/Event attempt")
def cadra_peer_executable(log, metadata):
    artifacts = []
    for line in log.splitlines():
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (row.get("reason") == "compiler-artifact" and row.get("executable")
                and row["target"]["name"] == "cadra"):
            artifacts.append(row)
    require(len(artifacts) == 1, "Cadra executable is missing or ambiguous")
    row = artifacts[0]
    executable = Path(row["executable"]).resolve(strict=True)
    require(row["profile"]["test"] is True and row["target"]["kind"] == ["lib"]
            and Path(row["target"]["src_path"]).resolve() == (ROOT / "cadra/src/lib.rs").resolve()
            and executable.is_relative_to(Path(metadata["target_directory"]).resolve())
            and any(pkg["id"] == row["package_id"] and row["target"] in pkg["targets"]
                    for pkg in metadata["packages"]), "Cadra peer is not the Cargo library test artifact")
    return executable


def capture_blob(evidence):
    from email.parser import BytesParser
    from email.policy import strict
    rows = [row for row in evidence["observations"]["exchanges"]
            if row["operation_id"] == "ak.edge.capture_blob.command.upload.v1"]
    require(len(rows) == 2 and rows[0]["request_body"] == rows[1]["request_body"]
            and rows[0]["response_body"] == rows[1]["response_body"]
            and rows[0]["url"] == rows[1]["url"], "upload retry changed frozen delivery or receipt")
    stored = evidence["stored"]["commit"]
    body, receipt = rows[0]["request_body"], rows[0]["response_body"]
    content = decoded_bytes(evidence["stored"]["ciphertext"])
    multipart = decoded_bytes(evidence["multipart_base64url"])
    digest = "sha-256=:" + base64.b64encode(hashlib.sha256(multipart).digest()).decode() + ":"
    headers = [row["explicit_request_headers"] for row in rows]
    require(headers[0]["signature"] != headers[1]["signature"], "Cadra did not re-sign")
    for header in headers:
        require(header["source-service-id"] == stored["source_service_id"] == evidence["producer"]
                and header["destination-service-id"] == evidence["destination"]
                and header["idempotency-key"] == stored["idempotency_key"]
                and header["content-digest"] == digest
                and header["content-type"] == headers[0]["content-type"]
                and evidence["signing_method"] in header["signature-input"]
                and "content-digest" in header["signature-input"]
                and "idempotency-key" in header["signature-input"], "Cadra signed delivery changed")
    message = BytesParser(policy=strict).parsebytes(
        b"Content-Type: " + headers[0]["content-type"].encode("ascii") + b"\r\n\r\n" + multipart)
    parts = list(message.iter_parts())
    require(message.get_content_type() == "multipart/form-data" and
            [part.get_param("name", header="content-disposition") for part in parts]
            == ["artifact", "stopped_state_commit_id", "content"], "capture multipart fields changed")
    start, stop = evidence["start"], evidence["stop"]
    ready = evidence["ready"]["payload"]["recording_transition"]
    require(json.loads(parts[0].get_payload(decode=True)) == body["artifact"] == stored["artifact"]
            == ready["capture_metadata"]["artifact"]
            and parts[1].get_payload(decode=True).decode() == body["stopped_state_commit_id"]
            == stored["stopped_state_commit_id"] == stop["commit"]["commit_id"]
            and stop["commit"]["previous_commit_id"] == start["commit"]["commit_id"] == ready["expected_commit_id"]
            and stored["start_event_id"] == start["event"]["event_id"]
            and stop["event"]["payload"]["recording_transition"]["to"] == "stopped"
            and ready["to"] == "ready" and evidence["pending_read"] == 404
            and evidence["revocation"]["event"]["payload"]["grant_id"],
            "upload lacks the accepted capture cut or changed producer Ready")
    require(parts[2].get_payload(decode=True) == content == decoded_bytes(body["content"])
            and len(content) == stored["size_bytes"] == stored["charged_bytes"] == int(receipt["size_bytes"]) > 0
            and stored["blob_ref"] == body["artifact"]["blob_ref"] == receipt["blob_ref"]
            == "ak:blob:" + base64.urlsafe_b64encode(b"\x01" + hashlib.sha256(content).digest()).decode().rstrip("="),
            "stored ciphertext differs from the upload, single charge or receipt")


def presigned_blob_content(evidence):
    content = evidence["content_base64url"]
    require(content == evidence["fetched_base64url"] == evidence["repeated_base64url"],
            "native bearer URL did not return the original stored bytes twice")
    raw = decoded_bytes(content)
    digest = hashlib.sha256(raw)
    upload = evidence["upload"]
    require(len(raw) == upload["size_bytes"] > 0 and
            evidence["content_digest"] == "sha256:" + digest.hexdigest() and
            upload["blob_ref"] == "ak:blob:" + base64.urlsafe_b64encode(b"\x01" + digest.digest()).decode(),
            "presigned blob receipt differs from the uploaded bytes")


def blob_presign(evidence):
    presigned_blob_content(evidence)
    blob=evidence["originals"]["blob"]
    upload=evidence["upload"]
    payload=evidence["authorization_record"]
    target=urlsplit(evidence["issued"]["url"])
    pairs=parse_qsl(target.query, strict_parsing=True)
    query=dict(pairs)
    require(len(pairs)==2 and set(query)=={"presign","purpose"} and query["purpose"]=="download" and
            unquote(target.path)=="/_arkret/self/blobs/"+upload["blob_ref"],"unexpected native presign URL")
    bearer=query["presign"]
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}",bearer), "expected an opaque 256-bit bearer")
    raw=base64.urlsafe_b64decode(bearer+"=")
    require(base64.urlsafe_b64encode(raw).decode().rstrip("=")==bearer and
            base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")==evidence["token_sha256"],
            "bearer and persisted grant disagree")
    require(blob["id"]==upload["blob_ref"]==payload["blob_ref"]==evidence["request"]["blob_ref"] and
            blob["realm_id"]==evidence["realm_id"] and blob["payload"]["scope_ref"]==payload["scope_ref"]==evidence["request"]["scope_ref"]=={"kind":"realm","realm_id":evidence["realm_id"]} and
            blob["payload"]["encryption"] is None and blob["size_bytes"]==upload["size_bytes"]==evidence["head_length"],
            "native presign lacks its exact classified blob and scope original")
    require(payload["access_scope"]=={"method":["GET","HEAD"],"byte_range":None} and payload["purpose"]==evidence["request"]["purpose"]=="download" and
            datetime.fromisoformat(payload["expires_at"])==datetime.fromisoformat(evidence["issued"]["expires_at"]) and evidence["denied_status"]==404,
            "native presign widened access or survived accepted policy tightening")
    require(evidence["allowed"]["event"]["payload"]["settings"]["asset_privacy_policy"]["direct_download_allowed"] is True and
            evidence["tightened"]["event"]["payload"]["settings"]["asset_privacy_policy"]["direct_download_allowed"] is False and
            int(evidence["allowed"]["commit"]["stream_position"])<int(evidence["tightened"]["commit"]["stream_position"]),
            "presign policy changes lack their actual accepted native commits")


def native_issuer_pin(captured):
    resolution = captured["resolution"]
    originals = captured["originals"]
    pins = originals["enrollments"]
    require(len(pins) == 1, "native issuer pin must be an actual unique enrollment")
    pin = pins[0]
    document = resolution["normalized_did_document"]
    history = resolution["method_history_evidence"]
    boundary = history["boundary"]
    endpoints = [entry["endpoint"] for entry in document["services"]
                 if entry["protocol_names"] == ["ArkretService"] and
                 {"name": "service_kind", "value": "station"} in entry["extensions"]]
    require(pin["name"] == originals["configured_name"] and
            pin["canonical_endpoint"] == originals["configured_endpoint"] and
            endpoints == [pin["canonical_endpoint"]] and
            pin["service_id"] == resolution["service_id"] and
            pin["service_kind"] == resolution["service_kind"] == "station" and
            pin["did"] == document["did"] and
            pin["method_history_head"] == boundary["to_method_history_head"] and
            pin["version_id"] == boundary["to_version_id"] and
            pin["source"] == "automatic_verified" and
            history["evidence_kind"] == "webvh_log" and bool(history["log_entries"]),
            "native issuer original pin does not bind the complete actual Station proof")
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(instant(pin["enrolled_at"]) <= instant(pin["last_verified_at"]),
            "native issuer pin predates its original enrollment")
    audits = originals["audits"]
    require(any(row["action"] == "enrolled" and row["enrollment_name"] == pin["name"] and
                row["service_id"] == pin["service_id"] for row in audits) and
            all(row["action"] not in {"replaced", "revoked"} for row in audits),
            "native issuer lacks its original enrollment audit or accepted a revoked/replaced pin")
    return pin


def native_issuer_continuity(evidence):
    pins = {phase: native_issuer_pin(evidence[phase]) for phase in ("before", "after", "restarted")}
    before, after, restarted = (pins[phase] for phase in ("before", "after", "restarted"))
    require(before["service_id"] == after["service_id"] == restarted["service_id"] and
            before["name"] == after["name"] == restarted["name"] and
            before["enrolled_at"] == after["enrolled_at"] == restarted["enrolled_at"] and
            before["canonical_endpoint"] != after["canonical_endpoint"] == restarted["canonical_endpoint"] and
            before["method_history_head"] != after["method_history_head"] == restarted["method_history_head"] and
            before["version_id"] != after["version_id"] == restarted["version_id"] and
            evidence["preflight"]["status"] == "preflight" and evidence["applied"]["status"] == "migrated",
            "native issuer continuity changed its original identity or did not advance/retain its floor")
    old_history = evidence["before"]["resolution"]["method_history_evidence"]["log_entries"]
    new_history = evidence["after"]["resolution"]["method_history_evidence"]["log_entries"]
    require(len(new_history) > len(old_history) and new_history[:len(old_history)] == old_history and
            new_history == evidence["restarted"]["resolution"]["method_history_evidence"]["log_entries"],
            "native issuer continuity omitted original method entries or changed them on restart")
    audits = evidence["after"]["originals"]["audits"]
    require(any(row["action"] == "endpoint_relocated" and row["service_id"] == after["service_id"] for row in audits) and
            audits == evidence["restarted"]["originals"]["audits"],
            "native issuer relocation lacks its original audit or repeated it on restart")


def native_issuer_bindings(observations, origins):
    bindings = observations.get("issuer_bindings", [])
    admitted = {material["station_resolution"]["service_id"]: material["station_resolution"]
                for material in observations["accepted_identity_material"]}
    require(bool(admitted) and len(bindings) == len(admitted),
            "native authority lacks original AA bindings for every admitted Station")
    pins = [native_issuer_pin(binding) for binding in bindings]
    require({pin["service_id"] for pin in pins} == set(admitted),
            "native AA bindings are duplicated or name different Stations")
    for binding, pin in zip(bindings, pins):
        resolution = admitted[pin["service_id"]]
        require(pin["canonical_endpoint"].rstrip("/") in origins and
                resolution["method_history_evidence"]["boundary"]["to_method_history_head"] == pin["method_history_head"] and
                resolution["method_history_evidence"]["boundary"]["to_version_id"] == pin["version_id"] and
                resolution["method_history_evidence"]["log_entries"] == binding["resolution"]["method_history_evidence"]["log_entries"],
                "native AA binding lacks its actual owning process and admitted complete method history")


def mimi_notify(evidence, message, binding, observations=None):
    before = evidence.get("consumer_count_before")
    after = evidence.get("consumer_count_after")
    require(evidence.get("accepted", {}).get("accepted") is True and
            evidence.get("consumer_checkpoint", {}).get("kind") == "checkpoint" and
            isinstance(before, (int, float)) and not isinstance(before, bool) and math.isfinite(before) and before >= 0 and
            isinstance(after, (int, float)) and not isinstance(after, bool) and math.isfinite(after) and after >= before + 1,
            "MIMI notification ACK has no actual authorized consumer")
    originals = evidence.get("canonical_before")
    require(isinstance(originals, list) and bool(originals) and originals == evidence.get("canonical_after"),
            "MIMI notification omitted or changed its canonical originals")
    initial = evidence["consumer_checkpoint"]
    refreshed = evidence.get("refresh_checkpoint", {})
    require(refreshed.get("kind") == "checkpoint" and isinstance(initial.get("cursor"), str) and
            refreshed.get("cursor") == initial["cursor"] and "payload" not in refreshed,
            "MIMI notification has no refresh on the exact authorized subscriber connection")
    request = evidence["request"]
    service = message["directory"]["service_id"]
    require(evidence["binding"] == binding and evidence["realm_id"] == binding["event"]["scope_ref"]["realm_id"] and
            request["origin_provider_id"] == evidence["recipient_account"]["station_id"] == service and
            request["routing"]["mimi_room_uri"] == binding["event"]["payload"]["mimi_room_uri"] and
            request["routing"]["target_provider_ids"] == [service] and
            request["notification"]["fanout_ref"] == message["committed"]["event"]["event_id"] and
            any(row["event"] == message["committed"]["event"] and row["commit"] == message["committed"]["commit"] for row in originals),
            "MIMI notification lacks its exact actual source, room, recipient and mapped message")
    exchanges = [row for row in (observations or {}).get("exchanges", [])
                 if row["operation_id"] == "ak.peer.mimi.strand.command.notify.v1" and row["response_status"] == 200]
    require(len(exchanges) == 1, "MIMI notification has no unique actual signed inbound exchange")
    exchange = exchanges[0]
    headers = exchange["explicit_request_headers"]
    require(exchange["request_body"] == request and exchange["response_body"] == evidence["accepted"] and
            headers.get("source-service-id") == headers.get("destination-service-id") == service and
            headers.get("provider-id") == message["directory"]["mimi"]["provider_id"] and
            headers.get("mimi-room-uri") == request["routing"]["mimi_room_uri"] and
            bool(headers.get("signature")) and bool(headers.get("signature-input")),
            "MIMI notification substituted the signed request, actual source or accepted response")


def holder_erasure_pages(exchanges, application):
    pages = [row for row in exchanges if row["operation_id"] == "ak.gate.account.erasure_request.resource.get.v1"]
    require(pages, "missing holder erasure page")
    peers, receipts, seen = [], [], set()
    previous, header = None, None
    for index, row in enumerate(pages):
        url = urlsplit(row["url"])
        require(unquote(url.path).endswith("/" + application["request_id"]) and
                parse_qsl(url.query, keep_blank_values=True) == ([] if index == 0 else [("cursor", previous)]),
                "erasure cursor chain skipped or repeated a page")
        body = row["response_body"]
        cut = {k: body[k] for k in ("application", "erasure_state", "affected_peer_manifest", "total_receipt_count", "receipts_digest")}
        require(body["application"] == application and (header is None or header == cut),
                "erasure holder read mixed two evidence cuts")
        header = cut
        more = index + 1 < len(pages)
        require(body["has_more"] is more and ("next_cursor" in body) == more and
                (len(pages) == 1 or body["peers"] or body["receipts"]) and not (receipts and body["peers"]) and
                len(json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()) <= 8388608,
                "invalid erasure continuation, order or page size")
        previous = body.get("next_cursor")
        if more:
            require(isinstance(previous, str) and re.fullmatch(r"ak:cursor:[A-Za-z0-9_-]+",previous)
                    and previous not in seen, "invalid or repeated erasure cursor")
            seen.add(previous)
        peers.extend(body["peers"])
        receipts.extend(body["receipts"])
    manifest = header["affected_peer_manifest"]
    ids = [p["service_id"] for p in peers]
    keys = [(r["issuer_id"], r.get("scope", {}).get("storage_boundary", "")) for r in receipts]
    require(manifest["account_id"] == application["account_id"] and ids == sorted(set(ids)) and
            len(peers) == manifest["total_peer_count"] and manifest["peers_digest"] == "sha256:" + canonical_digest(peers) and
            keys == sorted(set(keys)) and len(receipts) == header["total_receipt_count"] and
            header["receipts_digest"] == "sha256:" + canonical_digest(receipts),
            "erasure holder did not receive the complete frozen evidence set")
    return pages[0], {"manifest": manifest, "peers": peers}


def erasure_holder_proof(headers, method, target, token, holder_key, seen):
    require(token and headers.get("authorization") == "DPoP " + token and headers.get("dpop"),
            "erasure request did not present the expected capability and proof")
    protected, payload, signature = headers["dpop"].split(".")
    header, claims = decoded_json(protected), decoded_json(payload)
    jwk = header["jwk"]
    require(header["typ"] == "dpop+jwt" and header["alg"] == "Ed25519" and len(decoded_bytes(signature)) == 64 and
            jwk["kty"] == "OKP" and jwk["crv"] == "Ed25519" and jwk["x"] == holder_key and "d" not in jwk and
            claims["htm"] == method and claims["htu"] == target and
            decoded_bytes(claims["ath"]) == hashlib.sha256(token.encode("ascii")).digest() and
            isinstance(claims["jti"], str) and claims["jti"].strip() and claims["jti"] not in seen,
            "erasure DPoP changed holder, target or capability, or reused an attempt")
    seen.add(claims["jti"])


def delayed_erasure_reads(exchanges, application, issuer, feedback, source, receiver, page_items):
    # Native observations contain only successful operations. The failed cursor
    # probes and the fenced create replay are checked separately.
    prefix = "ak.gate.account.erasure_request."
    sequence = [row for row in exchanges if row["operation_id"].startswith(prefix)]
    require([row["operation_id"].removeprefix(prefix) for row in sequence] == [
        "command.create.v1", "resource.get.v1", "resource.get.v1", "command.recover.v1", "resource.get.v1"
    ], "expected a single recovery between the completed first page and its continuation")
    create, pending, completed, recovery, continuation = sequence
    endpoint = create["url"]
    target = endpoint + "/" + application["request_id"]
    request = recovery["request_body"]
    original = create["response_body"]["read_grant"]["erasure_status_token"]
    renewed = recovery["response_body"]["read_grant"]["erasure_status_token"]
    require(create["method"] == "POST" and create["response_status"] == 202 and
            create["request_body"] == {"request_id": application["request_id"]} and
            recovery["method"] == "POST" and recovery["response_status"] == 200 and
            recovery["url"] == endpoint + "/recover" and
            request["request_id"] == application["request_id"] and request["account_id"] == application["account_id"] and
            request["target_service_id"] == issuer and request["purpose"] == "erasure_request_recover" and
            len(decoded_bytes(request["holder_public_key"])) == 32 and
            recovery["response_body"]["application"] == create["response_body"]["application"] == application and
            renewed != original, "recovered capability did not preserve the holder's exact recorded application")
    seen = set()
    headers = create["explicit_request_headers"]
    erasure_holder_proof(headers, "POST", endpoint, headers["authorization"].removeprefix("DPoP "),
                         request["holder_public_key"], seen)
    require(type(page_items) is int and page_items == 2, "missing actual two-item erasure page policy")
    for row, token, peer_count in ((pending, original, 1), (completed, original, 1), (continuation, renewed, 0)):
        require(row["method"] == "GET" and row["response_status"] == 200 and
                urlsplit(row["url"])._replace(query="") == urlsplit(target) and
                len(row["response_body"]["peers"]) == peer_count and len(row["response_body"]["receipts"]) == 1,
                "holder read changed endpoint or did not exercise the deployed page boundary")
        erasure_holder_proof(row["explicit_request_headers"], "GET", target, token, request["holder_public_key"], seen)
    first, second = [pending], [completed, continuation]
    status, seal = holder_erasure_pages(first, application)
    final, recovered = holder_erasure_pages(second, application)
    require(seal == recovered and status["response_body"]["erasure_state"] == "erasure_pending" and
            final["response_body"]["erasure_state"] == "completed", "delayed feedback changed seal or state")
    def instant(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(feedback["window_ms"] == 100 and instant(create["observed_at"]) <= instant(status["observed_at"]) and
            instant(seal["manifest"]["issued_at"]) + timedelta(milliseconds=feedback["window_ms"])
            <= instant(feedback["read_started_at"]) <= instant(status["observed_at"]) <= instant(final["observed_at"])
            <= instant(recovery["observed_at"]) <= instant(continuation["observed_at"]),
            "missing feedback was not observed after the configured deadline")
    delivered = feedback["delivered"]
    require(delivered["issuer_id"] == receiver != source["issuer_id"] and
            feedback["idempotency_key"] == "ak:outbox:erasure-receipt:" + delivered["receipt_id"] and
            all(delivered[k] == source[k] for k in ("trigger", "subject", "scope", "applicable_storage_boundaries", "outcome")) and
            delivered["outcome"] == "completed" and delivered["proofs"] and
            [r for row in first for r in row["response_body"]["receipts"]] == feedback["before"] == [source] and
            [r for row in second for r in row["response_body"]["receipts"]] == feedback["after"] ==
            sorted([source, delivered], key=lambda r: r["issuer_id"]),
            "holder did not recover the exact delayed receipt and retain the original winner")
    return create, seal


def verify_erasure_login(originals, exchanges, create, accepted):
    """Check only the browser authentication bound to the actual erasure credential."""
    binding = originals["authentication_source"]
    grants = [row["response_body"] for row in exchanges
              if row["operation_id"] == "ak.gate.account.session_grant.command.issue.v1"
              and row["response_body"]["session_grant_id"] == binding["session_grant_id"]]
    require(len(grants) == 1 and grants[0]["account_id"] == accepted["account_id"] and
            create["explicit_request_headers"]["authorization"] == "DPoP " + grants[0]["session_grant"] and
            binding["user_id"] == originals["intent"]["user_id"] and binding["user_session_id"],
            "erasure credential does not match the authenticated issuer session")
    recorded = datetime.fromisoformat(accepted["recorded_at"].replace("Z", "+00:00"))
    require(any(row["user_session_id"] == binding["user_session_id"] and
                0 <= (recorded - datetime.fromisoformat(row["created_at"].replace("Z", "+00:00"))).total_seconds() <= 60
                for row in originals["authentications"]),
            "erasure request lacks its actual newly authenticated issuer session")


def verify_feedback_restart(restart, delivery, terminal, processes):
    before, after = restart["before"], restart["restarted"]
    require(before in processes and after in processes and before["pid"] != after["pid"] and
            all(before[field] and before[field] == after[field] for field in ("origin", "executable", "sha256")),
            "feedback restart must replace the receiver process on the same binary and origin")
    original = restart["completion"]
    package = delivery["delivered"]
    require(original["state"] == "completed" and original["account_id"] == terminal["account_id"] and
            original["triggering_status_record_id"] == terminal["account_status_record_id"] and
            original["account_authority_id"] == terminal["account_authority_id"] and
            original["receiver_id"] == package["issuer_id"] and original["package"] == package and
            restart["idempotency_key"] == delivery["idempotency_key"] == "ak:outbox:erasure-receipt:" + package["receipt_id"],
            "restarted receiver did not send its original signed completion under the original key")
    require(restart["payload_digest"] == "sha256:" + canonical_digest(package) and
            restart["custody_digest"] == restart["recovered_custody_digest"] and
            re.fullmatch(r"sha256:[0-9a-f]{64}", restart["custody_digest"]),
            "feedback restart changed issuer custody or the canonical payload")


def verify_erasure_outcome(evidence):
    """The AA opens the record on holder GET/recover. Preserve its exact sealed bytes here."""
    original = evidence["originals"]
    after = evidence["originals_after_refusal"]
    sealed = original["sealed_outcome"]
    application = evidence["accepted"]
    recorded = datetime.fromisoformat(original["intent"]["recorded_at"].replace("Z", "+00:00"))
    issued = datetime.fromisoformat(application["recorded_at"].replace("Z", "+00:00"))
    require(sealed_credential(sealed) and sealed == after["sealed_outcome"] == evidence["sealed_outcome_before"]
            and original["issuer_id"] == after["issuer_id"] == evidence["receipt_evidence"]["source_id"]
            and recorded == issued and len(original["intents"]) == 1,
            "erasure issuer, recorded instant, protected outcome or intent count changed")


def account_erasure_status(evidence):
    bindings = evidence["issuer_bindings"]
    participants = {evidence["receipt_evidence"]["source_id"], evidence["receipt_evidence"]["receiver_id"]}
    require(len(bindings) == len(participants) == 2 and
            {native_issuer_pin(binding)["service_id"] for binding in bindings} == participants,
            "native erasure lacks its exact two actual issuer bindings")
    native_issuer_continuity(evidence["issuer_continuity"])
    require(native_issuer_pin(evidence["issuer_continuity"]["after"])["service_id"] == evidence["receipt_evidence"]["source_id"],
            "native issuer continuity belongs to another executor")
    require(evidence["erasure_request_max_auth_age"] == 300, "native erasure has no actual configured high-risk freshness policy")
    accepted=evidence["accepted"]
    intent=evidence["originals"]["intent"]
    verify_erasure_outcome(evidence)
    require(accepted["request_id"]==evidence["request"]["request_id"]==intent["request_id"] and
            intent["request_digest"]=="sha256:"+canonical_digest(evidence["request"]) and intent["record_issued_at"] and
            "withdrawal_window_ends_at" not in accepted,"erasure response did not retain its actual atomic intent and original acceptance")
    require([(p["status"], p["type"], p["reason_code"]) for p in evidence["cursor_rejections"]] == [
        (400, "https://arkret.org/problems/invalid_request", "cursor_invalid"),
        (409, "https://arkret.org/problems/stream_resync_required", "cursor_expired"),
        (400, "https://arkret.org/problems/stream_resync_required", "cursor_integrity_invalid"),
    ] and evidence["originals_after_refusal"]["page_handle_count"] == 0,
            "erasure holder cursor rejection changed classification or issued a handle")
    refusal=evidence["post_issuance_replay"]
    exchanges = evidence["observations"]["exchanges"]
    create, seal = delayed_erasure_reads(
        exchanges, accepted, evidence["originals"]["issuer_id"], evidence["delayed_feedback"],
        evidence["receipt_evidence"]["package"], evidence["receipt_evidence"]["receiver_id"],
        evidence["deployment_policy"]["configured_erasure_status_page_items"])
    require(seal == evidence["originals"]["home_seal"] == evidence["receipt_evidence"]["completion"]["after"]["home_seal"] and
            evidence["receipt_evidence"]["receiver_id"] in {peer["service_id"] for peer in seal["peers"]},
            "holder pages do not match both durable seals or omitted the actual receiver")
    require(refusal["status"]==401 and refusal["body"]["type"]=="https://arkret.org/problems/account_state_blocked"
            and refusal["body"]["reason_code"]=="account_erased",
            "issued terminal original did not fence the exact HTTP retry")
    after_refusal=evidence["originals_after_refusal"]
    for field in ("intent","records","intents","bindings"):
        require(after_refusal[field]==evidence["originals"][field],f"terminal retry changed the original {field}")
    require(evidence["deployment_policy"]["configured_erasure_request_max_auth_age"]==300 and
            evidence["deployment_policy"]["config_sha256"].startswith("sha256:"),
            "native erasure policy was not read from the actual deployment configuration")
    verify_erasure_login(evidence["originals"], exchanges, create, accepted)
    records=[row["record"] for row in evidence["originals"]["records"]]
    require(bool(records) and records[-1]["status"]=="erasure_pending" and
            intent["account_status_record_id"]==records[-1]["account_status_record_id"],"erasure acceptance lacks its actual signed pending record")
    for index,record in enumerate(records):
        require(record["account_id"]==evidence["resolve_request"]["account_id"] and record["principal_control_realm_id"]==evidence["original_pcr"] and
                int(record["status_sequence"])==index+1 and record.get("previous_account_status_record_id")==
                (None if index==0 else records[index-1]["account_status_record_id"]),"issuer chain changed its original Account/PCR or predecessor")
    require(evidence["resolved"]["records"]==records and evidence["resolved"]["has_more"] is False and
            "next_status_sequence" not in evidence["resolved"] and len(evidence["replica"])==len(evidence["publications"])==len(records),"resolve returned a partial or invented issuer chain")
    jobs=evidence["originals"]["jobs"]
    for publication,record,replica in zip(evidence["publications"],records,evidence["replica"]):
        require(publication["body"]["record"]==record==replica["record"], "publication and durable records differ")
        if record != records[-1]:
            refusal=publication["refusal"]
            require(refusal["status"]==409 and refusal["type"]=="https://arkret.org/problems/failed_precondition" and
                    refusal["reason_code"]=="account_status_record_stale" and "receipt" not in refusal and "accepted" not in publication,
                    "historical publication retry was not fenced")
        else:
            require(publication["accepted"]==publication["replay"] and
                    publication["accepted"]["status"] in {"accepted","duplicate"} and publication["accepted"]["receipt"]==evidence["receipt_evidence"]["receiver_trigger"]["receipt"],
                    "current publication lacks the original receiver receipt or safe replay")
        require(any(job["payload"]["body"]==publication["body"] and job["payload"]["idempotency_key"]==publication["key"] and
                    job["payload"]["body_digest"]=="sha256:"+canonical_digest(publication["body"]) for job in jobs),
                "native publication was reconstructed rather than retained from the actual durable job")
    require(evidence["delayed_feedback"]["delivered"] == evidence["receipt_evidence"]["single_hop"]["before"]["receiver"]["payload"],
            "holder winner is not the exact feedback sent to the origin")
    native_erasure_receipts(evidence["receipt_evidence"],records[-1],evidence["observations"])
    verify_feedback_restart(evidence["feedback_restart"], evidence["delayed_feedback"], records[-1], evidence["processes"])
    require(evidence["active_gateway"]["gateway"]["process"] in evidence["processes"], "actual Gateway process is absent from the frozen binary evidence")
    native_active_erasure_gateway(evidence["active_gateway"],evidence["observations"],evidence["receipt_evidence"]["package"],records[-1]["account_id"])
    native_active_erasure_gateway_mutations(evidence["active_gateway"],evidence["observations"],evidence["receipt_evidence"]["package"],records[-1]["account_id"])


def erasure_receiver_membership(relationship, account):
    membership = relationship["membership"]
    event, commit = membership["event"], membership["commit"]
    require("event_ref" not in commit and event["event_id"] == commit.get("event_id")
            and event["payload"]["membership"] == "join"
            and event["payload"]["member_actor_id"]["account_id"] == account
            and event["scope_ref"]["realm_id"] == relationship["realm_id"],
            "receipt recipient has no exact cross-Station membership")


def erasure_uploads(uploads):
    for name, expected in (("before", 1), ("after", 0)):
        observed = uploads[name]
        ledger = observed["ledger"]
        require(type(observed["files"]) is int and observed["files"] == expected * 4 and
                all(type(n) is int for n in ledger.values()) and ledger == {
                    "keys": expected * 2, "pending": expected, "completed": expected,
                    "reservations": expected, "receipts": expected, "orphan_metadata": 0,
                }, "private upload staging, reservation or completion erasure differs")


def native_erasure_receipts(evidence, terminal, observations):
    package=evidence["package"]
    receipt=package
    before=evidence["seed"]["before"]
    after=evidence["completion"]["after"]
    account=terminal["account_id"]
    require(terminal["status"]=="erasure_pending" and evidence["source_id"]!=evidence["receiver_id"] and
            receipt["issuer_id"]==evidence["source_id"] and receipt["outcome"]=="completed" and
            receipt["trigger"]=={"kind":"account_status_record","account_status_record_id":terminal["account_status_record_id"]} and
            receipt["subject"]=={"kind":"principal","subject_ref":account["principal_id"]} and
            receipt["applicable_storage_boundaries"]==["account_private_store"] and "supersedes_receipt_id" not in receipt and
            receipt["scope"]=={"storage_boundary":"account_private_store","service_scope":"account_status.erasure_execution"},
            "receipt did not originate from the exact native terminal Account execution")
    require(set(receipt["erased_classes"])=={"account_private_state","push_routes","device_secrets","projection_rows"} and
            len(receipt["erased_classes"])==4 and bool(receipt["proofs"]) and "legal_hold_ref" not in receipt and
            not {"retained_stub","retained_stub_digest","receipt"}.intersection(receipt) and
            all(isinstance(proof, dict) and set(proof)=={"verification_method","signature"} and
                all(isinstance(v,str) and v for v in proof.values()) for proof in receipt["proofs"]),
            "native completed receipt has incomplete classes or malformed proof binding")
    for field in ("data","backups","private_events","routes"):
        require(bool(before[field]),f"native erasure has no real pre-existing {field}")
    erasure_uploads(evidence["seed"]["uploads"])
    require(all(any(row["payload"] == evidence["seed"][field] for row in before["backups"])
                for field in ("backup", "core_backup")),
            "erasure did not start with the actual accepted encrypted backup")
    for field in ("data","backups","private_events","routes","data_changes","global_versions"):
        require(after[field]==[],f"Completed retained private {field}")
    require(after["canonical_pcr"]==before["canonical_pcr"] and bool(after["canonical_pcr"]["events"]) and bool(after["canonical_pcr"]["commits"]),
            "erasure rewrote or omitted its accepted canonical PCR")
    require(len(after["completions"])==1 and after["completions"][0]["package"]==package==evidence["completion"]["package"] and
            after["completions"][0]["account_id"]==account and
            after["completions"][0]["triggering_status_record_id"]==terminal["account_status_record_id"],
            "receipt has no exact atomic native completion original")
    receiver=evidence["receiver_trigger"]
    require(receiver["record"]==terminal and receiver["receipt"]["receiver_id"]==evidence["receiver_id"]
            and receiver["receipt"]["account_status_record_id"]==terminal["account_status_record_id"]
            and receiver["receipt"]["account_id"]==account,
            "receiver did not accept the exact authoritative terminal record before the receipt")
    erasure_receiver_membership(evidence["relationship"], account)
    acknowledgement=evidence["accepted"]
    require(acknowledgement==evidence["replay"] and evidence["fetched"]==package and
            acknowledgement=={"status":"accepted","receipt_id":receipt["receipt_id"]},
            "receipt transport changed its native frozen acknowledgement or package")
    duplicate=evidence["duplicate"]
    require(duplicate=={"status":"duplicate","receipt_id":receipt["receipt_id"]},
            "new-key receipt retry lost its truthful duplicate status or receipt identity")
    invalid=evidence["invalid"]
    rejected=invalid["body"]
    require(invalid["status"]==200 and rejected=={
            "status":"rejected","receipt_id":rejected["receipt_id"],"reason_code":"erasure_receipt_proof_invalid"}
            and rejected["receipt_id"]!=receipt["receipt_id"]
            and invalid["originals_before"]==invalid["originals_after"]==evidence["receiver_originals"]
            and len(invalid["slots"])==1 and invalid["slots"][0]["response_body"]==rejected
            and invalid["slots"][0]["operation"]=="ak.peer.erasure_receipt.command.submit.v1",
            "invalid proof was not isolated in its caller's frozen rejection")
    require([p["reason_code"] for p in evidence["refused_reads"]]==["param_missing","param_invalid","query_invalid"]
            and all(p["status"]==400 for p in evidence["refused_reads"]),
            "receipt GET did not enforce its unique required issuer selector")
    hidden=evidence["hidden"]
    require(hidden["status"]==404 and hidden["type"]=="https://arkret.org/problems/not_found"
            and not {"instance","receipt_id","issuer_id","package"}.intersection(hidden),
            "receipt GET revealed a rejected or unrelated partition")
    originals=evidence["receiver_originals"]
    replies=[row for row in originals if row["operation"]=="ak.peer.erasure_receipt.command.submit.v1"]
    lookup_key=f"erasure-receipt:lookup:{receipt['issuer_id']}:{receipt['receipt_id']}"
    lookups=[row for row in originals if row["idempotency_key"]==lookup_key]
    conflicts=evidence["conflicts"]
    require(len(conflicts)==2 and conflicts[0]["key"]!=conflicts[1]["key"]
            and any(row["response_body"]==acknowledgement and row["idempotency_key"]==conflicts[0]["key"] for row in replies)
            and conflicts[1]["key"]==invalid["slots"][0]["idempotency_key"]
            and all(row["body"]["status"]==409 and row["body"]["type"]=="https://arkret.org/problems/duplicate_conflict"
                    for row in conflicts),
            "changed receipt bytes did not conflict under both original and fresh keys")
    require(len(replies)==2 and {row["response_body"]["status"] for row in replies}=={"accepted","duplicate"} and
            any(row["response_body"]==acknowledgement for row in replies) and any(row["response_body"]==duplicate for row in replies) and
            len(lookups)==1 and lookups[0]["response_body"]["package"]==package and
            lookups[0]["response_body"]["acceptance"]==acknowledgement,
            "native receiver lacks its exact atomic response and lookup custody")
    exchanges = [row for row in observations["exchanges"] if row["operation_id"].startswith("ak.peer.erasure_receipt.")]
    verify_receipt_routes(evidence, exchanges)


def verify_receipt_routes(evidence, exchanges):
    origin, receiver = evidence["source_id"], evidence["receiver_id"]
    flow = evidence["single_hop"]
    routes = flow["before"]
    reply = routes["receiver"]["payload"]
    require(origin != receiver and flow["after"] == routes and set(routes) == {"origin", "receiver"} and
            reply["issuer_id"] == receiver and evidence["package"]["issuer_id"] == origin,
            "feedback replay changed an original route or generated an echo")
    for name, peer, package in (("origin", receiver, evidence["package"]), ("receiver", origin, reply)):
        row = routes[name]
        require(row["id"] and row["peer_id"] == peer and row["payload"] == package and
                row["idempotency_key"] == "ak:outbox:erasure-receipt:" + package["receipt_id"],
                "receipt outbox changed its owner, peer, package or idempotency key")
    key = routes["receiver"]["idempotency_key"]
    ack = {"status": "accepted", "receipt_id": reply["receipt_id"]}
    rows = flow["origin_originals"]
    command = "ak.peer.erasure_receipt.command.submit.v1"
    lookup = "erasure-receipt:lookup:" + receiver + ":" + reply["receipt_id"]
    require(rows == flow["origin_after"] and len(rows) == 2 and all(r["response_status"] == 200 for r in rows) and
            any(r["operation"] == command and r["idempotency_key"] == key and r["response_body"] == ack and
                r["authenticated_actor"] == {"kind": "service", "service_id": receiver} and
                r["request_hash"] == "sha256:" + canonical_digest(reply) for r in rows) and
            any(r["operation"] == "coland://internal/idempotency" and r["idempotency_key"] == lookup and
                r["authenticated_actor"] == {"kind": "service", "service_id": origin} and
                r["response_body"]["package"] == reply and r["response_body"]["acceptance"] == ack for r in rows),
            "origin did not preserve the single authenticated feedback and acknowledgement")
    forwards = [x for x in exchanges if x["explicit_request_headers"]["source-service-id"] == origin]
    replays = [x for x in exchanges if x["explicit_request_headers"]["source-service-id"] == receiver]
    require(len(forwards) == 6 and len(replays) == 2 and len(forwards) + len(replays) == len(exchanges) and
            all(x["response_status"] == 200 and x["explicit_request_headers"]["destination-service-id"] == receiver
                for x in forwards) and
            all(x["operation_id"] == command and x["method"] == "POST" and x["response_status"] == 200 and
                x["explicit_request_headers"]["destination-service-id"] == origin and
                x["explicit_request_headers"]["idempotency-key"] == key and
                x["request_body"] == reply and x["response_body"] == ack for x in replays) and
            replays[0]["decoded_response_bytes_base64url"] == replays[1]["decoded_response_bytes_base64url"] and
            decoded_json(replays[0]["decoded_response_bytes_base64url"]) == ack,
            "receipt transports lack the original direction or byte-identical one-hop feedback replay")


def registered_push_route(registration, registered):
    event = registration["event"]
    payload = event["payload"]
    require("device_id" not in registration and event["kind"] == "ak.device.push_route"
            and registered["accepted_event_id"] == event["event_id"]
            and registered["revision"] == "1" and payload["expected_server_revision"] == "0"
            and "revoked" not in payload and payload.get("device_id")
            and event["actor_id"] == {"kind": "account", "account_id": payload["account_id"]},
            "registration does not match its accepted initial signed device route")
    return payload


def native_active_erasure_gateway(evidence, observations, package, account):
    required={"registered","registration_request","apply","active_acceptance","initial_notify","initial_notify_exchange",
              "provider_before","before","blocked_revoke","unavailable_revoke","revoke_exchanges","revoke_request",
              "revoke_receipt","after","stopped_notify","stopped_notify_exchange","source_station","gateway"}
    require(isinstance(evidence,dict) and required <= evidence.keys(),"active Gateway evidence is incomplete")
    proof={**evidence,"observations":observations}
    source=evidence["source_station"]
    gateway=evidence["gateway"]["gateway_resolution"]
    history=evidence["gateway"]["gateway_history"]
    require(source==account["station_id"]==package["issuer_id"] and
            source!=gateway["service_id"] and gateway["service_kind"]=="push_gateway" and verified_gateway_history(history, gateway) and
            evidence["gateway"]["onboarded_station_resolution"]["service_id"]==source,
            "active Gateway native identity or full Account owner differs")
    before=evidence["before"]
    require(len(before["intents"])==len(before["push_devices"])==len(before["gateway_registrations"])==1 and
            before["completions"]==[],"active Gateway had no unique original installation before erasure")
    installed=before["intents"][0]
    def sealed_handoff(row, request):
        envelope = base64.b64decode("".join(row["canonical_request_base64"].split()), validate=True)
        canonical = json.dumps(request, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        return len(envelope) == 24 + len(canonical) + 16 and canonical not in envelope

    active = evidence["apply"][0]["request"]
    route = registered_push_route(evidence["registration_request"], evidence["registered"])
    require(sealed_handoff(installed, active), "source active handoff envelope differs")
    fields=("push_registration_handle","push_target_id")
    require(active["state"]=="active" and installed["local_account_id"]==account and installed["source_station_id"]==source and
            installed["desired_state"]=="active" and installed["status"]=="receipt_verified" and
            installed["request_digest"]=="sha256:"+canonical_digest(active) and
            installed["receipt"]==evidence["active_acceptance"]["receipt"] and
            all(evidence["registered"][field]==active[field] for field in ("push_registration_handle","push_target_id")) and
            "device_id" not in active and before["push_devices"][0]["device_id"]==route["device_id"] and
            route["account_id"]==account and route["push_gateway_id"]==gateway["service_id"] and
            active["push_key"]==evidence["registration_request"]["push_key"] and
            before["push_devices"][0]["public_handoff"] is True and before["push_devices"][0]["payload"]["account_id"]==account and
            before["gateway_registrations"][0]["state"]=="active" and before["gateway_registrations"][0]["has_route_ciphertext"] is True,
            "active Gateway original tuple/receipt/route was not actually installed")
    push_gateway_actual(proof,"apply","ak.edge.push.registration.command.apply.v1",active,evidence["active_acceptance"])
    push_gateway_receipt(proof,active,evidence["active_acceptance"])
    notify={"push_target_id":active["push_target_id"],"wakeup_kind":"message","devices":[{"push_registration_handle":active["push_registration_handle"]}]}
    accepted={"push_target_id":active["push_target_id"],"outcomes":[{"push_registration_handle":active["push_registration_handle"],"gateway_status":"accepted"}]}
    require(evidence["initial_notify"]==accepted and len(evidence["provider_before"])==1,
            "active Gateway had no actual provider delivery before erasure")
    push_gateway_actual(proof,"initial_notify_exchange","ak.edge.push.command.notify.v1",notify,accepted)
    provider=evidence["provider_before"][0]
    require(provider["method"]=="POST" and provider["uri"] == "/deliver/wakeup" and
            provider["body"]["push_key_hash"] == "pkh_" + hashlib.blake2s(active["push_key"].encode()).hexdigest()[:12] and active["push_key"] not in json.dumps(provider) and
            json.loads(base64.b64decode(provider["raw_body_base64"],validate=True))==provider["body"] and
            provider["body"]["push_target_id"]==active["push_target_id"],"active Gateway provider original differs")
    blocked=evidence["blocked_revoke"]
    witnesses=blocked["pg_blocking_pids"]
    require(bool(witnesses) and all(isinstance(row["holder_pid"],int) and not isinstance(row["holder_pid"],bool) and
            row["holder_pid"]>0 and isinstance(row["blocked_pid"],int) and not isinstance(row["blocked_pid"],bool) and row["blocked_pid"]>0 and row["holder_pid"]!=row["blocked_pid"] and
            row["wait_event_type"]=="Lock" and "floria_push_registration_handoffs" in row["query"].lower() for row in witnesses) and
            blocked["cut"]["completions"]==[],"active Gateway blocking witness or zero-completion causal cut is absent")
    failure=evidence["unavailable_revoke"]
    revoke={field:active[field] for field in fields}|{"state":"revoked"}
    proof["failure_exchange"]=[failure["exchange"]]
    headers=push_gateway_actual(proof,"failure_exchange","ak.edge.push.registration.command.apply.v1",revoke,failure["exchange"]["response"],503)
    require(headers["source-service-id"]==source and failure["exchange"]["response"]["type"]=="https://arkret.org/problems/temporarily_unavailable" and
            failure["exchange"]["response"]["reason_code"]=="service_unavailable" and
            failure["cut"]["completions"]==[] and failure["cut"]["intents"][0]["desired_state"]=="revoked" and
            failure["cut"]["intents"][0]["status"]=="awaiting_receipt" and failure["cut"]["intents"][0]["receipt"] is None and
            failure["cut"]["gateway_registrations"][0]["state"]=="active",
            "active Gateway failed revoke was hidden, acknowledged or completed prematurely")
    after=evidence["after"]
    require(after["push_devices"]==[] and len(after["completions"])==1 and after["completions"][0]["package"]==package and
            after["completions"][0]["account_id"]==account and bool(after["intents"]) and
            all(row["desired_state"]=="revoked" and row["status"]=="receipt_verified" and row["local_account_id"]==account for row in after["intents"]),
            "active Gateway Completed lacks the exact signed completion or verified source revocation")
    retained=next((row for row in after["intents"] if row["push_registration_handle"]==active["push_registration_handle"]),None)
    require(retained is not None and evidence["revoke_request"]==revoke and
            sealed_handoff(retained, revoke) and
            retained["request_digest"]=="sha256:"+canonical_digest(revoke) and
            retained["receipt"]==evidence["revoke_receipt"]["receipt"] and retained["destination_gateway_id"]==gateway["service_id"],
            "active Gateway original successful revoke bytes or receipt changed")
    successful=[row for row in evidence["revoke_exchanges"] if row["status"]==200 and row["request"]==revoke and row["response"]==evidence["revoke_receipt"]]
    require(bool(successful),"active Gateway has no actual successful worker revoke exchange")
    proof["verified_revoke_exchange"]=[successful[0]]
    push_gateway_actual(proof,"verified_revoke_exchange","ak.edge.push.registration.command.apply.v1",revoke,evidence["revoke_receipt"])
    push_gateway_receipt(proof,revoke,evidence["revoke_receipt"])
    rows=after["gateway_registrations"]
    require(len(rows)==1 and rows[0]["state"]=="revoked" and rows[0]["has_route_ciphertext"] is False and
            json.loads(rows[0]["revocation_receipt_json"])==evidence["revoke_receipt"]["receipt"],
            "active Gateway retained a route or another stored receipt after Completed")
    rejected={"push_target_id":active["push_target_id"],"outcomes":[{"push_registration_handle":active["push_registration_handle"],"gateway_status":"rejected","reason_code":"push_target_unknown"}]}
    require(evidence["stopped_notify"]==rejected and evidence["gateway"]["provider"]["provider_received"]==evidence["provider_before"],
            "active Gateway old target still dispatched after Completed")
    push_gateway_actual(proof,"stopped_notify_exchange","ak.edge.push.command.notify.v1",notify,rejected)


def native_active_erasure_gateway_mutations(evidence, observations, package, account):
    # Start only from the real validated native artifact. These counterexamples
    # certify rejecting predicates; they mint no native authority or coverage.
    import copy
    mutations=[
        ("missing installation",lambda value:value.pop("before")),
        ("missing actual lock witness",lambda value:value["blocked_revoke"].__setitem__("pg_blocking_pids",[])),
        ("premature blocked completion",lambda value:value["blocked_revoke"]["cut"].__setitem__("completions",copy.deepcopy(value["after"]["completions"]))),
        ("premature failed completion",lambda value:value["unavailable_revoke"]["cut"].__setitem__("completions",copy.deepcopy(value["after"]["completions"]))),
        ("failure forged as authority denial",lambda value:value["unavailable_revoke"]["exchange"]["response"].__setitem__("type","https://arkret.org/problems/capability_denied")),
        ("missing verified original",lambda value:value["after"]["intents"][0].__setitem__("status","awaiting_receipt")),
        ("wrong revoke tuple",lambda value:value["revoke_request"].__setitem__("push_registration_handle",value["revoke_request"]["push_registration_handle"][:-1]+("1" if value["revoke_request"]["push_registration_handle"][-1]=="0" else "0"))),
        ("missing real worker exchange",lambda value:value.__setitem__("revoke_exchanges",[])),
        ("invalid revoke proof",lambda value:value["revoke_receipt"]["receipt"]["proof"].__setitem__("signature","")),
        ("retained route ciphertext",lambda value:value["after"]["gateway_registrations"][0].__setitem__("has_route_ciphertext",True)),
        ("old target still dispatches",lambda value:value["gateway"]["provider"]["provider_received"].append(copy.deepcopy(value["provider_before"][0]))),
    ]
    for name,mutate in mutations:
        changed=copy.deepcopy(evidence)
        mutate(changed)
        try:
            native_active_erasure_gateway(changed,observations,package,account)
        except ValueError:
            continue
        raise ValueError("active Gateway negative mutation unexpectedly passed: "+name)


def mimi_claim(evidence):
    request=evidence["request"]
    accepted=evidence["accepted"]
    require(accepted==evidence["replay"] and
            accepted["state"]=="claimed" and accepted["claim_request_token"]==request["claim_request_token"],
            "MIMI did not preserve its actual local accepted original")
    outcome=accepted["claim_outcome"]
    ledger=evidence["originals"]["ledger"]
    material=evidence["material"]
    package=evidence["originals"]["package"]
    require(ledger["outcome"]==outcome and ledger["state"]=="claimed" and ledger["key_package_use"]=="single_use" and
            ledger["request_digest"]=="sha256:"+canonical_digest(request) and len(outcome["claims"])==1,
            "MIMI lacks its exact real single-use claim CAS and digest")
    claim=outcome["claims"][0]
    receipt, attestation = outcome["claim_receipt"], claim["claim_attestation"]
    require("claim_request_token" not in outcome and
            all(source["claim_request_token"] == request["claim_request_token"] and
                source["request_digest"] == ledger["request_digest"]
                for source in (ledger, receipt, attestation)),
            "MIMI claim token or digest differs from its signed originals")
    require(claim["keypackage_ref"]==material["keypackage_ref"]==package["keypackage_ref"]==request["target_keypackage_ref"] and
            claim["keypackage"]==material["keypackage"] and "mimi.content.v1" in claim["capabilities"] and
            package["claimed_by_mls_group_id"]==request["mls_group_id"],
            "MIMI returned substituted bytes, capabilities, endpoint or group binding")




def account_logout(evidence, session):
    require(evidence["accepted"] == {"revoked": True} and evidence["replay"] == {"revoked": False},
            "logout did not complete its actual native invocation and terminal retry")
    require(evidence["principal_authority_before"] == evidence["principal_authority_after"] and
            bool(evidence["principal_authority_before"]["devices"]),
            "logout changed accepted principal authority or has no actual Device")
    rows = evidence["issuer_originals"]
    require(len(rows) == 2 and rows[1]["grant"]["lifecycle_state"] == "revoked" and
            bool(rows[1]["grant"]["revoked_at"]) and all(row["browser_session"]["finished_at"] for row in rows),
            "logout acknowledgement preceded real issuer and browser-session termination")
    for phase, row in zip(("issued", "refreshed"), rows):
        require(row["canonical_outcome_base64url"] == session["authority_originals"][phase]["canonical_outcome_base64url"] and
                row["credential_digest"] == session[phase + "_verification"]["credential_digest"],
                "logout rewrote an immutable issued original")
    metadata = session["refreshed_verification"]["metadata"]
    journal = evidence["journal"]
    original = session["authority_originals"]["refreshed"]["grant"]
    require(rows[1]["grant"]["issuer_id"] == original["issuer_id"] == metadata["issuer_id"] and
            rows[1]["grant"]["grant_id"] == original["grant_id"] and
            rows[1]["grant"]["session_grant"] == original["session_grant"] and
            rows[1]["grant"]["credential_digest"] == original["credential_digest"] and
            journal["account_id"] == metadata["account_id"] and
            journal["device_id"] == metadata["device_binding"]["device_id"] and
            journal["cnf_jkt"] == metadata["cnf_jkt"] and
            journal["auth_side_confirmed"] is True and bool(journal["completed_at"]),
            "logout lacks the exact native holder journal's durable completion")


def actor_private(evidence):
    event = evidence["request"]
    original = evidence["original"]
    registration = evidence["registration"]
    route = registered_push_route(registration, evidence["registered"])
    active = registration["event"]
    require(active["actor_id"] == event["actor_id"] and active["event_id"] != event["event_id"] and
            event["payload"]["expected_server_revision"] == "1" and
            evidence["device_authorization"]["event"]["payload"]["device_id"] == route["device_id"] and
            all(route[key] == event["payload"][key] for key in ("device_id", "account_id", "push_route")) and
            evidence["unregistration"]["push_registration_handle"] == evidence["registered"]["push_registration_handle"] and
            evidence["unregistration"]["event"] == event,
            "private tombstone was not the next signed transition on the registered device route")
    require(evidence["response"] == evidence["replay"] == original["event_original"]["outcome"] and
            original == evidence["after"] and original["event_original"]["envelope"] == event,
            "actor-private response has no unchanged actual accepted original")
    require(event["kind"] == "ak.device.push_route" and event["payload"]["revoked"] is True and
            original["route"]["route_value"] == event["payload"] and original["route"]["revoked"] is True and
            original["route"]["accepted_event_id"] == event["event_id"] == evidence["response"]["accepted_event_id"] and
            original["route"]["revision"] == 2 and evidence["response"]["revision"] == "2" and
            original["shared_events"] == original["stream_commits"] == 0,
            "private tombstone has no real CAS or leaked into shared history")
    require(evidence["device_authorization"]["event"]["actor_id"] == event["actor_id"],
            "private write used another accepted Account's Device")


def mimi_message(evidence):
    request = evidence["request"]
    event = evidence["committed"]["event"]
    require(evidence["same_transaction"] is True and evidence["refused_effects"] == [0, 0, 0] and
            [case["field"] for case in evidence["refusals"]] ==
            ["sender", "endpoint", "authorization", "created_at", "room", "ciphertext"] and
            all(400 <= case["http_status"] < 500 for case in evidence["refusals"]),
            "MIMI did not reject substitutions before writes or persist the receipt in its accepting transaction")
    changed = evidence["changed_replay"]
    require(changed["request"] == {"event_submission": request["event_submission"]} and
            changed["problem"]["type"]=="https://arkret.org/problems/schema_violation",
            "encrypted MIMI replay without the MLS group was not rejected")
    binding = evidence["binding"]["event"]["payload"]
    receipt = evidence["mapping_receipt"]
    envelope = event["payload"]["encrypted_content"]
    state = evidence["mls_state"]["event"]
    require(bool(evidence["plaintext_base64url"]) and bool(evidence["sender_public_key"]) and
            event == request["event_submission"]["event"] and bool(event["producer_proof"]["signature"]) and
            request["mls_group_id"] == binding["mls_group_id"] and "content" not in event["payload"] and
            envelope["encryption_context"]["group_state_event_id"] == state["event_id"] and
            bool(envelope["ciphertext"]),
            "MIMI lost the participant-signed original or substituted its encrypted slot")
    require(receipt == evidence["response"]["content_mapping_receipt"] and
            receipt["mimi_room_uri"] == binding["mimi_room_uri"],
            "MIMI receipt differs from the persisted room mapping")
    mimi_mapping_receipt(request, evidence["response"], event)


def mimi_mapping_receipt(request, response, event):
    receipt = response["content_mapping_receipt"]
    transcript = {key: value for key, value in receipt.items() if key != "proof"}
    transcript["context"] = "ak.mimi_content_mapping_receipt_proof.v1"
    signing_bytes = (transcript["context"] + "\n" + json.dumps(
        transcript, ensure_ascii=False, sort_keys=True, separators=(",", ":"))).encode()
    require("context" not in receipt and receipt["receipt_kind"] == "content_mapping_receipt" and
            response["delivery"]["status"] in {"accepted", "partial"} and
            receipt["mapped_event_id"] == event["event_id"] and "event_id" not in response and
            receipt["original_envelope_digest"] == "sha256:" + canonical_digest(request) and
            receipt["proof"]["payload_digest"] == "sha256:" + hashlib.sha256(signing_bytes).hexdigest() and
            bool(receipt["proof"].get("signature")) and "jws" not in receipt["proof"],
            "MIMI receipt did not bind its admitted original and room")


def watch_current(evidence):
    request = evidence["request"]
    watch, clear = evidence["watch"], evidence["clear"]
    current, cleared = evidence["current"], evidence["cleared"]
    actor = request["selector"]["watcher_actor_id"]
    require(watch["event"]["actor_id"] == clear["event"]["actor_id"] == actor and
            "watcher_actor_id" not in watch["event"]["payload"] and
            "watcher_actor_id" not in clear["event"]["payload"] and
            watch["event"]["payload"]["strand_id"] == clear["event"]["payload"]["strand_id"] == request["selector"]["strand_id"],
            "own Watch source differs from its exact Actor and Strand")
    for response, source in ((current, watch), (cleared, clear)):
        state = response["current_state"]
        require(response["status"] == "present" and state["selector"]==request["selector"] and response["effective_stream_head"]["stream_ref"]==request["stream_ref"] and
                state["revision"] == {"commit_id": source["commit"]["commit_id"], "stream_position": source["commit"]["stream_position"]} and
                source["commit"]["event_id"] == source["event"]["event_id"],
                "own Watch read lost its actual accepted revision")
    require(current["current_state"]["value"] == {"level": "all"} and
            cleared["current_state"]["value"] is None and
            int(clear["commit"]["stream_position"]) > int(watch["commit"]["stream_position"]),
            "own Watch clear became absence or retained the previous value")


def media_token(evidence):
    relay = evidence["relay"]
    peer = evidence["peer_response"]
    request = evidence["request"]
    require(relay["request"]["join_context"]["nonce"] != request["join_context"]["nonce"] and
            all(relay["request"][key] == request[key] == peer[key] for key in ("call_id", "actor_id", "focus_handle", "endpoint")) and
            peer["backend_token"]["payload"]["participant_id"] == peer["participant_id"] and
            bool(peer["backend_token"]["signature"]), "media relay lost its independent native issuer binding")
    response = evidence["response"]
    token = response["backend_token"]
    require(response["backend_kind"] == "arkret_native" and bool(token["signature"]) and
            token["payload"]["participant_id"] == response["participant_id"] and
            token["payload"]["call_id"] == request["call_id"] == response["call_id"] and
            token["payload"]["focus_handle"] == request["focus_handle"] == response["focus_handle"] and
            token["payload"]["expires_at"] == response["expires_at"] == response["participant_binding"]["expires_at"],
            "media acknowledgement lacks its actual signed native ticket and participant binding")
    require(evidence["nonce_original"]["subject_actor_id"] == request["actor_id"] == response["actor_id"] and
            evidence["nonce_original"]["subject_endpoint"] == request["endpoint"] == response["endpoint"] and
            evidence["nonce_original"]["nonce"] == request["join_context"]["nonce"] and
            evidence["focus"]["event"]["payload"]["call_id"] == request["call_id"],
            "media ticket lacks actual current Call authority or native consumption of holder intent")


def peer_invite(evidence):
    request = evidence["request"]
    event = evidence["source"]["event"]
    entries = evidence["quarantine_original"]["content"]["quarantine_entries"]
    require(all(evidence[key]["status"] == "deferred" and
                "disclosed_outcome" not in evidence[key] for key in ("accepted", "replay")) and
            evidence["quarantine_original"] == evidence["quarantine_after"] and
            request["invite_event"] == event and request["invite_commit"] == evidence["source"]["commit"] and
            any(row["invite_event_id"] == event["event_id"] and row["source_peer_actor_id"] == event["actor_id"] and
                row["account_id"] == request["invite_address"]["account_id"] for row in entries),
            "opaque peer acknowledgement has no actual admitted invitation and holder quarantine effect")
    require(evidence["before_originals"]["quota"] == [] and
            len(evidence["originals"]["quota"]) == 1 and
            evidence["originals"] == evidence["after_originals"],
            "peer Invite replay changed its accepted private original or charged quota twice")
    cell = evidence["quarantine_original"]
    require(any(row["account_data_key"] == "ak.account.holder_quarantine" and
                row["payload"] == cell["content"] and str(row["revision"]) == cell["revision"]
                for row in evidence["originals"]["cells"]),
            "holder quarantine response differs from its actual stored revision")
    attempts = evidence["attempts"]
    require(len(attempts) == 2 and [row["response"] for row in attempts] ==
            [evidence["accepted"], evidence["replay"]], "Invite attempt windows do not bind both actual replies")
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    for attempt in attempts:
        start, end = instant(attempt["started_at"]), instant(attempt["completed_at"])
        received = attempt["response"].get("received_at")
        require(start <= end and (received is None or start <= instant(received) <= end),
                "opaque Invite reply exposed a stored admission timestamp instead of its receive attempt")


def peer_events(evidence, observations):
    request = evidence["request"]
    response = evidence["response"]
    accepted = evidence["accepted"]
    original = evidence["origin_original"]
    resolution = request.get("producer_service_resolution")
    require(isinstance(resolution, dict) and resolution.get("service_id") == evidence["origin_service_id"] and
            resolution.get("service_kind") == "station" and bool(resolution.get("method_history_evidence")) and
            bool(resolution.get("normalized_did_document")),
            "peer Events lacks the authenticated producing Station resolution")
    require(evidence["origin_service_id"] != evidence["target_service_id"] and
            request.get("submission_kind") == "authority_forward" and set(response) == {"response_body"} and
            bool(request.get("session_anchor_at")) and "service_resolutions" not in request and
            request["event_submission"] == original["original_submission_json"] and
            evidence["device_evidence_original"] in original["device_evidence_originals"] and
            request == original["peer_request_json"] and
            evidence["device_evidence_original"]["station_id"] == evidence["origin_service_id"] and
            evidence["device_evidence_original"]["evidence_json"] == {
                "evidence": request["producer_device_evidence"],
                "producer_service_resolution": request["producer_service_resolution"],
            } and
            [evidence["device_evidence_original"]["endpoint"]] == request["endpoint_auth_bundles"] and
            request["event_submission"]["event"] == accepted["event"] and
            original["terminal_outcome_json"]["commit"] == response["response_body"]["commit"] == accepted["commit"] and
            response["response_body"]["status"] in {"committed", "duplicate"} and response == evidence["replay"],
            "peer Events did not recover an actual frozen native-origin forward and accepted Commit")
    require(evidence["before"] == evidence["after"] and
            evidence["before"]["event"]["state"] == "committed" and
            evidence["before"]["event"]["envelope"] == accepted["event"] and
            evidence["before"]["commit"]["commit_json"] == accepted["commit"] and
            all(original[key] == evidence["origin_after"][key] for key in
                ("original_submission_json", "peer_request_json", "device_evidence_originals", "terminal_outcome_json")),
            "peer Events has no unique durable original or changed canonical history on exact replay")
    ev = request["producer_device_evidence"]
    attestation = ev["endpoint_liveness_attestation"]
    auth = ev["event_authorization"]
    bundle = next((b["bundle"] for b in request.get("endpoint_auth_bundles", [])
                   if b.get("endpoint_bundle_ref") == attestation["endpoint_bundle_ref"]), None)
    # This ordinary Account forward binds the session anchor and the endpoint dictionary.
    unsigned = {key: value for key, value in request.items()
                if key not in {"producer_device_evidence", "producer_service_resolution"}}
    require(bundle is not None and
            bundle["account_id"]["station_id"] == evidence["origin_service_id"] and
            accepted["event"]["actor_id"] == {"kind": "account", "account_id": bundle["account_id"]} and
            auth["event_id"] == accepted["event"]["event_id"] and
            auth["destination_service_id"] == evidence["target_service_id"] and
            auth["forward_body_digest"] == "sha256:" + canonical_digest(unsigned) and
            bool(attestation.get("signature")) and
            bool(accepted["commit"]["producer_signer_fact_digest"]),
            "peer Events lacks the native-origin Device source bound to its exact body/destination and Commit")
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(all(instant(attestation["attested_at"]) <= instant(evidence[field]) < instant(attestation["expires_at"])
                for field in ("received_at", "replay_received_at")), "peer Events used expired origin evidence")
    exchanges = [row for row in observations["exchanges"] if row["operation_id"] == "ak.peer.events.command.submit.v1"]
    require(len(exchanges) >= 2 and all(row["request_body"] == request and row["response_body"] == response and
                row["explicit_request_headers"]["source-service-id"] == evidence["origin_service_id"] and
                row["explicit_request_headers"]["destination-service-id"] == evidence["target_service_id"] for row in exchanges),
            "peer Events lacks actual two-authority recovery and replay HTTP originals")


def peer_watch(evidence, observations):
    watch_current(evidence)
    request = evidence["request"]
    source = request["selector"]["watcher_actor_id"]["account_id"]["station_id"]
    exchanges = [row for row in observations["exchanges"]
                 if row["operation_id"] == "ak.peer.current_state.read.exact.v1" and row["request_body"]["selector"]["kind"]=="strand_watch"]
    require(bool(exchanges) and all(
        row["explicit_request_headers"]["source-service-id"] == source and
        row["explicit_request_headers"]["destination-service-id"] != source and
        row["request_body"]["realm_id"] == request["stream_ref"]["realm_id"] and
        row["request_body"]["selector"] == request["selector"] and
        row["request_body"]["requester_account_id"] == request["selector"]["watcher_actor_id"]["account_id"]
        for row in exchanges), "own Watch read has no actual original-Account-Station peer exchange")


def peer_contacts(evidence):
    request, response = evidence["request"], evidence["response"]
    receipt = response.get("control_receipt", {})
    material_digest = receipt.get("control_material_digest")
    require(request["kind"] == "current_refresh" and response.get("operation_kind") == "current_refresh" and
            response["status"] == "accepted" and receipt.get("outcome") == response["status"] and
            isinstance(material_digest, str) and material_digest.startswith("sha256:") and len(material_digest) == 71 and
            response == evidence["replay"],
            "peer Contact acknowledgement is not nonempty accepted current recovery")
    material = response["material"]
    proof = material["current_proof"]
    before = evidence["before"]["current_state"]
    after = evidence["after"]["current_state"]
    direction = [row for row in before["directions"] if row["head_operation"] == material["head_operation"]]
    require(len(direction) == 1 and bool(direction[0]["scope_instances"]) and bool(direction[0]["scope_grants"]) and
            proof["scope_instances"] == direction[0]["scope_instances"] and
            material["scope_grants"] == direction[0]["scope_grants"] and
            material["initial_identity"] == before["initial_identity"] == after["initial_identity"] ==
                evidence["source_original"]["current_state"]["initial_identity"] and
            material["round_events"] == before["round_events"] == after["round_events"] and
            evidence["after"] == evidence["after_replay"],
            "peer Contact lacks actual accepted directional scope/round originals or changed them on replay")
    require(evidence["accepted_source"]["state"] == evidence["accepted_target"]["state"] == "accepted" and
            evidence["source_actor"] != evidence["target_actor"] and
            evidence["source_actor"]["account_id"]["station_id"] != evidence["target_actor"]["account_id"]["station_id"] and
            request["requester"]["account_id"] == evidence["source_actor"]["account_id"] and
            request["contact_address"]["recipient"] == proof["holder"] and
            proof["peer"] == request["requester"] and proof["revision"] >= request["known_revision"] and
            bool(request["grant_event_ids"]) and bool(material["historical_intervals"]),
            "peer Contact used a loopback, absent acceptance, wrong direction or empty authority intervals")
    control = evidence["control"]
    key = evidence["wire_key"]
    source = evidence["source_actor"]["account_id"]["station_id"]
    destination = evidence["target_actor"]["account_id"]["station_id"]
    require(isinstance(key, str) and key and "idempotency_key" not in request and
            evidence["conflict_status"] == 409 and evidence["conflict_code"] == "duplicate_conflict",
            "peer Contact changed retries must conflict under the signed header")
    stored_key = json.dumps([evidence["source_actor"], key], ensure_ascii=False,
                            sort_keys=True, separators=(",", ":"))
    require(control == evidence["control_replay"] and control["operation"] == "ak.peer.contact.command.submit.v1" and
            control["authenticated_actor"] == {"kind": "service", "service_id": source} and
            control["idempotency_key"] == stored_key and
            control["request_hash"] == response["control_receipt"]["request_digest"] == "sha256:" + canonical_digest(request) and
            control["response_status"] == 200 and control["response_body"] == response,
            "peer Contact control has no exact immutable native transaction result")
    exchanges = [row for row in evidence["observations"]["exchanges"]
                 if row["operation_id"] == "ak.peer.contact.command.submit.v1"]
    require(len(exchanges) >= 2 and len(evidence["observations"]["accepted_identity_material"]) == 2 and
            all(row["request_body"] == request and row["response_body"] == response and
                row["response_status"] == 200 and
                row["explicit_request_headers"]["idempotency-key"] == key and
                row["explicit_request_headers"]["source-service-id"] == source and
                row["explicit_request_headers"]["destination-service-id"] == destination
                for row in exchanges), "peer Contact is not the actual two-authority recovery and replay")


def mls_roster_claim(evidence, parent):
    claim = evidence.get("frozen_claim")
    page = evidence.get("page", {})
    records = page.get("records", [])
    require(isinstance(claim, dict) and len(records) == 2 and records[1].get("claim_attestation") == claim,
            "MLS roster has no original recipient claim frozen in the accepted Add")
    welcome = evidence["welcome"]
    event = evidence["committed"]["event"]
    require(claim == parent["issued"]["claims"][0]["claim_attestation"] and
            claim["issuer_station_id"] == parent["destination_description"]["service_id"] and
            claim["claim_id"] == welcome["keypackage_claim_id"] and
            records[1]["commit_event_id"] == welcome["commit_event_id"] == event["event_id"] and
            evidence["recipient_welcome"] == [welcome] and evidence["restored_epoch"] == 1 and
            evidence["submission"]["commit_event"] == event and evidence["submission"]["welcomes"] == [welcome] and
            re.fullmatch(r"sha256:[a-f0-9]{64}", evidence["durable_state_digest"]),
            "MLS roster differs from the accepted Commit, claim or restored Welcome")
    exchanges = [row for row in parent["observations"]["exchanges"]
                 if row["operation_id"] == "ak.peer.mls.roster_authority.read.resolve.v1" and row["response_status"] == 200]
    require(any(row["request_body"] == evidence["request"] and row["response_body"] == page and
                row["explicit_request_headers"].get("source-service-id") == claim["issuer_station_id"] and
                row["explicit_request_headers"].get("destination-service-id") == parent["source_description"]["service_id"]
                for row in exchanges), "MLS roster lacks the authenticated member-authorized read")


def peer_keypackage_claims(evidence):
    request = evidence["request"]
    binding = request["service_binding"]
    require(binding["source_id"] != binding["destination_id"] and
            binding["source_id"] == evidence["source_description"]["service_id"] and
            binding["destination_id"] == evidence["destination_description"]["service_id"],
            "peer claim substituted a loopback or unadmitted Station identity")
    require(evidence["recovered"] == evidence["queried"] and evidence["recovered"]["state"] == "claimed" and
            evidence["recovered"]["claim_outcome"] == evidence["issued"] == evidence["originals"]["ledger"]["outcome"] and
            evidence["originals"]["ledger"]["state"] == "claimed" and
            evidence["originals"]["ledger"]["request_digest"] == evidence["query"]["request_digest"] == "sha256:"+canonical_digest(request),
            "cross-Station recovery lacks the destination's actual immutable claim CAS")
    source = evidence.get("source_original", {})
    require(source.get("state") == "claimed" and source.get("outcome") == evidence["issued"] and
            source.get("request_digest") == evidence["query"]["request_digest"] and
            any(row["operation_id"] == "ak.self.keys.keypackages.command.claim.v1" and
                row["response_status"] == 200 and row["response_body"] == evidence["issued"]
                for row in evidence["observations"]["exchanges"]),
            "queued relay or direct peer replay cannot replace the source's completed native claim")
    require(len(evidence["issued"]["claims"]) == 1 and
            evidence["issued"]["claims"][0]["keypackage"] == evidence["material"]["keypackage"] and
            evidence["issued"]["claims"][0]["keypackage_ref"] == evidence["material"]["keypackage_ref"] == evidence["originals"]["package"]["keypackage_ref"] and
            evidence["membership"]["event"]["kind"] == "ak.member.state" and
            len(evidence["observations"]["accepted_identity_material"]) == 2,
            "peer claim lacks real admitted participants, target bytes or independent authority closures")
    peer_events(evidence["peer_event"], evidence["observations"])
    peer_watch(evidence["peer_watch"], evidence["observations"])
    remote = evidence["remote_mimi"]
    missing, unbound = remote["attempts"]
    require(remote["source"] != remote["destination"] and remote["effects"] == [0, 0, 0] and
            missing["request"]["event_submission"]["event"] == remote["event"] and
            "producer_device_evidence" not in missing["request"] and
            missing["response"]["type"].endswith("/schema_violation") and
            unbound["response"]["type"].endswith("/signature_invalid") and
            unbound["request"]["producer_device_evidence"] != remote["request"]["producer_device_evidence"] and
            missing["request"] == {k:v for k,v in remote["request"].items() if k != "producer_device_evidence"} and
            remote["request"]["producer_service_resolution"]["service_id"] == remote["source"] and
            remote["request"]["producer_device_evidence"]["event_authorization"]["forward_body_digest"] ==
            "sha256:" + canonical_digest(missing["request"]) and
            unbound["request"]["producer_device_evidence"] and
            missing["request"] == {k:v for k,v in unbound["request"].items() if k != "producer_device_evidence"},
            "cross-Station MIMI accepted absent or peer-only Device evidence")
    mimi_mapping_receipt(remote["request"], remote["response"], remote["event"])
    mls_roster_claim(evidence["mls_add"], evidence)


def account_device_revoke(evidence):
    submission = evidence["request"]
    event = submission["event"]
    proof = submission["device_revoke_approval"]
    accepted = evidence["revoke"]
    require(accepted["event"] == event and accepted["commit"]["event_id"] == event["event_id"] ==
            proof["revoke_event_id"] and event["kind"] == "ak.device.revoke" and
            proof["authorizing_device_id"] == event["payload"]["revoked_by"] and
            event["payload"]["device_id"] == evidence["target_device_id"] and
            evidence["target_denial"] in {"device_revoked", "device_generation_fenced"},
            "device revoke is not linked to its approval, committed original and target refusal")
    exchanges = evidence["observations"]["exchanges"]
    require(any(row["operation_id"] == "ak.gate.account.device_revoke_approval.command.issue.v1"
                and row["response_status"] == 200 and row["response_body"] == proof
                for row in exchanges), "actual AA approval is missing")


def applet_installations(evidence):
    """Bind real owning-process exchanges to immutable installation effects.

    Crypto/native-method verification is performed by the source-fenced Rust
    driver using the canonical SDK. This independent proof checks every linked
    original, observed operation and replay/effect invariant, not a verified flag.
    """
    install = evidence["installed"]
    request = evidence["install_request"]
    basis = request["authoring_request_basis"]
    applet, service = install["applet_id"], install["service_id"]
    realm, actor = evidence["realm_id"], evidence["actor_id"]
    scope = {"kind": "realm", "realm_id": realm}
    package = evidence["package"]
    resolution = evidence["service_resolution"]
    require(package == request["applet_package"] and package["applet_id"] == applet and
            package["service_id"] == service and basis["effective_scope"] == scope and
            basis["install_actor_id"] == actor and basis["target_station_id"] == evidence["station_id"] and
            service != evidence["station_id"] and resolution["service_id"] == service and
            resolution["service_kind"] == "applet_service" and bool(resolution["method_history_evidence"]),
            "Applet installation has no independent actual Service/method/Account source")
    registration, grant, revoke = (evidence[name] for name in ("registration", "grant", "revoke"))
    require(registration["event"] == basis["registration_event"] and
            [grant["event"]] == basis["capability_grant_events"] and
            registration["event"]["kind"] == "ak.applet.registration" and
            grant["event"]["kind"] == "ak.capability.grant" and
            revoke["event"]["kind"] == "ak.capability.revoke" and
            install["registration_event_id"] == registration["event"]["event_id"] and
            install["registration_epoch"] == package["registration_epoch"] and install["effective_status"] == "installed" and "rejections" not in install,
            "Applet installation changed its exact producer originals")
    body = grant["event"]["payload"]["grant"]
    require(len(install["capability_grant_ids"]) == 1 and body["issuer_actor_id"] == actor and
            body["subject"] == {"kind":"service","service_id":service} and
            body["actions"] == package["requested_scopes"] and body["resources"] == [scope] and
            basis["applet_id"] == applet and basis["service_id"] == service and
            basis["package_digest"] == package["package_digest"],
            "Applet accepted Grant differs from the actual Service/package/effect source")
    bindings = [x for x in body["constraints"] if x.get("constraint_kind") == "authority_control" and
                x.get("constraint_subkind") == "applet_authority"]
    require(len(bindings) == 1 and bindings[0]["applet_id"] == applet and
            bindings[0]["executed_by"] == {"kind":"service","service_id":service} and
            bindings[0]["registration_epoch"] == package["registration_epoch"],
            "Applet accepted Grant lost its original Applet authority binding")
    snapshots = evidence["snapshots"]
    before, installed, revoked = (snapshots[name] for name in ("before", "installed", "revoked"))
    require(snapshots["after_preview"] == before and snapshots["install_replay"] == installed and
            snapshots["revoke_preview"] == snapshots["recovered"] and snapshots["after_replays"] == revoked and
            evidence["install_replay"] == evidence["old_install_replay"] == install and
            evidence["revoke_replay"] == evidence["revoked"],
            "Applet preview/replay wrote effects, changed an outcome or revived the old install")
    require(before["installations"] == before["sources"] == before["grants"] == [] and
            len(installed["committed"]) == len(before["committed"]) + 2 and
            len(revoked["committed"]) == len(installed["committed"]) + 1 and
            len(installed["events"]) == len(before["events"]) + 2 and
            len(revoked["events"]) == len(installed["events"]) + 1,
            "Applet case has unexpected queued or accepted side effects")
    for name in ("quota_counters", "quota_buckets", "quota_consumptions"):
        require(before[name] == installed[name] == revoked[name],
                "Applet source-only installation/revoke unexpectedly charged a business quota")
    def single(state, name):
        rows = state[name]
        require(isinstance(rows, list) and len(rows) == 1, "Applet native row is absent or ambiguous")
        return rows[0]
    record = single(installed, "installations")["record"]
    require(record["effective_scope"] == scope and record["owner_actor_id"] == actor and
            record["target_station_id"] == evidence["station_id"] and
            record["install_body_digest"] == "sha256:" + canonical_digest(request),
            "Applet installation record does not bind its authenticated full request")
    source = single(installed, "sources")
    current = single(installed, "grants")
    terminal = single(revoked, "grants")
    require(single(installed, "installations")["record"]["install_handle"] ==
            single(revoked, "installations")["record"]["install_handle"] == source["install_handle"] == install["install_handle"] and
            single(installed, "installations")["record"]["status"] == "installed" and
            single(revoked, "installations")["record"]["status"] == "revoked" and
            source["registration_event_ref"] == registration["event"]["event_id"] and
            source["realm_id"] == realm and source["applet_id"] == applet and source["service_id"] == service and
            source["grant_id"] == install["capability_grant_ids"][0] == current["grant_id"] == terminal["grant_id"] and
            current["status"] == "active" and terminal["status"] == "revoked" and
            current["current_commit_id"] == grant["commit"]["commit_id"] and
            terminal["current_commit_id"] == revoke["commit"]["commit_id"] and
            revoked["sources"] == installed["sources"],
            "Applet source/current lost its immutable instance or revocation")
    for original in (registration, grant, revoke):
        event, commit = original["event"], original["commit"]
        require(event["scope_ref"]["realm_id"] == realm and event["scope_ref"] == scope and event["actor_id"] == actor and
                commit["stream_ref"] == scope and commit["event_id"] == event["event_id"] and
                sum(row == original for row in revoked["committed"]) == 1,
                "Applet original differs from the one actual accepted Event/Commit")
    require(registration["commit"]["stream_position"] < grant["commit"]["stream_position"] < revoke["commit"]["stream_position"],
            "Applet registration/Grant/revoke source order changed")
    material_request = evidence["material_request"]
    require(material_request == {"effective_scope": scope, "grant_ids": install["capability_grant_ids"]},
            "Applet material request changed its exact original set")
    for name in ("active", "inactive", "still_inactive"):
        material = evidence[name]
        require(material["applet_id"] == applet and material["service_id"] == service and material["effective_scope"] == scope and
                material["registration"]["event"] == registration["event"] and material["registration"]["commit"] == registration["commit"] and
                len(material["grant_events"]) == 1 and material["grant_events"][0]["event"] == grant["event"] and
                material["grant_events"][0]["commit"] == grant["commit"],
                "Applet material replaced a historical original")
    active = evidence["active"]["current_binding"]
    require(active["status"] == "active" and active["registration_epoch"] == install["registration_epoch"] and
            active["service_id"] == service and
            active["registration_ref"] == {"event_id":registration["event"]["event_id"],"commit_id":registration["commit"]["commit_id"],
                                            "stream_ref":scope,"stream_position":registration["commit"]["stream_position"]} and
            evidence["inactive"]["current_binding"] == evidence["still_inactive"]["current_binding"] == {"status":"inactive"},
            "Applet audit current revived a fenced instance or changed its original cut")
    preview = evidence["revoke_preview"]["revoke_plan"]
    revoke_request = evidence["revoke_request"]
    fences = [{"registration_event_id": registration["event"]["event_id"], "fence_scope": "runtime"}]
    require(preview["registration_event_id"] == registration["event"]["event_id"] and
            preview["planned_fence_refs"] == fences and len(preview["capability_revocations"]) == 1 and preview["membership_removals"] == preview["widget_token_refs"] == [] and
            preview["capability_revocations"][0]["grant_id"] == current["grant_id"] and
            preview["capability_revocations"][0]["expected_commit_id"] == grant["commit"]["commit_id"] and
            revoke_request["revoke_plan_digest"] == "sha256:" + canonical_digest(preview) and
            [entry["event"] for entry in revoke_request["capability_revoke_events"]] == [revoke["event"]] and
            revoke_request["membership_state_events"] == [] and
            revoke["event"]["payload"]["grant_id"] == current["grant_id"] and
            revoke["event"]["payload"]["expected_commit_id"] == grant["commit"]["commit_id"],
            "Applet revoke is not the exact preview/current-CID and original target")
    outcome = evidence["revoked"]
    reference = {"event_id":revoke["event"]["event_id"],"commit_id":revoke["commit"]["commit_id"],
                 "stream_ref":scope,"stream_position":revoke["commit"]["stream_position"]}
    require(outcome == {"revoke_plan_digest": revoke_request["revoke_plan_digest"],
                        "effective_stream_head": {key: reference[key] for key in ("stream_ref", "stream_position", "commit_id")},
                        "capability_revoke_commit_refs": [reference], "membership_state_commit_refs": [],
                        "applied_fence_refs": fences, "revoked_widget_token_ids": []}, "Applet revoke did not return the exact atomic receipt")
    denied = evidence["invalid_material_signature"]
    require(denied["status"] == denied["problem"]["status"] == 401 and
            denied["problem"]["type"] == "https://arkret.org/problems/signature_invalid" and
            denied["problem"].get("reason_code") == "http_signature_invalid",
            "Applet material did not verify the real Service HTTP signature")
    exchanges = evidence["observations"]["exchanges"]
    def actual(operation):
        found = [row for row in exchanges if row["operation_id"] == operation]
        require(bool(found), "Applet native operation has no real owning-process exchange")
        return found
    previews = actual("ak.self.applet.install.read.preview.v1")
    require(len(previews) == 1 and previews[0]["request_body"]["applet_package"] == package and
            all(previews[0]["request_body"]["install_intent"][key] == basis[key] for key in
                ("target_station_id", "install_actor_id", "applet_id", "service_id", "package_digest",
                 "effective_scope", "approval_request", "actor_policy", "e2ee_policy", "widget_policy")) and
            "sha256:" + canonical_digest(previews[0]["response_body"]["plan"]) == request["plan_digest"],
            "Applet install is not bound to its actual preview")
    installs = actual("ak.self.applet.command.install.v1")
    install_key, recovery_key = evidence["install_key"], evidence["recovery_key"]
    require(len(installs) == 5 and
            [x["explicit_request_headers"]["idempotency-key"] for x in installs] ==
            [install_key, install_key, recovery_key, install_key, recovery_key] and
            all(x["request_body"] == request and x["response_body"] == install and
                x["response_status"] == 200 and x["method"] == "POST" and
                x["url"] == installs[0]["url"] for x in installs),
            "Applet recovery changed its actual body, identity or response")

    recovered = snapshots["recovered"]
    slots = [r for r in recovered["idempotency"] if r["idempotency_key"] == recovery_key]
    require(len(slots) == 1 and slots[0]["response_body"] == install and slots[0]["response_status"] == 200 and
            slots[0]["request_hash"] == "sha256:" + canonical_digest(request) and
            dict(recovered, idempotency=[r for r in recovered["idempotency"] if r not in slots]) == installed,
            "Applet cross-key recovery changed more than one replay slot")

    def refusal(row, expected, code, reason, status=409):
        problem = row["response_body"]
        require(row["method"] == "POST" and row["url"] == installs[0]["url"] and
                row["request_body"] == decoded_json(row["request_json_base64url"]) == expected and
                problem == decoded_json(row["decoded_response_bytes_base64url"]) and
                problem["type"] == "https://arkret.org/problems/" + code and
                problem.get("reason_code") == reason and problem["status"] == row["response_status"] == status,
                "Applet rejection lacks matching original bytes or failure classification")
        if code == "failed_precondition":
            fields = {"type", "title", "status", "detail", "instance", "reason_code", "recovery_class"}
            current = evidence["registration"]["commit"]["commit_id"]
            require(problem.get("recovery_class") == "resync_state_and_rebase" and
                    set(problem) <= fields and
                    all(current not in problem.get(field, "") for field in ("title", "detail", "instance")),
                    "Applet CAS/plan refusal leaks current state or lacks the required recovery class")
        return row["explicit_request_headers"]["idempotency-key"]

    wrong_plan = dict(request, plan_digest="sha256:" + canonical_digest("different plan"))
    require(refusal(evidence["install_conflict"], wrong_plan, "duplicate_conflict", None) == install_key,
            "Applet changed plan was not tested under the accepted key")
    revision_keys = []
    event_ids = {basis["registration_event"]["event_id"]}
    require(len(evidence["revision_errors"]) == 2, "missing Applet CAS or plan probe")
    for row, revision, reason in zip(evidence["revision_errors"],
            (None, evidence["registration"]["commit"]["commit_id"]),
            ("commit_revision_mismatch", "applet_install_plan_mismatch")):
        event = row["request_body"]["authoring_request_basis"]["registration_event"]
        source = basis["registration_event"]
        require(event["event_id"] not in event_ids and all(event[k] == source[k] for k in
                ("actor_id", "scope_ref", "kind")) and
                event["payload"] == dict(source["payload"], expected_commit_id=revision),
                "Applet revision probe lost its distinct registration or expected commit")
        event_ids.add(event["event_id"])
        expected = dict(wrong_plan, authoring_request_basis=dict(basis, registration_event=event))
        revision_keys.append(refusal(row, expected, "failed_precondition", reason))
    fence_key = refusal(evidence["after_fence"], request, "failed_precondition", "commit_revision_mismatch")
    transfer, moved = evidence["transfer"], snapshots["transferred"]
    event = transfer["event"]
    successor = event["payload"]["patch"]["controller_actor_id"]
    require(event["kind"] == "ak.realm.owner.transfer" and event["actor_id"] == actor and
            event["scope_ref"] == scope and successor["kind"] == "account" and successor != actor and
            transfer["commit"]["event_id"] == event["event_id"] and
            int(transfer["commit"]["stream_position"]) > int(revoke["commit"]["stream_position"]) and
            {"event":event, "commit":transfer["commit"]} in moved["committed"] and
            moved == snapshots["after_denial"] and
            refusal(evidence["denied"], request, "capability_denied",
                    "applet_registration_unauthorized", 403) == recovery_key,
            "former owner recovered an installation or changed durable effects")
    keys = [install_key, recovery_key, *revision_keys, fence_key]
    require(all(isinstance(k, str) and k for k in keys) and len(set(keys)) == len(keys),
            "Applet recovery, CAS, plan and fenced replay require independent keys")
    reads = actual("ak.edge.applet.authority_material.read.resolve.v1")
    probe = {"effective_scope": scope, "grant_ids": []}
    for name in ("active", "inactive"):
        expected = {"applet_id": applet, "service_id": service, "effective_scope": scope,
                    "grant_events": [], "current_states": [], "current_binding": evidence[name]["current_binding"]}
        if name == "active":
            expected["registration"] = evidence["active"]["registration"]
        require(evidence.get(name + "_probe") == expected,
                "Applet installation probe changed its binding or disclosed historical material")
    phases = ("active", "active_probe", "inactive", "inactive_probe", "still_inactive")
    require(len(reads) == len(phases) and all(
        row["response_body"] == evidence[phase] and row["response_status"] == 200 and
        row["request_body"] == (probe if phase.endswith("_probe") else material_request)
        for row, phase in zip(reads, phases, strict=True)),
        "Applet material lacks actual installation and grant exchanges")
    method = package["webhook_signature_policy"]["key_ref"]
    for exchange in reads:
        headers = exchange["explicit_request_headers"]
        raw = base64.urlsafe_b64decode(exchange["request_json_base64url"] + "=" * (-len(exchange["request_json_base64url"]) % 4))
        digest = "sha-256=:" + base64.b64encode(hashlib.sha256(raw).digest()).decode() + ":"
        require(headers["source-service-id"] == service and headers["destination-service-id"] == evidence["station_id"] and
                headers["content-digest"] == digest and f'keyid="{method}"' in headers["signature-input"] and
                bool(headers["signature"]), "Applet material used another actual Service/key/body")
    revoke_previews = actual("ak.self.applet.revoke.read.preview.v1")
    require(len(revoke_previews) == 1 and revoke_previews[0]["request_body"] == evidence["revoke_preview_request"] and
            revoke_previews[0]["response_body"] == evidence["revoke_preview"], "Applet revoke preview is not an actual response")
    revokes = actual("ak.self.applet.command.revoke.v1")
    require(len(revokes) == 2 and all(x["response_status"] == 200 and x["request_body"] == revoke_request and x["response_body"] == outcome and
            x["explicit_request_headers"]["idempotency-key"] == evidence["revoke_key"] for x in revokes),
            "Applet revoke exact replay changed its actual body, identity or outcome")
    conflict = evidence.get("revoke_conflict")
    require(isinstance(conflict, dict) and conflict["response_status"] == 409 and
            conflict["method"] == revokes[0]["method"] == revokes[1]["method"] == "POST" and
            conflict["url"] == revokes[0]["url"] == revokes[1]["url"] and
            decoded_json(conflict["request_json_base64url"]) == conflict["request_body"] and
            decoded_json(conflict["decoded_response_bytes_base64url"]) == conflict["response_body"] and
            conflict["explicit_request_headers"]["idempotency-key"] == evidence["revoke_key"] and
            conflict["request_body"] == dict(revoke_request, revoke_plan_digest="sha256:" + canonical_digest("different plan")) and
            conflict["response_body"]["type"] == "https://arkret.org/problems/duplicate_conflict",
            "Applet revoke allowed another plan under the accepted key")



def call_invitation_delivery(delivery, request, sender, holder, device, admitted):
    """Compare actual recipient bytes and product authority, not Deferred."""
    require(delivery["envelope"] == request["envelope"], "recipient substituted the actual invitation envelope")
    authority = delivery["delivery_authority"]
    invitation = request["invitation"]
    require(invitation["holder_account_id"] == holder and invitation["inviter_actor_id"] == sender and
            authority["key"]["actor"] == sender and
            authority["key"]["verification_method"] == invitation["proof"]["verification_method"],
            "invitation delivery lost its full recipient or actual producer")
    plaintext = decoded_json(delivery["plaintext_base64url"])
    media = plaintext["data"]["media"]
    require(plaintext["kind"] == "ak.call.signal" and plaintext["signal_kind"] == "invite" and
            plaintext["call_id"] == invitation["call_id"] and
            media["audio_enabled"] == invitation["media"]["audio_enabled"] and
            media["video_enabled"] == invitation["media"]["video_enabled"] and
            media.get("screen_share_enabled", False) == invitation["media"]["screen_share_enabled"],
            "actual decrypted Call invite differs from the producer-signed relation")
    require(authority.get("call_invitation") == (invitation if admitted else None),
            "recipient ringing evidence differs from the admitted invitation")


def call_invitation_verdict(request, decision, received_at, admitted):
    instant = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
    evaluated, expires, received = map(instant, (decision["evaluated_at"], decision["expires_at"], received_at))
    require(decision["request_digest"] == "sha256:" + canonical_digest(request) and
            decision["admitted"] is admitted and int(decision["authority_generation"]) == 0 and
            evaluated <= received < expires <= instant(request["invitation"]["expires_at"]) and
            0 < (expires - evaluated).total_seconds() <= 30 and
            re.fullmatch(r"[A-Za-z0-9_-]{22,64}", request["nonce"]) is not None,
            "invitation verdict lost its exact fresh outstanding Human-authority request")


def call_invitation(evidence):
    source, destination = evidence["source_station"], evidence["holder_station"]
    sender, holder, device = evidence["sender"], evidence["holder"], evidence["holder_device"]
    require(source != destination and sender["account_id"]["station_id"] == source and holder["station_id"] == destination and
            len(evidence["processes"]) == 4 and len(evidence["observations"]["issuer_bindings"]) == 2,
            "invitation lacks two independently admitted native Station/AA deployments")
    call = evidence["call"]
    require(call == evidence["remote_call"] and call["event"]["kind"] == "ak.call.create" and
            call["commit"]["event_id"] == call["event"]["event_id"] and
            call["event"]["actor_id"] == sender and evidence["mls"]["remote"] == evidence["mls"]["committed"] and
            evidence["mls"]["committed"]["event"] == evidence["mls"]["submission"]["commit_event"] and
            evidence["mls"]["welcome"] in evidence["mls"]["submission"]["welcomes"] and
            evidence["mls"]["epoch"] == 1,
            "invitation has no exact accepted Call and recipient-installed MLS original")
    for actor, name in ((sender, "sender_authorize"), ({"kind": "account", "account_id": holder}, "holder_authorize")):
        authorize = evidence[name]
        require(authorize["event"]["kind"] == "ak.device.authorize" and authorize["event"]["actor_id"] == actor and
                authorize["commit"]["event_id"] == authorize["event"]["event_id"] and
                any(row["register_request"]["identity_creation"]["control_proof"]["principal_id"] == actor["account_id"]["principal_id"] and
                    row["station_resolution"]["service_id"] == actor["account_id"]["station_id"] and
                    row["register_request"]["identity_creation"]["pcr_genesis_unit"]["events"][1] == authorize["event"]
                    for row in evidence["observations"]["accepted_identity_material"]),
                "invitation Device original is not in the full native Account founding unit")
    require(evidence["holder_authorize"]["event"]["payload"]["device_id"] == device,
            "admission subject is not the actual accepted holder Device")
    cuts = [evidence[name] for name in ("consent_grant", "consent_revoke", "consent_restore")]
    prior = None
    for index, cut in enumerate(cuts):
        event, commit = cut["accepted"]["event"], cut["accepted"]["commit"]
        current = cut["current"]["current"]
        require(event["kind"] == "ak.consent.replace" and event["actor_id"] == {"kind": "account", "account_id": holder} and
                event["payload"]["peer"] == {"kind": "actor", "actor_id": sender} and commit["event_id"] == event["event_id"] and
                current["state"] == "present" and current["current_state"]["value"]["permissions"] == event["payload"]["permissions"] and
                current["current_state"]["revision"] == {"commit_id": commit["commit_id"], "stream_position": commit["stream_position"]},
                "invitation Consent lacks its exact immutable accepted set/current revision")
        if prior is not None:
            require(event["payload"]["expected_commit_id"] == prior["commit_id"] and
                    int(commit["stream_position"]) > int(prior["stream_position"]),
                    "invitation Consent revoke/restore is not a genuine exact scalar CAS")
        if index == 1:
            require(event["payload"]["permissions"] == [], "invitation revocation did not preserve an accepted empty set")
        else:
            require(len(event["payload"]["permissions"]) == 1 and event["payload"]["permissions"][0]["consent_scope"] == "voice_call",
                    "actual invitation has no concrete current voice-call permission")
        prior = commit
    exchanges = evidence["observations"]["exchanges"]
    def actual(operation, request, response):
        matching = [row for row in exchanges if row["operation_id"] == operation and row["request_body"] == request and
                    row["response_body"] == response and row["response_status"] == 200]
        require(len(matching) == 1, "invitation omitted or duplicated its exact actual successful HTTP exchange")
        return matching[0]
    digests = set()
    for name, response, delivery, expected in (("self_request", "self_response", "self_delivery", True),
                                              ("relay_request", "relay_response", "relay_delivery", True),
                                              ("revoked_request", "revoked_response", "revoked_delivery", False),
                                              ("restored_request", "restored_response", "restored_delivery", True)):
        request = evidence[name]
        require(evidence[response] == {"status": "deferred"} and request["invitation"]["inviter_actor_id"] == sender and
                request["invitation"]["holder_account_id"] == holder and
                request["invitation"]["scope_ref"] == call["event"]["scope_ref"] == request["envelope"]["scope_ref"] and
                request["invitation"]["call_id"] == call["event"]["event_id"].replace("ak:event:", "ak:call:", 1) and
                request["invitation"]["envelope_digest"] == "sha256:" + canonical_digest(request["envelope"]),
                "Deferred invitation changed the actual signed Call/scope/encrypted relation")
        basis, _ = snapshot_pages(evidence[name.removesuffix("_request") + "_basis"])
        require(any(head["stream_ref"] == call["commit"]["stream_ref"] and
                    head["commit_id"] == request["envelope"]["authority_commit_id"]
                    for head in basis["visible_stream_heads"]) and
                request["envelope"]["encrypted_payload"]["key_ref"]["group_state_ref"] == evidence["mls"]["committed"]["event"]["event_id"],
                "invitation receiver basis was not the independently read signed current MLS/Realm cut")
        operation = "ak.peer.call.invitation.command.relay.v1" if name == "relay_request" else "ak.self.call.invitation.command.send.v1"
        exchange = actual(operation, request, evidence[response])
        if name == "relay_request":
            require(exchange["explicit_request_headers"]["source-service-id"] == source and
                    exchange["explicit_request_headers"]["destination-service-id"] == destination,
                    "relay did not traverse the two actual independent Stations")
        call_invitation_delivery(evidence[delivery], request, sender, holder, device, expected)
        digests.add(request["invitation"]["envelope_digest"])
    require(len(digests) == 4, "separate actual invitation attempts reused one encrypted source identity")
    for request_name, result_name, at, expected in (("admission_request", "admission", "admission_received_at", True),
                                                   ("denial_request", "denial", "denial_received_at", False)):
        request = evidence[request_name]
        exchange = actual("ak.peer.call.invitation_admission.read.resolve.v1", request, evidence[result_name])
        require(exchange["explicit_request_headers"]["source-service-id"] == destination == exchange["explicit_request_headers"]["destination-service-id"] and
                request["admission_phase"] == "product_delivery" and request["audience_actor_id"] == {"kind": "service", "service_id": destination} and
                request["subject_actor_id"] == {"kind": "account", "account_id": holder} and request["subject_endpoint"] == {"kind": "device", "device_id": device},
                "private admission caller is not the actual Human hosting consumer")
        call_invitation_verdict(request, evidence[result_name], evidence[at], expected)
    require(evidence["admission_request"]["nonce"] != evidence["denial_request"]["nonce"],
            "revocation reused a formerly positive outstanding admission request")
    require(evidence["wrong_status"] == evidence["wrong_problem"]["status"] == 403 and
            evidence["wrong_problem"]["type"] == "https://arkret.org/problems/capability_denied" and
            evidence["wrong_problem"]["detail"] == "only the holder Station may request product delivery admission" and
            evidence["wrong_before"] == evidence["wrong_after"],
            "inviter obtained private admission or unauthorized source changed holder footprint")
    require(evidence["before"] == evidence["after"] and evidence["negative_before"] == evidence["negative_after"] and
            all(value["canonical_events"] and value["stream_commits"] for value in evidence["before"]),
            "invitation ACK or rejection changed native canonical/current/Consent facts")


def push_gateway_actual(evidence, name, operation, request, response, status=200):
    rows = evidence[name]
    require(len(rows) == 1, "push operation has no unique actual ingress exchange")
    row = rows[0]
    ingress = row["ingress"]
    require(row["status"] == ingress["response_status"] == status and row["request"] == request and
            row["response"] == response and json.loads(base64.b64decode(ingress["request_body_base64"], validate=True)) == request and
            json.loads(base64.b64decode(ingress["response_body_base64"], validate=True)) == response,
            "push proof changed its actual request or response bytes")
    headers = {name.lower(): base64.b64decode(value, validate=True).decode() for name, value in ingress["request_headers"]}
    require(datetime.fromisoformat(ingress["received_at"].replace("Z", "+00:00")) <=
            datetime.fromisoformat(ingress["observed_at"].replace("Z", "+00:00")),
            "Gateway response precedes the observed request arrival")
    expected_path = {
        "ak.edge.push.registration.command.apply.v1": "/_arkret/edge/push/registrations/apply",
        "ak.edge.push.command.notify.v1": "/_arkret/edge/push/notify",
    }[operation]
    require(ingress["method"] == "POST" and urlsplit(ingress["public_target"]).path == expected_path and
            headers["destination-service-id"] == evidence["gateway"]["gateway_resolution"]["service_id"] and
            bool(headers["signature"]) and bool(headers["signature-input"]) and
            ingress["private_request_target"] == ingress["public_target"] and
            urlsplit(ingress["public_target"]).scheme == "https" and
            urlsplit(ingress["public_target"]).netloc == urlsplit(evidence["gateway"]["process"]["origin"]).netloc == headers.get("host", urlsplit(ingress["public_target"]).netloc),
            "push proof did not retain the original signed public HTTPS target")
    if 200 <= status < 300:
        matching = [exchange for exchange in evidence["observations"]["exchanges"]
                    if exchange["operation_id"] == operation and exchange["request_body"] == request and
                    exchange["response_body"] == response and exchange["url"] == ingress["public_target"] and
                    exchange["response_status"] == status and exchange["explicit_request_headers"] == headers and
                    exchange["observed_at"] == ingress["received_at"]]
        require(bool(matching) and headers["source-service-id"] == evidence["source_station"],
                "push success has no exact recorded owning native source exchange")
    return headers


def push_gateway_receipt(evidence, request, response):
    receipt = response["receipt"]
    gateway = evidence["gateway"]["gateway_resolution"]["service_id"]
    require("device_id" not in request and "device_id" not in receipt and all(receipt[field] == request[field] for field in ("push_registration_handle", "push_target_id", "state")) and
            receipt["request_digest"] == "sha256:" + canonical_digest(request) and
            receipt["source_station_id"] == evidence["source_station"] and receipt["destination_gateway_id"] == gateway and
            receipt["proof"]["audience"] == evidence["source_station"] and receipt["proof"]["created_at"] == receipt["stored_at"] and
            bool(receipt["proof"].get("signature")) and "jws" not in receipt["proof"], "push receipt substituted its exact request, tenant, gateway or stored original")
    state = evidence["gateway"]["gateway_history"]["entries"][-1]["state"]
    require(receipt["proof"]["verification_method"] in state["assertionMethod"],
            "push receipt lacks its actual Gateway native assertion method")


def verified_gateway_history(history, resolution):
    entries = history["entries"]
    return (set(history) == {"did", "entries"} and isinstance(entries, list) and bool(entries)
            and entries == resolution["method_history_evidence"]["log_entries"]
            and history["did"] == resolution["normalized_did_document"]["did"]
            == entries[-1]["state"]["id"])


def push_gateway(evidence):
    apply_operation, notify_operation = "ak.edge.push.registration.command.apply.v1", "ak.edge.push.command.notify.v1"
    gateway = evidence["gateway"]
    resolution, history = gateway["gateway_resolution"], gateway["gateway_history"]
    source, device = evidence["source_station"], evidence["device"]
    request, response = evidence["accepted_request"], evidence["accepted"]
    require(source != evidence["other_station"] and source != resolution["service_id"] and
            resolution["service_kind"] == "push_gateway" and verified_gateway_history(history, resolution) and
            gateway["onboarded_station_resolution"]["service_id"] == source and
            len(evidence["processes"]) == 5 and gateway["process"] in evidence["processes"] and
            len(evidence["observations"]["issuer_bindings"]) == 2,
            "push gateway lacks its independent real native identity and source authority foundation")
    apply_headers = push_gateway_actual(evidence, "apply", apply_operation, request, response)
    push_gateway_receipt(evidence, request, response)
    registered = evidence["registered"]
    route = registered_push_route(evidence["registration"], registered)
    require("request_id" not in request and evidence["registration"]["request_id"].startswith("ak:request:") and
            request["state"] == "active" and all(registered[field] == request[field] for field in ("push_registration_handle", "push_target_id")) and
            "device_id" not in request and route["device_id"] == device and
            route["account_id"]["station_id"] == source and route["push_gateway_id"] == resolution["service_id"] and
            request["push_key"] == evidence["registration"]["push_key"] and
            request["app_id"] == evidence["registration"]["app_id"] == "org.arkret.native-push",
            "Gateway registration was not derived by the actual authenticated Station")
    initial, installed = evidence["initial"], evidence["installed"]
    require(initial["gateway_registrations"] == initial["push_devices"] == initial["push_registration_handoff_intents"] == [] and
            len(installed["gateway_registrations"]) == len(installed["push_devices"]) == len(installed["push_registration_handoff_intents"]) == 1,
            "push effect omitted its exact original Station and Gateway durable rows")
    row, intent, local = installed["gateway_registrations"][0], installed["push_registration_handoff_intents"][0], installed["push_devices"][0]
    # The Station seals its canonical request at rest. The gateway receipt
    # and the signed exchange bind the original, not the randomized ciphertext.
    sealed = intent["canonical_request"]
    raw = json.dumps(request, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    require(row["source_station_id"] == intent["source_station_id"] == source and
            row["push_registration_handle"] == intent["push_registration_handle"] == request["push_registration_handle"] and
            row["push_target_id"] == request["push_target_id"] and "device_id" not in row and row["state"] == "active" and
            row["request_digest"] == intent["request_digest"] == response["receipt"]["request_digest"] and
            json.loads(row["receipt_json"]) == intent["receipt"] == response["receipt"] and
            intent["status"] == "receipt_verified" and intent["destination_gateway_id"] == resolution["service_id"] and
            intent["request_digest"] == "sha256:" + canonical_digest(request) and
            sealed.startswith("\\x") and len(bytes.fromhex(sealed[2:])) == len(raw) + 24 + 16 and
            request["push_key"].encode() not in bytes.fromhex(sealed[2:]) and
            local["public_handoff"] is True and local["device_id"] == device and
            local["payload"]["push_registration_handle"] == request["push_registration_handle"] and
            local["payload"]["push_target_id"] == request["push_target_id"] and
            isinstance(row["route_ciphertext"], str) and row["route_ciphertext"] and request["push_key"] not in row["route_ciphertext"],
            "push receipt and encrypted provider route do not match the real source transaction")
    require(installed == evidence["after_replay"] == evidence["after_changed"] == evidence["after_notify"] and
            evidence["replay"] == response, "exact push replay or notify rewrote registration originals")
    replay_headers = push_gateway_actual(evidence, "replay_exchange", apply_operation, request, evidence["replay"])
    require(apply_headers["signature"] != replay_headers["signature"],
            "registration retry reused its first transport signature")
    changed = evidence["changed_exchange"][0]
    changed_headers = push_gateway_actual(evidence, "changed_exchange", apply_operation, changed["request"], changed["response"], 409)
    require(changed["request"]["push_registration_handle"] == request["push_registration_handle"] and changed["request"]["push_key"] != request["push_key"] and
            changed["response"]["type"] == "https://arkret.org/problems/duplicate_conflict" and changed_headers["source-service-id"] == source,
            "changed push registration was not rejected under the exact immutable identity")
    notify, notified = evidence["notify"], evidence["notified"]
    require(notify == {"push_target_id":request["push_target_id"],"wakeup_kind":"message","devices":[{"push_registration_handle":request["push_registration_handle"]}]} and
            notified == {"push_target_id":request["push_target_id"],"outcomes":[{"push_registration_handle":request["push_registration_handle"],"gateway_status":"accepted"}]} and
            evidence["duplicate"] == notified,
            "push notify accepted a different device/target or no actual positive outcome")
    first_headers = push_gateway_actual(evidence, "notify_exchange", notify_operation, notify, notified)
    retry_headers = push_gateway_actual(evidence, "duplicate_exchange", notify_operation, notify, evidence["duplicate"])
    require(first_headers["idempotency-key"] == retry_headers["idempotency-key"] == evidence["notify_key"] and
            first_headers["signature"] != retry_headers["signature"],
            "notify retry requires the original idempotency key and a fresh transport signature")
    provider = evidence["provider_after_notify"]
    received = provider["provider_received"]
    require(provider["deployment"] == "explicit_operator_connect_proxy" and
            provider["declared_provider_url"] == "https://1.1.1.1/deliver/wakeup" and len(received) == 1 and
            received == evidence["provider_after_duplicate"]["provider_received"] == gateway["provider"]["provider_received"] and
            any(row.get("accepted") is True and row["request"].startswith("CONNECT 1.1.1.1:443 HTTP/1.1\r\n") for row in provider["connect_observations"]) and
            received[0]["method"] == "POST" and received[0]["uri"] == "/deliver/wakeup" and
            received[0]["body"]["push_key_hash"] == "pkh_" + hashlib.blake2s(request["push_key"].encode()).hexdigest()[:12] and request["push_key"] not in json.dumps(received[0]) and
            json.loads(base64.b64decode(received[0]["raw_body_base64"], validate=True)) == received[0]["body"] and
            received[0]["body"]["push_target_id"] == request["push_target_id"] and received[0]["body"]["wakeup_kind"] == "message" and
            not ({"actor_id","account_id","device_id","push_registration_handle","registration_id","realm_id","strand_id","event_id","message_id"} & received[0]["body"].keys()),
            "Gateway acceptance lacks exactly one real private provider dispatch and opaque route")
    wrong = evidence["wrong_exchange"][0]
    wrong_headers = push_gateway_actual(evidence, "wrong_exchange", notify_operation, notify, wrong["response"], 401)
    require(wrong_headers["source-service-id"] == evidence["other_station"] and evidence["wrong_before"] == evidence["wrong_after"] == installed,
            "another actual Station borrowed the installed tenant route or caused effects")
    revoked, revoked_response = evidence["revoked"], evidence["revoked_response"]
    require(revoked == {field:request[field] for field in ("push_registration_handle","push_target_id")} | {"state":"revoked"},
            "terminal revoke changed the original installed route identity")
    push_gateway_actual(evidence, "revoke_exchange", apply_operation, revoked, revoked_response)
    push_gateway_receipt(evidence, revoked, revoked_response)
    terminal = evidence["after_revoke"]["gateway_registrations"]
    require(len(terminal) == 1 and terminal[0]["state"] == "revoked" and terminal[0]["route_ciphertext"] is None and
            json.loads(terminal[0]["receipt_json"]) == response["receipt"] and
            json.loads(terminal[0]["revocation_receipt_json"]) == revoked_response["receipt"] and evidence["after_revoke"] == evidence["after_revive"],
            "revocation did not durably tombstone the provider route without revival")
    push_gateway_actual(evidence, "revive_exchange", apply_operation, request, response)
    require(evidence["historical_receipt"] == response, "active replay changed historical receipt")
    rejected = {"push_target_id":request["push_target_id"],"outcomes":[{"push_registration_handle":request["push_registration_handle"],"gateway_status":"rejected","reason_code":"push_target_unknown"}]}
    require(evidence["revoked_notify"] == rejected, "revoked target remained dispatchable")
    push_gateway_actual(evidence, "revoked_notify_exchange", notify_operation, notify, rejected)
    require(all(initial[table] == evidence["after_revive"][table] for table in ("canonical_events","stream_commits","pcr_device_authorization_current_states")) and
            initial["canonical_events"] and initial["stream_commits"], "service-local push effects changed governance/Device authority originals")


def applet_managed_configuration(evidence):
    from native_applet_management_proof import check
    check(evidence, require=require, digest=canonical_digest, decode=decoded_json)


def mimi_proxy_download(evidence):
    from native_mimi_proxy_download_proof import check
    check(evidence, require=require, digest=canonical_digest, decode=decoded_json)


def agent_action_requests(evidence):
    from native_agent_action_requests_proof import check
    check(evidence, require=require, digest=canonical_digest, decode=decoded_json)


def peer_consent(evidence):
    from native_peer_consent_proof import check
    check(evidence, require=require, digest=canonical_digest, decode=decoded_json)


def recovery_handoff(evidence):
    def rows(name):
        return [row for row in evidence["observations"]["exchanges"] if row["operation_id"] == f"ak.{name}.v1"]

    require(len({p["origin"] for p in evidence["processes"]}) == 6 and
            len(evidence["observations"]["accepted_identity_material"]) == 3,
            "three distinct native Stations and Account Authorities required")
    transfers = rows("peer.realm_authority.command.handoff")
    require(len(transfers) == 2 and len({row["url"] for row in transfers}) == 2 and
            transfers[0]["request_body"] == transfers[1]["request_body"],
            "handoff requires both native stations to accept one signed activation")
    activation = transfers[0]["request_body"]
    handoff = activation["handoff"]
    require(all(row["response_body"] == handoff for row in transfers),
            "handoff response differs from the signed activation")
    require(handoff["from_generation"] == "0" and handoff["to_generation"] == "1" and
            handoff["from_service_id"] != handoff["to_service_id"] and
            handoff["snapshot_id"] == activation["snapshot"]["snapshot_id"] and
            handoff["old_authority_signature"] != handoff["new_authority_acceptance_signature"] and
            activation["final_stream_heads"] and activation["private_state"], "handoff lost its signed cut")
    ready = [row["response_body"] for row in rows("self.mls.content_recovery.resource.get")
             if row["response_body"]["state"] == "prepared"]
    require(ready and ready[-1]["inventory_blob_ref"], "prepared recovery inventory absent")
    local, = rows("self.mls.recovery_scope.command.reconcile")
    request = local["request_body"]
    cleanup = local["response_body"]["delivery"]["cleanup"]
    proof = cleanup["retirement_proof"]
    # The native retirement case installs the accepted RFC Remove. Its original
    # signed cut, not a redundant leaf counter, is carried across the handoff.
    entry = {key: request[key] for key in ("effective_scope", "genesis_event_id")}
    intent = {"inventory_entry": entry, "replacement": ready[-1]["replacement"],
              "inventory_digest": request["inventory_digest"], "nonce_base64url": request["nonce_base64url"]}
    request_digest = "sha256:" + hashlib.sha256(b"ak.mls.recovery_scope_cleanup_request.v1\n" +
        json.dumps(intent, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    proof_digest = "sha256:" + canonical_digest(proof)
    attestor = local["response_body"]["attestor_signing_key"]
    cut = proof["scope_cut"]
    require(set(cleanup) == {"retirement_proof"} and proof["state"] == "removed" and
            set(proof) == {"state", "replacement", "inventory_digest", "inventory_entry_digest", "request_digest",
                           "effective_scope", "genesis_event_id", "governance_station_id", "governance_generation",
                           "scope_cut", "group_state_event_id", "epoch", "nonce_base64url", "attested_at",
                           "verification_method", "signature"} and
            proof["governance_station_id"] == handoff["from_service_id"] and
            proof["governance_generation"] == handoff["from_generation"] and
            cut["stream_ref"] == request["effective_scope"] and cut["stream_ref"]["realm_id"] == handoff["realm_id"] and
            cut["event_id"] == proof["group_state_event_id"] and
            any(head["stream_ref"] == cut["stream_ref"] and
                (head["stream_position"] > cut["stream_position"] or
                 (head["stream_position"] == cut["stream_position"] and head["commit_id"] == cut["commit_id"]))
                for head in activation["final_stream_heads"]) and
            proof["request_digest"] == request_digest and
            proof["inventory_entry_digest"] == "sha256:" + canonical_digest(entry) and
            proof["replacement"]["authorization_event_id"] == request["authorization_event_id"] and
            proof["replacement"] == ready[-1]["replacement"] and
            request["authorization_event_id"] == ready[-1]["pcr_cut"]["event_id"] and
            all(proof[key] == request[key] for key in
                ("inventory_digest", "effective_scope", "genesis_event_id", "nonce_base64url")) and
            len(decoded_bytes(proof["signature"])) == 64 and
            attestor["proof_digest"] == proof_digest and attestor["verification_method"] == proof["verification_method"] and
            len(decoded_bytes(attestor["public_key_base64url"])) == 32,
            "retirement did not remove the prior generation at the authenticated cut")
    peers = rows("peer.mls.recovery_scope.command.reconcile")
    retired = [row for row in peers if "cleanup" in row["response_body"]]
    require(any(row["response_body"].get("state") == "pending" for row in peers)
            and len(retired) == 2, "retirement requires pending and both confirmed deliveries")
    challenges = set()
    governors = set()
    for row in retired:
        att = row["request_body"]["attestation"]
        response = row["response_body"]
        delivery = response["delivery_attestation"]
        require(response["cleanup"] == cleanup and len(decoded_bytes(att["signature"])) == 64 and
                len(decoded_bytes(delivery["signature"])) == 64 and
                all(att[key] == value for key, value in intent.items()) and
                delivery["proof_digest"] == proof_digest and delivery["request_digest"] == request_digest and
                delivery["authorization_digest"] == "sha256:" + canonical_digest(att) and
                delivery["recipient_service_id"] == row["request_body"]["origin_resolution"]["service_id"] ==
                    proof["replacement"]["actor_id"]["account_id"]["station_id"] and
                delivery["nonce_base64url"] == att["nonce_base64url"] == request["nonce_base64url"] and
                att["inventory_digest"] == request["inventory_digest"] and
                delivery["delivery_challenge_base64url"] == att["delivery_challenge_base64url"] and
                delivery["governance_station_id"] == att["destination_service_id"],
                "peer delivery substituted a different recovery authorization")
        challenges.add(delivery["delivery_challenge_base64url"])
        governors.add((delivery["governance_station_id"], delivery["governance_generation"]))
    require(len(challenges) == 2 and governors == {(handoff["from_service_id"], "0"),
            (handoff["to_service_id"], "1")}, "successor failed to refresh delivery of the original proof")


PROOFS = {"recovery_handoff": recovery_handoff, "agent_action_requests": agent_action_requests, "peer_consent": peer_consent, "mimi_proxy_download": mimi_proxy_download, "account_erasure_status": account_erasure_status, "applet_managed_configuration": applet_managed_configuration, "push_gateway": push_gateway, "applet_installations": applet_installations, "call_invitation": call_invitation, "account_device_revoke": account_device_revoke, "peer_contacts": peer_contacts, "peer_keypackage_claims": peer_keypackage_claims,"account_identity_creation": account_identity_creation, "account_device_sessions": account_device_sessions,
          "capture_blob": capture_blob, "account_device_pairing": account_device_pairing, "account_policy_recovery": account_policy_recovery,
          "account_private_storage": account_private_storage, "mls_interop": mls_interop,
          "account_consent": account_consent,"identity_reservations":identity_reservations,
          "blob_presign":blob_presign}


def deployment_boundary_guard(source_fence):
    # A deployment guard is never evidence of issuer authority or operation effects.
    from check_service_isolation import source_errors
    failures = source_errors(ROOT, source_fence)
    require(not failures, "; ".join(failures))


COLAND_CUSTODY_TARGET = "coland-keystore-snapshot"
COLAND_CUSTODY_SOURCES = {
    "coland/Cargo.toml", "coland/Cargo.lock", "coland/crates/server/Cargo.toml",
    "coland/crates/server/src/main.rs",
    "coland/crates/server/src/bin/coland-keystore-snapshot.rs",
    "cotest/src/harness/server/custody_provision.rs",
    "cotest/scripts/run-native-operation-contracts.py",
    "cotest/scripts/check_native_operation_contracts.py",
}


def coland_custody_build_command():
    return ["cargo", "build", "--locked", "-p", "coland", "--bin", "coland",
            "--bin", COLAND_CUSTODY_TARGET, "--message-format=json-render-diagnostics",
            "--features", "conformance-harness"]


def coland_custody_artifacts(cargo_log):
    found = {"coland": [], COLAND_CUSTODY_TARGET: []}
    finished = []
    for line in cargo_log.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("reason") == "build-finished":
            finished.append(record.get("success"))
        target = record.get("target", {})
        if record.get("reason") == "compiler-artifact" and target.get("name") in found:
            # The server package also builds its same-named support library.
            if target["name"] == "coland" and target.get("kind") == ["lib"] and record.get("executable") is None:
                continue
            require(target.get("kind") == ["bin"] and record.get("profile", {}).get("test") is False
                    and record.get("executable"), "Coland custody supply is not an actual binary main")
            found[target["name"]].append(record)
    require(finished == [True] and all(len(rows) == 1 for rows in found.values()),
            "Cargo did not report exactly one Coland and custody CLI from one successful build")
    server, utility = found["coland"][0], found[COLAND_CUSTODY_TARGET][0]
    require(server.get("package_id") and server["package_id"] == utility.get("package_id"),
            "Coland custody CLI belongs to a different package build")
    return server, utility


def verify_coland_custody_product(product, producer, inputs, execution_sources, metadata, cargo_log):
    require(producer.get("command") == coland_custody_build_command() and
            producer.get("exit_code") == 0 and producer.get("sources_unchanged") is True,
            "Coland custody CLI requires the same explicit successful two-bin Cargo build")
    require(COLAND_CUSTODY_SOURCES <= inputs.keys() and inputs == execution_sources == source_fence(),
            "Coland custody supply belongs to incomplete or different source inputs")
    server, utility = coland_custody_artifacts(cargo_log)
    actual_target = Path(metadata.get("target_directory", "")).resolve()
    require(str(actual_target) == producer.get("target_directory"),
            "Coland custody target differs from actual Cargo metadata")
    frozen_server = Path(product.get("executable", ""))
    custody = producer.get("custody_cli", {})
    require(set(custody) == {"executable", "sha256"}, "Coland custody CLI product is absent or malformed")
    frozen_utility = Path(custody["executable"])
    expected_utility_name = COLAND_CUSTODY_TARGET + frozen_server.suffix
    require(frozen_server.is_absolute() and frozen_server.is_file() and
            re.fullmatch(r"coland(?:\.exe)?", frozen_server.name) is not None and
            frozen_utility == frozen_server.with_name(expected_utility_name),
            "frozen custody CLI is not the exact Coland sibling executable")
    for record, frozen, expected_name, relative in (
        (server, frozen_server, "coland", "crates/server/src/main.rs"),
        (utility, frozen_utility, COLAND_CUSTODY_TARGET, "crates/server/src/bin/coland-keystore-snapshot.rs"),
    ):
        target = record["target"]
        matches = [item for package in metadata.get("packages", [])
                   if package.get("id") == server["package_id"] for item in package.get("targets", [])
                   if item.get("name") == expected_name and item.get("kind") == ["bin"]]
        require(len(matches) == 1 and matches[0] == target and
                Path(target.get("src_path", "")).resolve() == (ROOT / "coland" / relative).resolve(),
                "Coland custody compiler target differs from its real owning source/metadata")
        original = Path(record["executable"])
        require(original.is_absolute() and original.is_file() and
                original.parent == actual_target / "debug" and original.name == frozen.name and
                frozen.is_absolute() and frozen.is_file(),
                "Coland custody executable differs from the exact native Cargo artifact")
        actual_hash = hashlib.sha256(frozen.read_bytes()).hexdigest()
        expected_hash = product.get("sha256") if expected_name == "coland" else custody["sha256"]
        require(actual_hash == expected_hash == hashlib.sha256(original.read_bytes()).hexdigest(),
                "Coland custody frozen bytes differ from their same-build compiler artifact")
    require(producer.get("executable") == product.get("executable") and
            producer.get("sha256") == product.get("sha256"), "Coland main product binding changed")


def managed_applet_host_artifact(cargo_log):
    artifacts = []
    completed = []
    for line in cargo_log.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if record.get("reason") == "build-finished":
            completed.append(record.get("success"))
        target = record.get("target", {})
        if (record.get("reason") == "compiler-artifact" and target.get("name") == APPLET_HOST_TARGET
                and target.get("kind") == ["bin"] and record.get("executable")):
            artifacts.append(record)
    require(len(artifacts) == 1 and completed == [True],
            "Cargo did not report exactly one successfully built managed Applet host worker")
    require(artifacts[0].get("profile", {}).get("test") is False,
            "managed Applet host artifact is a test harness instead of its real main")
    return artifacts[0]


def verify_managed_applet_host_product(product, producer, inputs, execution_sources, metadata, cargo_log):
    require(product.get("role") == producer.get("role") == APPLET_HOST_ROLE,
            "managed Applet host product has another role")
    require(producer.get("command") == ["cargo", "build", "--locked", "--bin", APPLET_HOST_TARGET,
                                        "--test", "native_operation_contracts", "--profile", "test",
                                        "--message-format=json-render-diagnostics"],
            "managed Applet host was not built by its exact Cargo binary target")
    require(producer.get("exit_code") == 0 and producer.get("sources_unchanged") is True and
            producer.get("executable") == product.get("executable") and producer.get("sha256") == product.get("sha256"),
            "managed Applet host has no matching successful product build")
    required = {"cotest/Cargo.toml", "cotest/Cargo.lock", "cotest/src/bin/native_applet_host_worker.rs",
                "cotest/src/scenarios/_helpers/managed_applet_host.rs", "cotest/crates/test-support/src/operation_observation.rs",
                "bridges/Cargo.toml", "bridges/crates/runtime/Cargo.toml", "bridges/crates/runtime/src/web.rs",
                "bridges/crates/runtime/src/managed_actor_authoring/identity.rs", "bridges/crates/runtime/src/file_authoring_store.rs",
                "arkret-rust-sdk/Cargo.toml", "arkret-rust-sdk/crates/wire/Cargo.toml",
                "arkret-rust-sdk/crates/signatures/Cargo.toml"}
    # This worker links Cotest and Bridge. The production-server exception
    # excluding Cotest inputs must never be used for its executable.
    require(required <= inputs.keys() and inputs == execution_sources == source_fence(),
            "managed Applet host belongs to old or incomplete Cotest/Bridge/SDK sources")
    artifact = managed_applet_host_artifact(cargo_log)
    target = producer.get("compiler_target", {})
    require(target == artifact["target"] and
            Path(artifact["executable"]).resolve() == Path(product["executable"]).resolve(),
            "managed Applet host product differs from the actual Cargo compiler artifact")
    require(target.get("kind") == ["bin"] and target.get("name") == APPLET_HOST_TARGET and
            target.get("test") is False and
            Path(target.get("src_path", "")).resolve() == (REPO / "src/bin/native_applet_host_worker.rs").resolve(),
            "managed Applet host compiler artifact is not the owned utility binary")
    matches = [item for package in metadata.get("packages", []) for item in package.get("targets", [])
               if item.get("kind") == ["bin"] and item.get("name") == APPLET_HOST_TARGET]
    require(len(matches) == 1 and matches[0] == target,
            "managed Applet host compiler target differs from actual Cargo metadata")
    executable = Path(product["executable"])
    actual_target = Path(metadata.get("target_directory", "")).resolve()
    require(str(actual_target) == producer.get("target_directory") and executable.is_absolute() and
            executable.is_file() and executable.resolve().is_relative_to(actual_target) and
            executable.parent == actual_target / "debug" and
            re.fullmatch(r"native_applet_host_worker(?:\.exe)?", executable.name) is not None and
            hashlib.sha256(executable.read_bytes()).hexdigest() == product["sha256"],
            "managed Applet host executable differs from the exact native Cargo artifact")


def check_typed_response(binding, exchange):
    body = exchange["response_body"]
    require(decoded_json(exchange["decoded_response_bytes_base64url"]) == body,
            "native response original changed")
    # Both Consent request routes deliberately conceal admission. Their
    # quarantine, replay and delivery evidence is checked by the case proof.
    if binding["response_schema_ref"] == "schemas/consent-operations.schema.json#/$defs/consent_request_response_body":
        require(exchange["response_status"] == 200 and body == {},
                "Consent request must return the constant anti-enumeration response")
    else:
        require(isinstance(body, dict) and bool(body),
                "empty typed response is not a native authority proof")


def evidence_coverage(document, directory: Path, execution: Path):
    result = read(execution)
    require(result["exit_code"] == 0 and result["sources_unchanged"] is True,
            "native execution failed or its sources changed")
    log = (execution.parent / result["log"]).read_text(encoding="utf-8")
    source_fence = read(execution.parent / result["source_fence"])
    required_sources = {
        "coland/Cargo.toml",
        "coland/crates/server/Cargo.toml",
        "coauth/Cargo.toml",
        "coauth/crates/backend/Cargo.toml",
        "arkret-rust-sdk/crates/deployment-contracts/Cargo.toml",
        "arkret-rust-sdk/crates/deployment-contracts/src/account_projection.rs",
        "arkret-rust-sdk/crates/deployment-contracts/src/agent_session_authority.rs",
        "arkret-rust-sdk/Cargo.toml",
        "arkret-rust-sdk/crates/deployment-contracts/src/agent_runtime_key.rs",
        "arkret-rust-sdk/crates/deployment-contracts/src/webvh.rs",
        "coland/crates/http/src/routing/identity/account_authority_client.rs",
        "coland/crates/http/src/routing/identity/auth_grant_dpop.rs",
        "coland/crates/http/src/state/authority_forward.rs",
        "coland/crates/http/src/state/account_authority_device_pairing.rs",
        "coland/crates/server/src/main.rs",
        "coauth/crates/backend/src/handlers/arkret/session_grant/introspection.rs",
        "coauth/crates/backend/src/handlers/arkret/controller_gate.rs",
        "coauth/crates/backend/src/handlers/arkret/session_grant/session_logout.rs",
        "coauth/crates/backend/src/handlers/arkret/device_pairing.rs",
        "coauth/crates/backend/src/services/station_trust.rs",
        "coauth/crates/storage-postgres/src/station_trust.rs",
        "cotest/src/scenarios/agent_runtime_live/coauth_session_evidence.rs",
        "cotest/src/scenarios/_helpers/native_issuer_binding.rs",
        "cotest/src/harness/server/public_base.rs",
        "cotest/crates/test-support/src/operation_observation.rs",
        "cotest/tests/native_operation_contracts.rs",
        "cotest/tests/fixtures/native-operation-contracts.json",
        "cotest/src/scenarios/native_operation_contracts.rs",
        "cotest/src/scenarios/native_operation_contracts/call_invitation.rs",
        "cotest/crates/test-support/src/provisioning/gate.rs",
        "coauth/crates/backend/src/handlers/arkret/account_register.rs",
        "coland/crates/services/src/authority_commit.rs",
        "arkret/spec/v1/artifacts/registry/contract-registry.json",
    }
    require(required_sources <= source_fence.keys(), "native source provenance is incomplete")
    require("--no-run" not in result["command"] and "--list" not in result["command"],
            "compiling or listing tests is not native execution")
    for relative, expected in source_fence.items():
        path = ROOT / relative if not relative.startswith("savfox/") else ROOT.parent / "savfox-ai" / relative
        require(hashlib.sha256(path.read_bytes()).hexdigest() == expected,
                f"native execution belongs to different sources: {relative}")
    require("test result: ok." in log and "0 failed; 0 ignored;" in log,
            "native test did not actually execute without skips")
    products = result.get("native_products", [])
    require(len(products) >= 2, "native executable build provenance absent")
    product_identities = set()
    applet_host_identities = set()
    cadra_identities = set()
    custody_cli_verified = False
    for product in products:
        producer = read(execution.parent / product["producer_result"])
        require(producer["exit_code"] == 0 and producer["sources_unchanged"] is True and
                producer["sha256"] == product["sha256"] and producer["executable"] == product["executable"],
                "native executable differs from its successful build")
        inputs = read(execution.parent / producer["source_fence"])
        if product.get("role") == CADRA_ROLE:
            require(not cadra_identities and producer["command"] == CADRA_COMMAND
                    and producer["role"] == CADRA_ROLE and inputs == source_fence
                    and {"cadra/src/delivery.rs", "cadra/src/delivery/interop_peer.rs",
                         "cotest/src/scenarios/call_recording_live/cadra.rs",
                         "cotest/src/scenarios/native_operation_contracts/capture_blob.rs",
                         "coland/crates/storage-postgres/src/call_state_current_states/capture/upload.rs",
                         "coland/crates/http/src/routing/interop/capture_upload.rs"} <= inputs.keys(),
                    "Cadra product source or command drift")
            binary = cadra_peer_executable((execution.parent / producer["log"]).read_text(encoding="utf-8"),
                                           read(execution.parent / "cadra-metadata.json"))
            require(str(binary) == product["executable"] and
                    hashlib.sha256(binary.read_bytes()).hexdigest() == product["sha256"],
                    "independent Cadra product drift")
            cadra_identities.add((str(binary), product["sha256"]))
        elif product.get("role") == APPLET_HOST_ROLE:
            require(not applet_host_identities, "managed Applet host product was registered more than once")
            verify_managed_applet_host_product(product, producer, inputs, source_fence,
                                               read(execution.parent / producer["metadata"]),
                                               (execution.parent / producer["log"]).read_text(encoding="utf-8"))
            applet_host_identities.add((product["executable"], product["sha256"]))
        else:
            require("role" not in product, "native executable has an unrecognized product role")
            # Cotest is not a production dependency of either native server.
            require(all(source_fence.get(path) == digest for path, digest in inputs.items()
                        if not path.startswith("cotest/")), "native executable belongs to old production sources")
        if "custody_cli" in producer:
            require(not custody_cli_verified and "role" not in product,
                    "Coland custody CLI supply was repeated or given another role")
            verify_coland_custody_product(product, producer, inputs, source_fence,
                                          read(execution.parent / producer["metadata"]),
                                          (execution.parent / producer["log"]).read_text(encoding="utf-8"))
            custody_cli_verified = True
        product_identities.add((product["executable"], product["sha256"]))
    require(custody_cli_verified, "native Coland custody CLI supply was not verified")
    rows = {row["operation_id"]: row for row in document["operations"]}
    covered = set()
    for identifier, case in document["cases"].items():
        path = directory / case["artifact"]
        if not path.exists():
            continue
        require(f"test {case['test']} ..." in log, f"native case was not run: {identifier}")
        verify_executed_artifact(result, path)
        require(case["target"] in result["command"] or "--workspace" in result["command"],
                "native test target was not selected by the execution")
        proof = read(path)
        if identifier == "agent_action_requests":
            require({
                "cotest/src/scenarios/native_operation_contracts/agent_action_requests.rs",
                "cotest/src/scenarios/agent_runtime_live.rs",
                "cotest/scripts/native_agent_action_requests_proof.py",
                "coland/crates/http/src/routing/identity/agents/action_requests.rs",
                "coland/crates/storage-postgres/src/agent_confirmation_admission.rs",
                "coland/crates/storage-postgres/src/actor_private_events.rs",
            } <= source_fence.keys(), "Agent action request authority provenance is incomplete")
        if identifier == "peer_consent":
            required_consent = {
                "cotest/src/scenarios/native_operation_contracts/peer_consent.rs",
                "cotest/src/scenarios/native_operation_contracts/peer_consent/organization.rs",
                "cotest/src/scenarios/native_operation_contracts/peer_consent/effects.rs",
                "cotest/src/harness/server/organization_hosting.rs",
                "cotest/src/harness/server/public_base.rs",
                "cotest/src/harness/server/service_route_relay.rs",
                "cotest/scripts/native_peer_consent_proof.py",
                "coland/crates/server/src/bootstrap/operator.rs",
                "coland/crates/server/src/bootstrap/organization_hosting.rs",
                "coland/crates/server/src/runtime.rs",
                "coland/crates/http/src/state/organization_hosting.rs",
                "coland/crates/http/src/routing/consent_private.rs",
                "coland/crates/http/src/routing/call_admission.rs",
                "coland/crates/storage-postgres/src/organization_hosting.rs",
                "coland/crates/storage-postgres/src/organization_pcr_genesis.rs",
                "coland/crates/storage-postgres/src/consent_private_commands.rs",
                "coland/crates/storage-postgres/src/consent_request_quarantine.rs",
                "coland/crates/storage-postgres/src/consent_private_effects.rs",
                "coland/crates/storage-postgres/src/consent_private_effects_projection.rs",
            }
            require(required_consent <= source_fence.keys(), "native PeerConsent hosting/authority provenance is incomplete")
        if identifier == "mimi_proxy_download":
            required_mimi = {
                "cotest/src/scenarios/native_operation_contracts/mimi_proxy_download.rs",
                "cotest/src/scenarios/native_operation_contracts/mimi_proxy_download/effects.rs",
                "cotest/src/harness/server/public_assets.rs",
                "cotest/scripts/native_mimi_proxy_download_proof.py",
                "coland/crates/http/src/config.rs",
                "coland/crates/http/src/routing/interop/mimi/payload.rs",
                "coland/crates/http/src/routing/interop/mimi/proxy_download.rs",
                "coland/crates/http/src/routing/interop/mimi/signature.rs",
                "coland/crates/http/src/routing/interop/blob.rs",
                "coland/crates/storage-postgres/src/authority_commit/mimi_blob_delivery.rs",
            }
            require(required_mimi <= source_fence.keys(), "native MIMI public asset source provenance is incomplete")
        if identifier == "push_gateway":
            required_push = {"floria/Cargo.toml", "floria/src/main.rs", "floria/src/pushkin/custom.rs", "floria/src/auth/signature.rs",
                             "floria/src/auth/helpers.rs", "floria/src/registration_handoff.rs", "floria/src/service/registration_handoff.rs",
                             "floria/src/service/notify/mod.rs", "floria/src/egress.rs", "floria/src/lib.rs",
                             "cotest/src/scenarios/_helpers/floria_bootstrap.rs", "cotest/src/scenarios/_helpers/floria_bootstrap/native.rs",
                             "cotest/src/scenarios/native_operation_contracts/push_gateway.rs", "cotest/src/harness/server/native_push_gateway.rs",
                             "arkret-rust-sdk/crates/egress-reqwest/src/tls_roots.rs", "arkret-rust-sdk/crates/test-kit/src/service_identity.rs"}
            require(required_push <= source_fence.keys(), "native Push Gateway source provenance is incomplete")
        if identifier == "applet_managed_configuration":
            required_applet = {
                "cotest/src/scenarios/native_operation_contracts/applet_managed_configuration.rs",
                "cotest/src/scenarios/native_operation_contracts/applet_managed_configuration/service.rs",
                "cotest/src/scenarios/native_operation_contracts/applet_managed_configuration/effects.rs",
                "cotest/scripts/native_applet_management_proof.py",
                "cotest/src/harness/server/service_route_relay.rs",
                "cotest/src/scenarios/call_recording_live/service.rs",
                "bridges/crates/runtime/src/web.rs",
                "bridges/crates/runtime/src/applet_configuration.rs",
                "bridges/crates/runtime/src/managed_authoring.rs",
                "coland/crates/storage-postgres/src/approval_admission.rs",
                "coland/crates/http/src/routing/extensions/applet_bridge/configuration.rs",
            }
            require(required_applet <= source_fence.keys(), "native Applet management source provenance is incomplete")
        scope = {op for op, row in rows.items() if row["native_case"] == identifier}
        require(proof["case"] == identifier and set(proof["scope"]) == scope and bool(scope),
                "native evidence has the wrong operation scope")
        processes = proof["processes"]
        if identifier == "capture_blob":
            peers = [(row["executable"], row["sha256"]) for row in processes if row.get("role") == CADRA_ROLE]
            require(len(peers) == 1 and peers[0] in cadra_identities, "Cadra did not run its own compiled peer")
        require(len(processes) >= 2, "native issuer and authority processes absent")
        origins = {row["origin"].rstrip("/") for row in processes}
        for process in processes:
            executable = Path(process["executable"])
            require(process["pid"] > 0 and executable.is_file() and
                    process["sha256"].removeprefix("sha256:") == hashlib.sha256(executable.read_bytes()).hexdigest(),
                    "native process executable changed")
            require((process["executable"], process["sha256"].removeprefix("sha256:")) in product_identities,
                    "native process did not use the frozen product build")
            if process.get("role") == APPLET_HOST_ROLE:
                require((process["executable"], process["sha256"].removeprefix("sha256:")) in applet_host_identities,
                        "managed Applet process did not use its complete-source worker product")
        seen = set()
        for exchange in proof["observations"]["exchanges"]:
            operation = exchange["operation_id"]
            if operation not in scope:
                continue
            binding = rows[operation]
            url = urlsplit(exchange["url"])
            require(f"{url.scheme}://{url.netloc}" in origins and matches_registered_path(binding["path"], url.path) and
                    exchange["method"] == binding["method"], "request did not reach the owning native process")
            if operation in APPLET_HOST_OPERATIONS:
                require(sum(process.get("role") == APPLET_HOST_ROLE and
                            process["origin"].rstrip("/") == f"{url.scheme}://{url.netloc}"
                            for process in processes) == 1,
                        "Edge authoring/configuration/completion did not reach its exact owned production host")
            require(200 <= exchange["response_status"] < 300, "refused or wrong operation is not coverage")
            if binding["request_schema_ref"] is None:
                require(exchange["request_json_base64url"] == "" and exchange["request_body"] is None,
                        "bodyless operation carried invented request JSON")
            else:
                require(decoded_json(exchange["request_json_base64url"]) == exchange["request_body"],
                        "native request original changed")
            if binding["success_shape_kind"] == "empty_response":
                require(binding["response_schema_ref"] is None and exchange["response_body"] is None and
                        exchange["decoded_response_bytes_base64url"] == "", "registered empty response carried invented JSON")
            else:
                check_typed_response(binding, exchange)
            require(f"native operation contract passed: {operation}" in log, "domain proof did not complete")
            seen.add(operation)
        require(seen == scope and identifier in PROOFS, "native operation domain proof absent")
        native_issuer_bindings(proof["observations"], origins)
        try:
            PROOFS[identifier](proof)
        except (KeyError, IndexError, TypeError, ValueError) as error:
            raise ValueError(f"native domain proof invalid for {identifier}: {type(error).__name__}: {error}") from error
        covered.update(scope)
    deployment_boundary_guard(source_fence)
    from check_service_isolation import live_graph_errors
    isolation_failures, _ = live_graph_errors(ROOT)
    require(not isolation_failures, "; ".join(isolation_failures))
    return covered


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--execution", type=Path)
    parser.add_argument("--declarations-only", action="store_true",
                        help="Check bindings only; deliberately certifies no native coverage.")
    args = parser.parse_args()
    document = declarations()
    require(bool(args.evidence_dir) == bool(args.execution), "evidence and native execution must be supplied together")
    require(args.declarations_only or args.evidence_dir, "native evidence is required for acceptance")
    require(not args.declarations_only or not args.evidence_dir, "declarations cannot certify native evidence")
    covered = evidence_coverage(document, args.evidence_dir, args.execution) if args.evidence_dir else set()
    missing = sorted(row["operation_id"] for row in document["operations"] if row["operation_id"] not in covered)
    print(json.dumps({"scope": len(document["operations"]), "native_covered": len(covered), "remaining": len(missing),
                      "uncovered_operations": missing}, indent=2))
    require(args.declarations_only or not missing, "native operation authority contracts are incomplete")


if __name__ == "__main__":
    main()
