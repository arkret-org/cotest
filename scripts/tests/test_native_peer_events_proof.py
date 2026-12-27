"""Structural mutations of native proof gates. These fixtures do not earn coverage."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_native_operation_contracts as gate


def forward():
    # Keep the archived and observed copies in sync so a changed signed field has
    # to fail the independent digest check, even when all copies agree.
    account = {"principal_id": "alice", "station_id": "home"}
    event = {"event_id": "event", "actor_id": {"kind": "account", "account_id": account}}
    commit = {"producer_signer_fact_digest": "fact"}
    endpoint = {"endpoint_bundle_ref": "ref", "bundle": {"account_id": account}}
    at = "2026-01-01T00:00:00Z"
    request = {"submission_kind": "authority_forward", "session_anchor_at": at,
               "event_submission": {"event": event}, "endpoint_auth_bundles": [endpoint]}
    resolution = {"service_id": "home", "service_kind": "station",
                  "method_history_evidence": {"log_entries": ["entry"]},
                  "normalized_did_document": {"did": "home-did"}}
    device = {"endpoint_liveness_attestation": {"endpoint_bundle_ref": "ref", "signature": "test",
                                               "attested_at": at, "expires_at": "2026-01-01T00:00:30Z"},
              "event_authorization": {"event_id": "event", "destination_service_id": "target",
                                      "forward_body_digest": "sha256:" + gate.canonical_digest(request)}}
    request.update(producer_service_resolution=resolution, producer_device_evidence=device)
    archive = {"station_id": "home", "endpoint": endpoint,
               "evidence_json": {"evidence": device, "producer_service_resolution": resolution}}
    original = {"original_submission_json": request["event_submission"], "peer_request_json": request,
                "device_evidence_originals": [archive], "terminal_outcome_json": {"commit": commit}}
    response = {"response_body": {"status": "duplicate", "commit": commit}}
    state = {"event": {"state": "committed", "envelope": event}, "commit": {"commit_json": commit}}
    evidence = {"request": request, "response": response, "replay": response, "before": state, "after": state,
                "origin_original": original, "origin_after": original, "device_evidence_original": archive,
                "accepted": {"event": event, "commit": commit}, "received_at": at, "replay_received_at": at,
                "origin_service_id": "home", "target_service_id": "target"}
    exchange = {"request_body": request, "response_body": response, "operation_id": "ak.peer.events.command.submit.v1",
                "explicit_request_headers": {"source-service-id": "home", "destination-service-id": "target"}}
    return evidence, {"exchanges": [exchange, dict(exchange)]}


class PeerEventsProof(unittest.TestCase):
    def test_request_discriminator_and_single_producer_resolution(self):
        gate.peer_events(*forward())
        for mutation in (
            lambda e: e["request"].pop("submission_kind"),
            lambda e: e["request"].update(submission_kind="committed_replication"),
            lambda e: e["response"].update(submission_kind="authority_forward"),
            lambda e: e["request"].pop("producer_service_resolution"),
            lambda e: e["request"].update(service_resolutions=[e["request"]["producer_service_resolution"]]),
            lambda e: e["request"]["producer_service_resolution"].update(service_id="other"),
            lambda e: e["device_evidence_original"]["evidence_json"].update(producer_service_resolution={}),
            lambda e: e["request"].update(session_anchor_at="2025-12-31T23:59:59Z"),
            lambda e: e["request"]["endpoint_auth_bundles"][0]["bundle"].update(device_id="another"),
            lambda e: e.update(replay={}),
        ):
            evidence, observations = forward()
            mutation(evidence)
            with self.subTest(line=mutation.__code__.co_firstlineno), self.assertRaises(ValueError):
                gate.peer_events(evidence, observations)

    def test_receipt_binds_event_original_and_signed_payload(self):
        event = {"event_id": "event"}
        request = {"event_submission": {"event": event}}
        receipt = {"receipt_kind": "content_mapping_receipt", "mapped_event_id": "event",
                   "original_envelope_digest": "sha256:" + gate.canonical_digest(request)}
        context = "ak.mimi_content_mapping_receipt_proof.v1"
        transcript = json.dumps(dict(receipt, context=context), sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256((context + "\n" + transcript).encode()).hexdigest()
        receipt["proof"] = {"payload_digest": "sha256:" + digest, "signature": "test"}
        response = {"delivery": {"status": "accepted"}, "content_mapping_receipt": receipt}
        gate.mimi_mapping_receipt(request, response, event)
        for changed in (dict(response, event_id="event"), dict(response, delivery={"status": "rejected"}),
                        dict(response, content_mapping_receipt=dict(receipt, mapped_event_id="other")),
                        dict(response, content_mapping_receipt=dict(receipt, mimi_room_uri="other"))):
            with self.assertRaises(ValueError):
                gate.mimi_mapping_receipt(request, changed, event)
        with self.assertRaises(ValueError):
            gate.mimi_mapping_receipt(dict(request, extra=True), response, event)


if __name__ == "__main__":
    unittest.main()
