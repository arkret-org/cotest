"""Structural mutations only. These are not successful native operations."""
import base64
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_native_operation_contracts as gate


def routes():
    primary = {"issuer_id": "origin", "receipt_id": "primary"}
    reply = {"issuer_id": "receiver", "receipt_id": "feedback"}
    ack = {"status": "accepted", "receipt_id": "feedback"}
    key = "ak:outbox:erasure-receipt:feedback"
    command = "ak.peer.erasure_receipt.command.submit.v1"
    frozen = {"origin": {"id": "a", "peer_id": "receiver", "idempotency_key": "ak:outbox:erasure-receipt:primary",
                         "payload": primary},
              "receiver": {"id": "b", "peer_id": "origin", "idempotency_key": key, "payload": reply}}
    rows = [{"operation": command, "response_status": 200, "response_body": ack,
             "idempotency_key": key, "request_hash": "sha256:" + gate.canonical_digest(reply),
             "authenticated_actor": {"kind": "service", "service_id": "receiver"}},
            {"operation": "coland://internal/idempotency", "response_status": 200,
             "response_body": {"package": reply, "acceptance": ack},
             "idempotency_key": "erasure-receipt:lookup:receiver:feedback",
             "authenticated_actor": {"kind": "service", "service_id": "origin"}}]
    evidence = {"source_id": "origin", "receiver_id": "receiver", "package": primary,
                "single_hop": {"before": frozen, "after": deepcopy(frozen),
                               "origin_originals": rows, "origin_after": deepcopy(rows)}}
    forwards = [{"response_status": 200,
                 "explicit_request_headers": {"source-service-id": "origin", "destination-service-id": "receiver"}}
                for _ in range(6)]
    replay = {"operation_id": command, "method": "POST", "request_body": reply, "response_status": 200,
              "response_body": ack, "explicit_request_headers": {"source-service-id": "receiver",
              "destination-service-id": "origin", "idempotency-key": key},
              "decoded_response_bytes_base64url": base64.urlsafe_b64encode(json.dumps(ack).encode()).decode().rstrip("=")}
    return evidence, forwards + [deepcopy(replay), deepcopy(replay)]


class SingleHopFeedback(unittest.TestCase):
    def test_receiver_restart_is_bound_to_pre_enqueue_custody_and_outbound_original(self):
        terminal = {"account_id": "alice", "account_status_record_id": "terminal", "account_authority_id": "aa"}
        payload = {"receipt_id": "one", "issuer_id": "receiver"}
        delivery = {"delivered": payload, "idempotency_key": "ak:outbox:erasure-receipt:one"}
        process = {"pid": 11, "origin": "receiver", "executable": "coland", "sha256": "sha256:" + "a" * 64}
        completion = {"state": "completed", "package": payload, "receiver_id": "receiver",
                      "account_id": "alice", "triggering_status_record_id": "terminal", "account_authority_id": "aa"}
        restart = {"before": dict(process, pid=10), "restarted": process, "completion": completion,
                   "custody_digest": "sha256:" + "b" * 64, "recovered_custody_digest": "sha256:" + "b" * 64,
                   "payload_digest": "sha256:" + gate.canonical_digest(payload),
                   "idempotency_key": delivery["idempotency_key"]}
        processes = [restart["before"], process]
        gate.verify_feedback_restart(restart, delivery, terminal, processes)
        for field, changed in (
            ("before", process),
            ("before", dict(process, pid=10, sha256="different")),
            ("restarted", dict(process, pid=12)),
            ("completion", dict(completion, state="fanout_enqueued")),
            ("completion", dict(completion, package=dict(payload, receipt_id="two"))),
            ("payload_digest", "sha256:" + "a" * 64),
            ("recovered_custody_digest", "sha256:" + "a" * 64),
            ("idempotency_key", "other"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                gate.verify_feedback_restart({**restart, field: changed}, delivery, terminal, processes)

    def test_no_extra_delivery_or_change_to_original_acceptance(self):
        gate.verify_receipt_routes(*routes())
        for mutation in (
            lambda flow: flow["after"].update(echo={}),
            lambda flow: flow["after"]["origin"].update(id="replacement"),
            lambda flow: flow["after"]["receiver"].update(peer_id="other"),
            lambda flow: flow["origin_after"].pop(),
            lambda flow: flow["origin_originals"][0].update(request_hash="other"),
        ):
            evidence, exchanges = routes()
            mutation(evidence["single_hop"])
            with self.subTest(line=mutation.__code__.co_firstlineno), self.assertRaises(ValueError):
                gate.verify_receipt_routes(evidence, exchanges)

    def test_feedback_replays_use_the_same_direction_key_payload_and_reply_bytes(self):
        for mutation in (
            lambda rows: rows.append(deepcopy(rows[0])),
            lambda rows: rows.pop(),
            lambda rows: rows[-1]["explicit_request_headers"].update({"idempotency-key": "different"}),
            lambda rows: rows[-1]["explicit_request_headers"].update({"destination-service-id": "other"}),
            lambda rows: rows[-1]["request_body"].update(receipt_id="changed"),
            lambda rows: rows[-1]["response_body"].update(status="duplicate"),
            lambda rows: rows[-1].update(decoded_response_bytes_base64url="e30"),
        ):
            evidence, exchanges = routes()
            mutation(exchanges)
            with self.subTest(line=mutation.__code__.co_firstlineno), self.assertRaises(ValueError):
                gate.verify_receipt_routes(evidence, exchanges)


if __name__ == "__main__":
    unittest.main()
