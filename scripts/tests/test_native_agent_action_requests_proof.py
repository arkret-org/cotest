"""Structural gate mutations only. These fixtures never count as native runs."""
import base64
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_native_operation_contracts as gate
import native_agent_action_requests_proof as proof


def encoded(value):
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def component():
    request_id = "ak:request:01964137-0000-7000-8000-000000000001"
    target = {"kind": "strand", "realm_id": "r", "object_ref": "s"}
    proposal = {"action": "ak.message.create", "target": target}
    payload = {"target": target, "request_id": request_id, "agent_id": "agent",
               "controller_account_id": {"principal_id": "owner", "station_id": "h"},
               "proposed_action": proposal["action"], "expires_at": "2026-01-01T00:00:00Z",
               "request_canonical_digest": "sha256:" + gate.canonical_digest(proposal)}
    event = {"event_id": "event", "kind": "ak.agent.action_request", "payload": payload}
    descriptor = dict(payload)
    descriptor.update(home_station_id="h", verification_method="method", signature="test",
                      request_event_id="event", target_realm_id="r",
                      request_expires_at=descriptor.pop("expires_at"),
                      target_descriptor=descriptor.pop("target"))
    details = {k: descriptor.pop(k) for k in ("request_id", "request_canonical_digest", "proposed_action", "target_descriptor")}
    descriptor["descriptor_digest"] = "sha256:" + gate.canonical_digest(details)
    decision = {"decision": "closed_expired", "request_event_id": "event",
                "committed_at": "2026-01-01T00:00:01Z"}
    rows = []

    def row(op, request, response):
        peer, listing = op == proof.OPERATIONS[0], op == proof.OPERATIONS[2]
        path = "/_arkret/" + ("peer" if peer else "self") + "/agent-action-requests"
        headers = ({"signature": "A", "signature-input": "B", "content-digest": "C",
                    "source-service-id": "h", "destination-service-id": "g"} if peer else
                   {"authorization": "DPoP token", "dpop": str(len(rows))})
        rows.append({"operation_id": op, "method": "GET" if listing else "POST",
                     "url": ("https://g" if peer else "https://h") + path + ("" if listing else "/settle"),
                     "request_body": request, "request_json_base64url": encoded(request),
                     "response_body": response, "decoded_response_bytes_base64url": encoded(response),
                     "explicit_request_headers": headers, "response_status": 200})

    row("ak.self.actor_private_events.command.submit.v1", event, {"accepted_event_id": "event"})
    row(proof.OPERATIONS[2], None, {"requests": [{"descriptor": details, "attestation": descriptor}], "subscribe_after_cursor": "1"})
    for index in [1, 0, 1]:
        row(proof.OPERATIONS[index], {"attestation": descriptor} if index == 0 else {"agent_id": "agent", "request_id": request_id}, decision)
    row(proof.OPERATIONS[2], None, {"requests": [{"descriptor": details, "attestation": descriptor, "terminal_decision": decision}],
                                   "subscribe_after_cursor": "2"})
    return {"case": "agent_action_requests", "scope": proof.OPERATIONS[:], "home": "h", "governor": "g",
            "request_event": event, "proposal": proposal, "observations": {"exchanges": rows},
            "denial": {"status": 404, "type": "https://arkret.org/problems/not_found"},
            "processes": [{"origin": "https://" + origin, "pid": index + 1}
                          for index, origin in enumerate(["a", "h", "b", "g"])],
            "originals": {"request": payload, "home_attestation": descriptor,
                          "governor_attestation": copy.deepcopy(descriptor),
                          "home_terminal": decision, "governor_terminal": copy.deepcopy(decision)}}


class AgentActionGate(unittest.TestCase):
    def test_components(self):
        gate.agent_action_requests(component())

    def test_private_submission_rejects_legacy_event_wrapper(self):
        sample = component()
        submit = sample["observations"]["exchanges"][0]
        submit["request_body"] = {"event": sample["request_event"]}
        submit["request_json_base64url"] = encoded(submit["request_body"])
        with self.assertRaisesRegex(ValueError, "missing native Agent private submission"):
            gate.agent_action_requests(sample)

    def test_settlement_cannot_disclose_other_surfaces(self):
        for index, field in [(2, "attestation"), (3, "request_id"), (3, "descriptor")]:
            with self.subTest(index=index, field=field):
                sample = component()
                rows = sample["observations"]["exchanges"]
                item = rows[1]["response_body"]["requests"][0]
                body = rows[index]["request_body"]
                body[field] = item.get(field, item["descriptor"]["request_id"])
                rows[index]["request_json_base64url"] = encoded(body)
                with self.assertRaises(ValueError):
                    gate.agent_action_requests(sample)

    def test_expiry_cannot_borrow_stream_revision(self):
        for field in ["commit_id", "approve_event_id", "revision"]:
            with self.subTest(field=field):
                sample = component()
                for key in ["home_terminal", "governor_terminal"]:
                    sample["originals"][key][field] = "not-a-stream-commit"
                for row in sample["observations"]["exchanges"]:
                    row["decoded_response_bytes_base64url"] = encoded(row["response_body"])
                with self.assertRaises(ValueError):
                    gate.agent_action_requests(sample)

    def test_mutations(self):
        mutations = [
            lambda e, rows: rows.pop(3),
            lambda e, rows: rows.pop(0),
            lambda e, rows: rows[3]["explicit_request_headers"].update({"source-service-id": "foreign"}),
            lambda e, rows: rows[4]["explicit_request_headers"].update(dpop="2"),
            lambda e, rows: e["originals"]["governor_terminal"].update(commit_id="replacement"),
            lambda e, rows: e["originals"]["governor_attestation"].update(target_realm_id="other"),
            lambda e, rows: e["denial"].update(status=200),
            lambda e, rows: e["proposal"].update(text="later"),
            lambda e, rows: rows[3].update(request_json_base64url=encoded({})),
            lambda e, rows: rows.reverse(),
        ]
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ValueError):
                sample = component()
                mutate(sample, sample["observations"]["exchanges"])
                gate.agent_action_requests(sample)
