"""Regression gates for scope drift and false native coverage credit."""
from contextlib import redirect_stdout
import copy
import base64
import io
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import check_native_operation_contracts as gate
import audit_native_operation_schemas as schema_audit


class SessionProofClock(unittest.TestCase):
    def test_iat_and_verification_cut_use_independent_whole_seconds(self):
        for remainder in (0, 1, 999):
            for delta in (-31, -30, 30, 31):
                self.assertEqual(gate.dpop_offset_ms(100 + delta, 100_000 + remainder), delta * 1000)


class ErasureLoginBindings(unittest.TestCase):
    def test_erasure_outcome_is_protected_stable_and_bound_to_the_real_issuer(self):
        original = {"sealed_outcome": "sg1:YWJj", "issuer_id": "home", "intents": [{}],
                    "intent": {"recorded_at": "2026-12-26T01:00:00+00:00"}}
        evidence = {"originals": original, "originals_after_refusal": copy.deepcopy(original),
                    "sealed_outcome_before": original["sealed_outcome"],
                    "accepted": {"recorded_at": "2026-12-26T01:00:00Z"},
                    "receipt_evidence": {"source_id": "home"}}
        gate.verify_erasure_outcome(evidence)
        for key, value in (("sealed_outcome", "sg1:ZGVm"), ("issuer_id", "peer")):
            invalid = copy.deepcopy(evidence)
            invalid["originals_after_refusal"][key] = value
            with self.assertRaises(ValueError):
                gate.verify_erasure_outcome(invalid)
        invalid = copy.deepcopy(evidence)
        invalid["accepted"]["recorded_at"] = "2026-12-26T01:00:01Z"
        with self.assertRaises(ValueError):
            gate.verify_erasure_outcome(invalid)
        evidence["sealed_outcome_before"] = original["sealed_outcome"] = "{}"
        evidence["originals_after_refusal"]["sealed_outcome"] = "{}"
        with self.assertRaises(ValueError):
            gate.verify_erasure_outcome(evidence)

    def test_only_fresh_authentication_for_the_presented_grant_counts(self):
        accepted = {"account_id": "account", "recorded_at": "2026-12-26T01:00:00Z"}
        grant = {"session_grant_id": "grant", "session_grant": "credential", "account_id": "account"}
        exchanges = [{"operation_id": "ak.gate.account.session_grant.command.issue.v1",
                      "response_body": grant}]
        create = {"explicit_request_headers": {"authorization": "DPoP credential"}}
        originals = {"intent": {"user_id": "user"},
                     "authentication_source": {"user_id": "user", "session_grant_id": "grant",
                                               "user_session_id": "bound"},
                     "authentications": [{"user_session_id": "other", "created_at": "2026-12-26T01:00:00Z"},
                                         {"user_session_id": "bound", "created_at": "2026-12-26T00:59:00Z"}]}
        gate.verify_erasure_login(originals, exchanges, create, accepted)
        for instant in ("2026-12-26T00:58:59Z", "2026-12-26T01:00:01Z"):
            invalid = copy.deepcopy(originals)
            invalid["authentications"][1]["created_at"] = instant
            with self.assertRaises(ValueError):
                gate.verify_erasure_login(invalid, exchanges, create, accepted)
        create["explicit_request_headers"]["authorization"] = "DPoP another"
        with self.assertRaises(ValueError):
            gate.verify_erasure_login(originals, exchanges, create, accepted)


class NativeContactAndWatchBindings(unittest.TestCase):
    def test_signed_contact_replay_uses_the_station_and_header_key(self):
        source = {"kind": "account", "account_id": {"principal_id": "alice", "station_id": "a"}}
        target = {"kind": "account", "account_id": {"principal_id": "bob", "station_id": "b"}}
        requester = {"kind": "human", "account_id": source["account_id"]}
        recipient = {"kind": "human", "account_id": target["account_id"]}
        request = {"kind": "current_refresh", "requester": requester, "contact_address": {"recipient": recipient},
                   "known_revision": 2, "grant_event_ids": ["grant"]}
        direction = {"head_operation": "head", "scope_instances": ["scope"], "scope_grants": ["grant"]}
        state = {"current_state": {"directions": [direction], "initial_identity": "first", "round_events": ["first"]}}
        material = {**direction, "historical_intervals": ["interval"], "initial_identity": "first",
                    "round_events": ["first"], "current_proof": {"holder": recipient, "peer": requester,
                    "revision": 2, "scope_instances": ["scope"]}}
        digest = "sha256:" + gate.canonical_digest(request)
        material_digest = "sha256:" + "1" * 64
        response = {"operation_kind": "current_refresh", "status": "accepted", "material": material,
                    "control_receipt": {"request_digest": digest, "outcome": "accepted",
                                        "control_material_digest": material_digest}}
        op = "ak.peer.contact.command.submit.v1"
        control = {"operation": op, "authenticated_actor": {"kind": "service", "service_id": "a"},
                   "idempotency_key": json.dumps([source, "key"], sort_keys=True, separators=(",", ":")),
                   "request_hash": digest, "response_status": 200, "response_body": response}
        row = {"operation_id": op, "request_body": request, "response_body": response, "response_status": 200,
               "explicit_request_headers": {"idempotency-key": "key", "source-service-id": "a", "destination-service-id": "b"}}
        proof = {"request": request, "response": response, "wire_key": "key", "replay": response,
                 "conflict_code": "duplicate_conflict", "conflict_status": 409,
                 "source_actor": source, "target_actor": target, "before": state, "after": state,
                 "after_replay": state, "source_original": state, "accepted_source": {"state": "accepted"},
                 "accepted_target": {"state": "accepted"}, "control": control, "control_replay": control,
                 "observations": {"exchanges": [row, copy.deepcopy(row)], "accepted_identity_material": ["a", "b"]}}
        gate.peer_contacts(proof)
        for bad_outcome in ("duplicate", "deferred"):
            mismatched = copy.deepcopy(proof)
            mismatched["response"]["control_receipt"]["outcome"] = bad_outcome
            mismatched["replay"] = mismatched["response"]
            mismatched["control"]["response_body"] = mismatched["response"]
            mismatched["control_replay"] = mismatched["control"]
            for ex in mismatched["observations"]["exchanges"]:
                ex["response_body"] = mismatched["response"]
            with self.assertRaises(ValueError):
                gate.peer_contacts(mismatched)
        missing_material_digest = copy.deepcopy(proof)
        del missing_material_digest["response"]["control_receipt"]["control_material_digest"]
        missing_material_digest["replay"] = missing_material_digest["response"]
        missing_material_digest["control"]["response_body"] = missing_material_digest["response"]
        missing_material_digest["control_replay"] = missing_material_digest["control"]
        for ex in missing_material_digest["observations"]["exchanges"]:
            ex["response_body"] = missing_material_digest["response"]
        with self.assertRaises(ValueError):
            gate.peer_contacts(missing_material_digest)
        for identity, replacement in [("authenticated_actor", source), ("idempotency_key", "key"),
                                      ("operation", "ak.peer.events.command.submit.v1")]:
            changed = copy.deepcopy(proof)
            changed["control"][identity] = replacement
            with self.assertRaises(ValueError):
                gate.peer_contacts(changed)
        with self.assertRaises(ValueError):
            gate.peer_contacts({**proof, "conflict_status": 200})
        proof["observations"]["exchanges"][1]["explicit_request_headers"]["idempotency-key"] = "other"
        with self.assertRaises(ValueError):
            gate.peer_contacts(proof)

    def test_watch_comes_from_the_envelope_and_never_the_payload(self):
        selector = {"kind": "strand_watch", "strand_id": "s", "watcher_actor_id": "watcher"}
        evidence = {"request": {"selector": selector, "stream_ref": "stream"}}
        for index, (operation, current, value) in enumerate(
                [("watch", "current", {"level": "all"}), ("clear", "cleared", None)]):
            revision = {"commit_id": operation, "stream_position": index}
            event = {"actor_id": "watcher", "event_id": operation, "payload": {"strand_id": "s"}}
            evidence[operation] = {"event": event, "commit": {**revision, "event_id": operation}}
            evidence[current] = {"status": "present", "effective_stream_head": {"stream_ref": "stream"},
                                 "current_state": {"selector": selector, "revision": revision, "value": value}}
        gate.watch_current(evidence)
        for key in ["watch", "clear"]:
            changed = copy.deepcopy(evidence)
            changed[key]["event"]["payload"]["watcher_actor_id"] = "watcher"
            with self.assertRaises(ValueError):
                gate.watch_current(changed)
            changed = copy.deepcopy(evidence)
            changed[key]["event"]["actor_id"] = "another"
            with self.assertRaises(ValueError):
                gate.watch_current(changed)


class NativeOperationContractGates(unittest.TestCase):
    def test_consent_opaque_acknowledgement_is_bound_to_schema_status_and_original(self):
        rows = {row["operation_id"]: row for row in gate.declarations()["operations"]}

        def exchange(body, status=200):
            raw = json.dumps(body).encode()
            return {"response_body": body, "response_status": status,
                    "decoded_response_bytes_base64url": base64.urlsafe_b64encode(raw).decode().rstrip("=")}

        for route in ("self", "peer"):
            binding = rows[f"ak.{route}.consent.command.request.v1"]
            gate.check_typed_response(binding, exchange({}))
            for invalid in (exchange(None), exchange([]), exchange({"accepted": True}),
                            exchange({}, 201), {**exchange({"hidden": True}), "response_body": {}}):
                with self.assertRaises(ValueError):
                    gate.check_typed_response(binding, invalid)

        # MIMI consent has its own typed response and cannot use this shape.
        with self.assertRaisesRegex(ValueError, "empty typed response"):
            gate.check_typed_response(rows["ak.peer.mimi.consent.command.request.v1"], exchange({}))

    @classmethod
    def setUpClass(cls):
        # Compute the actual recursive closure once. Individual gate mutations
        # do not need to rehash every unchanged schema in the workspace.
        reference = gate.current_operation_closures()
        guard = patch.object(gate, "current_operation_closures", return_value=reference)
        guard.start()
        cls.addClassCleanup(guard.stop)


    def test_call_invitation_deferred_cannot_replace_the_actual_recipient_admission(self):
        # Component test for the structural domain oracle only. Actual producer,
        # native Station history, MLS decrypt and verdict signatures are checked
        # by the Rust native case; this dictionary earns no native credit.
        sender = {"kind": "account", "account_id": {"principal_id": "sender", "station_id": "A"}}
        holder = {"principal_id": "holder", "station_id": "H"}
        envelope = {"component": "same actual encrypted envelope"}
        invitation = {"call_id": "call", "holder_account_id": holder, "inviter_actor_id": sender,
                      "media": {"audio_enabled": True, "video_enabled": False, "screen_share_enabled": False},
                      "expires_at": "2026-11-15T00:00:30.000Z", "proof": {"verification_method": "method"}}
        request = {"invitation": invitation, "envelope": envelope}
        outstanding = {**request, "subject_actor_id": {"kind": "account", "account_id": holder},
                       "subject_device_id": "device", "admission_phase": "product_delivery",
                       "audience_actor_id": {"kind": "service", "service_id": "H"},
                       "nonce": "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg"}
        decision = {"request_digest": "sha256:" + gate.canonical_digest(outstanding), "admitted": True,
                    "authority_generation": "0", "evaluated_at": "2026-11-15T00:00:00.000Z",
                    "expires_at": "2026-11-15T00:00:30.000Z"}
        plaintext = {"kind": "ak.call.signal", "signal_kind": "invite", "call_id": "call",
                     "data": {"media": {"audio_enabled": True, "video_enabled": False}}}
        encoded = base64.urlsafe_b64encode(json.dumps(plaintext).encode()).decode().rstrip("=")
        delivery = {"envelope": envelope, "plaintext_base64url": encoded, "received_at": "2026-11-15T00:00:01.000Z",
                    "delivery_authority": {
                    "key": {"actor": sender, "verification_method": "method"},
                    "call_invitation": invitation}}
        gate.call_invitation_delivery(delivery, request, sender, holder, "device", True)
        gate.call_invitation_verdict(outstanding, decision, delivery["received_at"], True)
        missing = copy.deepcopy(delivery)
        missing["delivery_authority"].pop("call_invitation")
        gate.call_invitation_delivery(missing, request, sender, holder, "device", False)
        for item, admitted in ((missing, True), (delivery, False)):
            with self.subTest(admitted=admitted), self.assertRaisesRegex(ValueError, "ringing evidence"):
                gate.call_invitation_delivery(item, request, sender, holder, "device", admitted)
        changed = copy.deepcopy(delivery)
        changed["delivery_authority"]["call_invitation"]["call_id"] = "other"
        with self.assertRaisesRegex(ValueError, "ringing evidence"):
            gate.call_invitation_delivery(changed, request, sender, holder, "device", True)
        changed = copy.deepcopy(delivery)
        changed["delivery_authority"]["key"]["verification_method"] = "other"
        with self.assertRaisesRegex(ValueError, "actual producer"):
            gate.call_invitation_delivery(changed, request, sender, holder, "device", True)
        changed = copy.deepcopy(request)
        changed["invitation"]["holder_account_id"]["station_id"] = "other"
        with self.assertRaisesRegex(ValueError, "full recipient"):
            gate.call_invitation_delivery(delivery, changed, sender, holder, "device", True)
        for field in ("audio_enabled", "video_enabled", "screen_share_enabled"):
            changed = copy.deepcopy(delivery)
            modified = copy.deepcopy(plaintext)
            modified["data"]["media"][field] = not invitation["media"][field]
            changed["plaintext_base64url"] = base64.urlsafe_b64encode(json.dumps(modified).encode()).decode().rstrip("=")
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "decrypted Call invite"):
                gate.call_invitation_delivery(changed, request, sender, holder, "device", True)
        changed = copy.deepcopy(outstanding)
        changed["nonce"] = "eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXk"
        with self.assertRaisesRegex(ValueError, "fresh outstanding"):
            gate.call_invitation_verdict(changed, decision, delivery["received_at"], True)
        for received in ("2026-11-14T23:59:59.000Z", "2026-11-15T00:00:30.000Z"):
            with self.subTest(received=received), self.assertRaisesRegex(ValueError, "fresh outstanding"):
                gate.call_invitation_verdict(outstanding, decision, received, True)
        changed = copy.deepcopy(decision)
        changed["authority_generation"] = "1"
        with self.assertRaisesRegex(ValueError, "fresh outstanding"):
            gate.call_invitation_verdict(outstanding, changed, delivery["received_at"], True)

    def test_mls_roster_rejects_absent_original_claim(self):
        for evidence in ({"replay": {"status": "duplicate"}},
                         {"request": {"component": True}, "producer_original": {"request_json": {"component": True}},
                          "governance_original": {"request_json": {"component": True}}}):
            with self.subTest(evidence=evidence), self.assertRaisesRegex(ValueError, "original recipient claim"):
                gate.mls_roster_claim(evidence, {})

    def test_mimi_notification_requires_the_exact_recorded_exchange(self):
        # Structural component only. No execution, issuer or signature credit.
        binding = {"event": {"scope_ref": {"kind": "realm", "realm_id": "component-realm"}, "payload": {"mimi_room_uri": "component-room"}}}
        message = {"directory": {"service_id": "component-service", "mimi": {"provider_id": "component-provider"}},
                   "committed": {"event": {"event_id": "component-event"}, "commit": {"component_commit": True}}}
        request = {"origin_provider_id": "component-service", "routing": {"mimi_room_uri": "component-room", "target_provider_ids": ["component-service"]},
                   "notification": {"fanout_ref": "component-event"}}
        checkpoint = {"kind": "checkpoint", "cursor": "component-cut"}
        evidence = {"request": request, "accepted": {"accepted": True}, "consumer_checkpoint": checkpoint,
                    "refresh_checkpoint": checkpoint, "consumer_count_before": 0, "consumer_count_after": 1,
                    "canonical_before": [message["committed"]], "canonical_after": [message["committed"]],
                    "binding": binding, "realm_id": "component-realm", "recipient_account": {"station_id": "component-service"}}
        exchange = {"operation_id": "ak.peer.mimi.strand.command.notify.v1", "response_status": 200,
                    "request_body": request, "response_body": evidence["accepted"],
                    "explicit_request_headers": {"source-service-id": "component-service", "destination-service-id": "component-service",
                     "provider-id": "component-provider", "mimi-room-uri": "component-room", "signature": "component-only", "signature-input": "component-only"}}
        gate.mimi_notify(evidence, message, binding, {"exchanges": [exchange]})
        for member, replacement in (("response_status", 403), ("request_body", {}), ("response_body", {"accepted": False})):
            changed = copy.deepcopy(exchange)
            changed[member] = replacement
            with self.subTest(member=member), self.assertRaises(ValueError):
                gate.mimi_notify(evidence, message, binding, {"exchanges": [changed]})
        with self.assertRaisesRegex(ValueError, "unique actual signed"):
            gate.mimi_notify(evidence, message, binding, {"exchanges": [exchange, exchange]})

    def test_mimi_notification_ack_and_sender_count_are_not_consumer_coverage(self):
        evidence = {"accepted": {"accepted": True}, "consumer_checkpoint": {"kind": "checkpoint"},
                    "consumer_count_before": 0, "consumer_count_after": 0,
                    "canonical_before": [], "canonical_after": []}
        with self.assertRaisesRegex(ValueError, "authorized consumer"):
            gate.mimi_notify(evidence, {}, {})
        for count in (float("inf"), float("nan"), True):
            changed = copy.deepcopy(evidence)
            changed["consumer_count_after"] = count
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "authorized consumer"):
                gate.mimi_notify(changed, {}, {})
        evidence["consumer_count_after"] = 1
        with self.assertRaisesRegex(ValueError, "canonical originals"):
            gate.mimi_notify(evidence, {}, {})

    def test_unrelated_consumer_metrics_cannot_replace_the_same_subscription_refresh(self):
        evidence = {"accepted": {"accepted": True}, "consumer_checkpoint": {"kind": "checkpoint", "cursor": "actual-cut"},
                    "consumer_count_before": 0, "consumer_count_after": 1,
                    "canonical_before": [{"component_only": True}], "canonical_after": [{"component_only": True}]}
        for refreshed in ({}, {"kind": "checkpoint", "cursor": "other-cut"},
                          {"kind": "checkpoint", "cursor": "actual-cut", "payload": {"fake_event": True}}):
            changed = copy.deepcopy(evidence)
            changed["refresh_checkpoint"] = refreshed
            with self.subTest(refreshed=refreshed), self.assertRaisesRegex(ValueError, "exact authorized subscriber"):
                gate.mimi_notify(changed, {}, {})
        evidence["canonical_before"] = [{"component_only": True}]
        evidence["canonical_after"] = [{"fake_event": True}]
        with self.assertRaisesRegex(ValueError, "canonical originals"):
            gate.mimi_notify(evidence, {}, {})

    def test_issuer_original_pin_drift_and_revocation_are_rejected(self):
        # Structural component only. These intentionally unsigned placeholders
        # test pin consistency, not SDK verification or native execution.
        resolution = {
            "service_id": "component-station", "service_kind": "station",
            "normalized_did_document": {
                "did": "did:webvh:component", "services": [{
                    "endpoint": "https://component-station.example",
                    "protocol_names": ["ArkretService"],
                    "extensions": [{"name": "service_kind", "value": "station"}],
                }],
            },
            "method_history_evidence": {
                "evidence_kind": "webvh_log",
                "boundary": {"to_method_history_head": "component-head", "to_version_id": "component-version"},
                "log_entries": [{"unsigned_component_placeholder": True}],
            },
        }
        document = resolution["normalized_did_document"]
        boundary = resolution["method_history_evidence"]["boundary"]
        pin = {"name": "component-owner", "canonical_endpoint": document["services"][0]["endpoint"],
               "service_id": resolution["service_id"], "service_kind": "station", "did": document["did"],
               "method_history_head": boundary["to_method_history_head"], "version_id": boundary["to_version_id"],
               "source": "automatic_verified", "enrolled_at": "2026-10-26T00:00:00Z",
               "last_verified_at": "2026-10-26T00:00:01Z"}
        audit = {"action": "enrolled", "enrollment_name": pin["name"], "service_id": pin["service_id"]}
        captured = {"resolution": resolution, "originals": {"configured_name": pin["name"],
                    "configured_endpoint": pin["canonical_endpoint"], "enrollments": [pin], "audits": [audit]}}
        gate.native_issuer_pin(captured)
        observed = {"accepted_identity_material": [{"station_resolution": resolution}], "issuer_bindings": [captured]}
        origins = {pin["canonical_endpoint"].rstrip("/")}
        gate.native_issuer_bindings(observed, origins)
        for bindings in ([], [captured, captured]):
            changed = copy.deepcopy(observed)
            changed["issuer_bindings"] = bindings
            with self.subTest(bindings=len(bindings)), self.assertRaisesRegex(ValueError, "every admitted Station"):
                gate.native_issuer_bindings(changed, origins)
        with self.assertRaisesRegex(ValueError, "actual owning process"):
            gate.native_issuer_bindings(observed, {"https://wrong-process.example"})
        changed = copy.deepcopy(observed)
        changed["accepted_identity_material"][0]["station_resolution"] = copy.deepcopy(resolution)
        changed["accepted_identity_material"][0]["station_resolution"]["method_history_evidence"]["log_entries"] = []
        with self.assertRaisesRegex(ValueError, "complete method history"):
            gate.native_issuer_bindings(changed, origins)
        for field in ("name", "canonical_endpoint", "service_id", "service_kind", "did", "method_history_head", "version_id", "source"):
            changed = copy.deepcopy(captured)
            changed["originals"]["enrollments"][0][field] = "wrong-component-value"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "original pin"):
                gate.native_issuer_pin(changed)
        for audits in ([], [dict(audit, action="revoked")], [audit, dict(audit, action="replaced")]):
            changed = copy.deepcopy(captured)
            changed["originals"]["audits"] = audits
            with self.subTest(audits=audits), self.assertRaisesRegex(ValueError, "enrollment audit"):
                gate.native_issuer_pin(changed)
        for enrollments in ([], [pin, pin]):
            changed = copy.deepcopy(captured)
            changed["originals"]["enrollments"] = enrollments
            with self.subTest(count=len(enrollments)), self.assertRaisesRegex(ValueError, "unique enrollment"):
                gate.native_issuer_pin(changed)

    def test_holder_erasure_chain_rejects_mixed_cuts_skips_and_digest_substitution(self):
        import copy
        application = {"request_id": "example", "account_id": {"principal_id": "p", "station_id": "h"}}
        peers = [{"service_id": "r", "mandatory_storage_boundaries": []}]
        receipts = [{"issuer_id": "r", "outcome": "no_applicable_boundaries"}]
        header = {"application": application, "erasure_state": "erasure_pending",
                  "affected_peer_manifest": {"account_id": application["account_id"], "total_peer_count": 1,
                                             "peers_digest": "sha256:" + gate.canonical_digest(peers)},
                  "total_receipt_count": 1, "receipts_digest": "sha256:" + gate.canonical_digest(receipts)}
        get = "ak.gate.account.erasure_request.resource.get.v1"
        root = "https://home.example/_arkret/gate/account/erasure-requests/example"
        pages = [{"operation_id": get, "url": root, "response_body": dict(header, peers=peers, receipts=[],
                    has_more=True, next_cursor="ak:cursor:YWJj")},
                 {"operation_id": get, "url": root + "?cursor=ak%3Acursor%3AYWJj",
                  "response_body": dict(header, peers=[], receipts=receipts, has_more=False)}]
        self.assertEqual(gate.holder_erasure_pages(pages, application)[1]["peers"], peers)
        for case in ("skipped", "duplicate", "cut", "substitute", "cursor", "empty"):
            broken = copy.deepcopy(pages)
            if case == "skipped":
                broken.pop()
            elif case == "duplicate":
                broken.append(broken[1])
            elif case == "cut":
                broken[1]["response_body"]["erasure_state"] = "completed"
            elif case == "substitute":
                broken[1]["response_body"]["receipts"][0]["issuer_id"] = "other"
            elif case == "cursor":
                broken[1]["url"] += "&cursor=ak:cursor:YWJj"
            else:
                broken[0]["response_body"]["peers"] = []
            with self.assertRaises(ValueError, msg=case):
                gate.holder_erasure_pages(broken, application)

    def test_presign_requires_the_exact_suite_tagged_content_address(self):
        digest = hashlib.sha256(b"abc")
        ref = "ak:blob:" + base64.urlsafe_b64encode(b"\x01" + digest.digest()).decode()
        evidence = dict(content_base64url="YWJj", fetched_base64url="YWJj", repeated_base64url="YWJj",
                        content_digest="sha256:" + digest.hexdigest(), upload=dict(size_bytes=3, blob_ref=ref))
        gate.presigned_blob_content(evidence)
        for change in (dict(upload=dict(blob_ref="ak:blob:" + digest.hexdigest(), size_bytes=3)),
                       dict(upload=dict(blob_ref=ref, size_bytes=4)),
                       dict(content_digest="sha256:" + "0" * 64), dict(repeated_base64url="YWJk"),
                       dict(content_base64url="YWJk", fetched_base64url="YWJk", repeated_base64url="YWJk")):
            with self.assertRaises(ValueError):
                gate.presigned_blob_content({**evidence, **change})

    def test_upload_erasure_requires_prior_files_and_exact_ledger_cleanup(self):
        import copy
        uploads = {name: {"files": 4*n, "ledger": {
            "keys": 2*n, "pending": n, "completed": n,
            "reservations": n, "receipts": n, "orphan_metadata": 0}}
            for name, n in (("before", 1), ("after", 0))}
        gate.erasure_uploads(uploads)
        for name in uploads:
            for field in ["files", *uploads[name]["ledger"]]:
                invalid = copy.deepcopy(uploads)
                section = invalid[name] if field == "files" else invalid[name]["ledger"]
                section[field] = int(not section[field])
                with self.assertRaises(ValueError, msg=(name, field)):
                    gate.erasure_uploads(invalid)

    def test_delayed_erasure_requires_fresh_holder_recovery_between_completed_pages(self):
        application = {"request_id": "r", "account_id": {"principal_id": "p", "station_id": "h"}}
        peers = [{"service_id": "r", "mandatory_storage_boundaries": ["account_private_store"]}]
        manifest = {"account_id": application["account_id"], "total_peer_count": 1,
                    "issued_at": "2026-12-27T00:00:00.000Z", "peers_digest": "sha256:" + gate.canonical_digest(peers)}
        home = {"issuer_id": "h", "receipt_id": "a", "outcome": "completed", "proofs": ["signed"],
                "trigger": "t", "subject": "p", "scope": {"storage_boundary": "account_private_store"},
                "applicable_storage_boundaries": ["account_private_store"]}
        peer = dict(home, issuer_id="r", receipt_id="b")
        endpoint = "https://home.example/_arkret/gate/account/erasure-requests"
        target = endpoint + "/r"
        prefix = "ak.gate.account.erasure_request."
        observed = "2026-12-27T00:00:01.000Z"

        def encode(raw):
            return base64.urlsafe_b64encode(raw).decode().rstrip("=")

        holder = encode(bytes(32))

        def headers(token, jti, key=holder, method="GET", url=target):
            header = {"typ": "dpop+jwt", "alg": "Ed25519", "jwk": {"kty": "OKP", "crv": "Ed25519", "x": key}}
            payload = {"htm": method, "htu": url, "jti": jti, "ath": encode(hashlib.sha256(token.encode()).digest())}
            proof = ".".join(encode(part) for part in (json.dumps(header).encode(), json.dumps(payload).encode(), bytes(64)))
            return {"authorization": "DPoP " + token, "dpop": proof}

        def read(token, jti, state, winners, continuation=False):
            body = {"application": application, "erasure_state": state, "has_more": len(winners) > 1 and not continuation,
                    "affected_peer_manifest": manifest, "peers": [] if continuation else peers,
                    "receipts": winners[1:] if continuation else winners[:1], "total_receipt_count": len(winners),
                    "receipts_digest": "sha256:" + gate.canonical_digest(winners)}
            if body["has_more"]:
                body["next_cursor"] = "ak:cursor:YWJj"
            return {"method": "GET", "operation_id": prefix + "resource.get.v1", "observed_at": observed,
                    "url": target + ("?cursor=ak%3Acursor%3AYWJj" if continuation else ""),
                    "response_status": 200, "explicit_request_headers": headers(token, jti), "response_body": body}

        create = {"operation_id": prefix + "command.create.v1", "method": "POST", "url": endpoint,
                  "request_body": {"request_id": "r"}, "response_status": 202, "observed_at": observed,
                  "explicit_request_headers": headers("session", "create", method="POST", url=endpoint),
                  "response_body": {"application": application, "read_grant": {"erasure_status_token": "original"}}}
        recover = {"operation_id": prefix + "command.recover.v1", "method": "POST", "url": endpoint + "/recover",
                   "request_body": {**application, "purpose": "erasure_request_recover", "target_service_id": "issuer",
                                    "holder_public_key": holder}, "response_status": 200, "observed_at": observed,
                   "response_body": {"application": application, "read_grant": {"erasure_status_token": "new"}}}
        pages = [create, read("original", "pending", "erasure_pending", [home]),
                 read("original", "terminal", "completed", [home, peer]), recover,
                 read("new", "continued", "completed", [home, peer], continuation=True)]
        feedback = {"window_ms": 100, "read_started_at": "2026-12-27T00:00:00.100Z", "delivered": peer,
                    "idempotency_key": "ak:outbox:erasure-receipt:b", "before": [home], "after": [home, peer]}

        def verify(rows, delayed, limit=2):
            return gate.delayed_erasure_reads(rows, application, "issuer", delayed, home, "r", limit)

        verify(pages, feedback)
        for limit in (1, 3, None):
            with self.assertRaises(ValueError):
                verify(pages, feedback, limit)
        for case in ("early", "dropped", "repeated", "premature", "seal", "key", "proof", "token", "winner", "issuer",
                     "missing recover", "extra recover", "early recover", "late recover", "changed cursor", "no cursor",
                     "same token", "premature token", "old token", "same jti", "wrong holder", "wrong ath", "wrong htu",
                     "wrong account", "wrong endpoint", "backdated recover", "wrong split", "wrong create holder"):
            rows, delayed = copy.deepcopy(pages), copy.deepcopy(feedback)
            if case == "early":
                delayed["read_started_at"] = "2026-12-27T00:00:00.099Z"
            elif case == "dropped":
                rows.pop()
            elif case == "repeated":
                rows.append(rows[-1])
            elif case == "premature":
                rows[1]["response_body"]["erasure_state"] = "completed"
            elif case == "seal":
                rows[1]["response_body"]["affected_peer_manifest"] = dict(manifest, issued_at="2026-12-26T00:00:00Z")
            elif case == "key":
                delayed["idempotency_key"] += "x"
            elif case == "proof":
                rows[2]["explicit_request_headers"] = rows[1]["explicit_request_headers"]
            elif case == "token":
                rows[1]["explicit_request_headers"]["authorization"] = "DPoP different"
            elif case == "winner":
                rows[1] = read("original", "pending", "erasure_pending", [peer])
            elif case == "issuer":
                delayed["delivered"]["issuer_id"] = "other"
            elif case == "missing recover":
                rows.pop(3)
            elif case == "extra recover":
                rows.insert(3, recover)
            elif case == "early recover":
                rows[2], rows[3] = rows[3], rows[2]
            elif case == "late recover":
                rows[3], rows[4] = rows[4], rows[3]
            elif case == "changed cursor":
                rows[4]["url"] += "x"
            elif case == "no cursor":
                rows[4]["url"] = target
            elif case == "same token":
                rows[3]["response_body"]["read_grant"]["erasure_status_token"] = "original"
                rows[4]["explicit_request_headers"] = headers("original", "continued")
            elif case == "premature token":
                rows[2]["explicit_request_headers"] = headers("new", "terminal")
            elif case == "old token":
                rows[4]["explicit_request_headers"] = headers("original", "continued")
            elif case == "same jti":
                rows[4]["explicit_request_headers"] = headers("new", "terminal")
            elif case == "wrong holder":
                rows[4]["explicit_request_headers"] = headers("new", "continued", encode(b"x" * 32))
            elif case == "wrong create holder":
                rows[0]["explicit_request_headers"] = headers("session", "create", encode(b"x" * 32), "POST", endpoint)
            elif case == "wrong ath":
                rows[4]["explicit_request_headers"]["dpop"] = headers("original", "continued")["dpop"]
            elif case == "wrong htu":
                rows[4]["explicit_request_headers"] = headers("new", "continued", url=endpoint)
            elif case == "wrong account":
                rows[3]["request_body"]["account_id"] = "other"
            elif case == "wrong endpoint":
                rows[3]["url"] = "https://other.example/recover"
            elif case == "backdated recover":
                rows[3]["observed_at"] = "2026-12-27T00:00:00.500Z"
            elif case == "wrong split":
                rows[4]["response_body"]["receipts"].insert(0, rows[2]["response_body"]["receipts"].pop())
            with self.assertRaises(ValueError, msg=case):
                verify(rows, delayed)

    def test_original_erasure_run_without_issuer_pin_cannot_be_reused(self):
        # An old successful acknowledgement cannot satisfy new original-pin gates.
        with self.assertRaises(KeyError):
            gate.account_erasure_status({"accepted": True, "replay": True})





    def test_authenticated_private_transport_is_allowed_without_native_credit(self):
        from check_service_isolation import source_errors
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sources = {}
            for name, content in {
                "coland/crates/server/Cargo.toml": '[package]\nname="coland"\n[dependencies]\nreqwest="0.12"\n',
                "coauth/crates/backend/Cargo.toml": '[package]\nname="coauth-backend"\n[dependencies]\nreqwest="0.12"\n',
                "coland/crates/http/src/config.rs": 'const PATH: &str = "/_coauth/internal/session-grants/introspect";',
            }.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
                sources[name] = "component-only"
            self.assertEqual(source_errors(root, sources), [])
            with patch.object(gate, "ROOT", root):
                gate.deployment_boundary_guard(sources)
                with self.assertRaisesRegex(ValueError, "manifest provenance absent"):
                    gate.deployment_boundary_guard({})

    def test_foreign_implementation_dependency_is_rejected_in_both_directions(self):
        from check_service_isolation import source_errors
        for owner, other in (("coland", "coauth"), ("coauth", "coland")):
            for section in ("dependencies", "build-dependencies", "target.'cfg(windows)'.dependencies"):
                for dependency in (f'{other}-backend={{path="../../../{other}/crates/backend"}}',
                                   f'authority={{package="{other}-storage",version="0.3"}}',
                                   f'innocent={{path="../../../{other}/crates/backend"}}'):
                    with self.subTest(owner=owner, section=section, dependency=dependency), tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        sources = {}
                        for relative in ("coland/crates/server/Cargo.toml", "coauth/crates/backend/Cargo.toml"):
                            path = root / relative
                            path.parent.mkdir(parents=True, exist_ok=True)
                            is_owner = relative.startswith(owner + "/")
                            path.write_text('[package]\nname="fixture"\n' + (f'[{section}]\n{dependency}\n' if is_owner else ''), encoding="utf-8")
                            sources[relative] = "component-only"
                        self.assertTrue(any("must not load" in error for error in source_errors(root, sources)))

    def test_erasure_receiver_membership_binds_the_wire_commit_event_id(self):
        account = {"principal_id": "alice", "station_id": "source"}
        event = {"event_id": "join", "scope_ref": {"realm_id": "realm"},
                 "payload": {"membership": "join", "member_actor_id": {"kind": "account", "account_id": account}}}
        relationship = {"realm_id": "realm", "membership": {"event": event, "commit": {"event_id": "join"}}}
        gate.erasure_receiver_membership(relationship, account)
        for commit in ({"event_ref": "join"}, {"event_id": "other"}, {"event_id": "join", "event_ref": "join"}):
            with self.subTest(commit=commit), self.assertRaises(ValueError):
                gate.erasure_receiver_membership({**relationship, "membership": {"event": event, "commit": commit}}, account)

    def test_receipt_without_real_preexisting_private_state_is_not_native_coverage(self):
        # Structural negative only: these unsigned markers are not an accepted
        # record, package, service, or native fixture and earn no coverage.
        account={"principal_id":"component-principal","station_id":"component-source"}
        terminal={"status":"erasure_pending","account_id":account,"account_status_record_id":"component-trigger"}
        receipt={"issuer_id":"component-source","outcome":"completed",
                 "trigger":{"kind":"account_status_record","account_status_record_id":"component-trigger"},
                 "subject":{"kind":"principal","subject_ref":account["principal_id"]},
                 "applicable_storage_boundaries":["account_private_store"],
                 "scope":{"storage_boundary":"account_private_store","service_scope":"account_status.erasure_execution"},
                 "erased_classes":["account_private_state","push_routes","device_secrets","projection_rows"],
                 "proofs":[{"verification_method":"component-only","signature":"unsigned-component-marker"}]}
        evidence={"source_id":"component-source","receiver_id":"component-receiver",
                  "package":receipt,
                  "seed":{"before":{"data":[],"backups":[],"private_events":[],"routes":[]}},
                  "completion":{"after":{}}}
        with self.assertRaisesRegex(ValueError,"malformed proof binding"):
            stale = copy.deepcopy(evidence)
            stale["package"]["proofs"][0]["payload_digest"] = "retired"
            gate.native_erasure_receipts(stale, terminal, {"exchanges":[]})
        with self.assertRaisesRegex(ValueError,"no real pre-existing data"):
            gate.native_erasure_receipts(evidence,terminal,{"exchanges":[]})

    def test_genesis_realm_comes_from_its_content_address_and_exact_commit(self):
        original = {"event": {"event_id": "ak:event:structural-component", "scope_ref": {"kind": "realm_genesis"}},
                    "commit": {"stream_ref": {"kind":"realm","realm_id": "ak:realm:structural-component"}}}
        # Structural regression only; this is not an admitted Event fixture.
        self.assertEqual(gate.native_genesis_realm(original), original["commit"]["stream_ref"]["realm_id"])
        original["commit"]["stream_ref"]["realm_id"] = "ak:realm:another"
        with self.assertRaisesRegex(ValueError, "exact accepted Realm"):
            gate.native_genesis_realm(original)

    def test_mimi_claim_uses_both_signed_sources_and_the_local_ledger(self):
        request = {"claim_request_token": "token", "target_keypackage_ref": "pkg", "mls_group_id": "group"}
        identity = {"claim_request_token": "token", "request_digest": "sha256:" + gate.canonical_digest(request)}
        material = {"keypackage_ref": "pkg", "keypackage": "bytes"}
        claim = dict(material, capabilities=["mimi.content.v1"], claim_attestation=dict(identity))
        outcome = {"claim_receipt": dict(identity), "claims": [claim]}
        response = {"state": "claimed", "claim_request_token": "token", "claim_outcome": outcome}
        ledger = dict(identity, state="claimed", outcome=outcome, key_package_use="single_use")
        evidence = {"request": request, "accepted": response, "replay": response, "material": material,
                    "originals": {"ledger": ledger, "package": dict(material, claimed_by_mls_group_id="group")}}
        gate.mimi_claim(evidence)
        for source in (claim["claim_attestation"], outcome["claim_receipt"], ledger):
            for key, value in identity.items():
                source[key] = "different"
                with self.assertRaises(ValueError):
                    gate.mimi_claim(evidence)
                source[key] = value
        outcome["claim_request_token"] = "token"
        with self.assertRaises(ValueError):
            gate.mimi_claim(evidence)

    def test_authenticated_snapshot_pages_cannot_be_lost_or_reordered(self):
        pages = [[{"key": 1}], [{"key": 2}]]
        manifest = {"page_digests": ["sha256:" + gate.canonical_digest(p) for p in pages],
                    "total_entry_count": "2"}
        stored = {"manifest": manifest, "pages": pages}
        self.assertEqual(gate.snapshot_pages(stored)[1], pages[0] + pages[1])
        for altered in (pages[:1], pages[::-1], [pages[0], pages[0]]):
            with self.assertRaises(ValueError):
                gate.snapshot_pages(dict(stored, pages=altered))

    def test_peer_bootstrap_requires_each_original_continuation(self):
        request = {"request_id": "r", "member_account_id": "member"}
        manifest = {"snapshot_id": "s", "governance_generation": "0"}
        response = {"request_id": "r", "snapshot": {"manifest": manifest, "pages": [[1], [2]]}}
        def exchange(body, result):
            return {"operation_id": "ak.peer.realm_join.read.bootstrap.v1",
                    "request_body": body, "response_body": dict(result, request_id="r")}
        rows = [
            exchange(request, {"snapshot": {"manifest": manifest, "next_cursor": "first"}}),
            exchange(dict(request, **manifest, cursor="first"), {"snapshot_page": {
                "snapshot_id": "s", "page_index": 0, "entries": [1], "next_cursor": "second"}}),
            exchange(dict(request, **manifest, cursor="second"), {"snapshot_page": {
                "snapshot_id": "s", "page_index": 1, "entries": [2]}}),
        ]
        gate.verify_bootstrap_pages(request, response, rows)
        for invalid in (rows[:-1], rows[:1] + rows[:0:-1], rows + rows[-1:]):
            with self.assertRaises(ValueError):
                gate.verify_bootstrap_pages(request, response, invalid)
        for field in ("cursor", "member_account_id", "governance_generation", "snapshot_id"):
            changed = dict(rows[-1], request_body={**rows[-1]["request_body"], field: "other"})
            with self.assertRaises(ValueError):
                gate.verify_bootstrap_pages(request, response, rows[:-1] + [changed])

    def test_bootstrap_known_endpoint_is_a_separate_fresh_exchange(self):
        bundle = {"account_id": "owner"}
        ref = gate.endpoint_bundle_address(bundle)
        manifest = {"snapshot_id":"snapshot", "governance_generation":"0", "realm_id":"realm"}
        query = {"realm_id":"realm", "request_id":"first"}
        authority = {"genesis_event":"source", "genesis_commit":"commit"}
        response = {"request_id":"first", "authority_bundle":authority,
                    "producer_signer_fact":{"endpoint_bundle_ref":ref},
                    "snapshot":{"manifest":manifest, "pages":[[1]]},
                    "endpoint_auth_bundles":[{"endpoint_bundle_ref":ref, "bundle":bundle}]}
        first = dict(response, snapshot={"manifest":manifest, "next_cursor":"next"})
        def exchange(body, result):
            return {"operation_id":"ak.peer.realm_join.read.bootstrap.v1",
                    "request_body":body, "response_body":result}
        warm = dict(first, request_id="second")
        del warm["endpoint_auth_bundles"]
        rows = [
            exchange(query, first),
            exchange(dict(query, **manifest, cursor="next"), {"request_id":"first",
                "snapshot_page":{"snapshot_id":"snapshot", "page_index":0, "entries":[1]}}),
            exchange(dict(query, request_id="second", known_endpoint_bundle_refs=[ref]), warm),
        ]
        gate.verify_bootstrap_pages(query, response, rows)
        for mutation in [
            lambda items: items.pop(),
            lambda items: items[-1]["request_body"].update(request_id="first"),
            lambda items: items[-1]["request_body"].update(known_endpoint_bundle_refs=["wrong"]),
            lambda items: items[-1]["response_body"].update(endpoint_auth_bundles=response["endpoint_auth_bundles"]),
            lambda items: items[-1]["response_body"]["authority_bundle"].update(genesis_commit="another"),
        ]:
            altered = copy.deepcopy(rows)
            mutation(altered)
            with self.assertRaises(ValueError):
                gate.verify_bootstrap_pages(query, response, altered)

    def test_snapshot_receive_cut_cannot_be_an_earlier_remote_signature_or_expired_time(self):
        evidence = {"bootstrap": {"authority_bundle": {"current_assertion": {
            "signature": {"created_at": "2026-10-26T00:00:00Z"}, "expires_at": "2026-10-26T00:05:00Z"}},
            "snapshot": {"manifest": {"created_at": "2026-10-26T00:00:01Z"}}},
            "bootstrap_received_at": "2026-10-26T00:00:02Z"}
        # This checks the local clock boundary only, never native authority.
        gate.native_snapshot_receive_cut(evidence)
        for received in ("2026-10-26T00:00:00Z", "2026-10-26T00:05:00Z"):
            changed = copy.deepcopy(evidence)
            changed["bootstrap_received_at"] = received
            with self.subTest(received=received), self.assertRaisesRegex(ValueError, "receive cut"):
                gate.native_snapshot_receive_cut(changed)

    def test_schema_audit_collects_drift_without_granting_native_credit(self):
        root = {"controller_actor_id": {"kind": "service", "service_id": "ak:did_core:web:controller.example"},
                "controller_epoch": 0, "authority_generation": 0,
                "authority_event_id": "ak:event:ARwa3HDa5tnXi6LS3su6qRZWOynOrcxh4u7Cai_7EdLm"}
        document = {"operations": [{"operation_id": "component-only",
                    "request_schema_ref": "schemas/current-state.schema.json#/$defs/realm_authority_root_value",
                    "response_schema_ref": None}]}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / "attempt-component.json"
            def capture(value, response=""):
                path.write_text(json.dumps({"observations": {"exchanges": [{
                    "operation_id": "component-only", "request_body": value,
                    "request_json_base64url": base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("="),
                    "response_body": None, "decoded_response_bytes_base64url": response}]}}), encoding="utf-8")
            capture(root)
            report = schema_audit.audit(document, directory)
            self.assertFalse(report["native_coverage"])
            self.assertFalse(report["schema_valid"])
            self.assertEqual(report["findings"][0]["path"], ["authority_generation"])
            valid = copy.deepcopy(root)
            valid["authority_generation"] = "0"
            capture(valid)
            report = schema_audit.audit(document, directory)
            self.assertTrue(report["schema_valid"])
            self.assertFalse(report["native_coverage"])
            capture(valid, base64.urlsafe_b64encode(b"null").decode().rstrip("="))
            report = schema_audit.audit(document, directory)
            self.assertEqual(report["findings"][0]["keyword"], "registered_empty_body")

            # A valid attempt must never hide a malformed retained artifact.
            capture(valid)
            path = directory / "component.json"
            document["cases"] = {"component": {"artifact": path.name}}
            capture(root)
            report = schema_audit.audit(document, directory)
            self.assertEqual(report["checked_bodies"], 4)
            self.assertFalse(report["schema_valid"])
            self.assertEqual(report["findings"][0]["artifact"], path.name)

    def test_survivor_rejects_another_device_and_reused_nonce(self):
        prior = {"account_id": "account", "device_generation": 1, "endpoint_subject": "device",
                 "candidate_pop_signature": "prior", "issuer_signature": "issuer"}
        candidate = {"account_id": "account", "device_generation": 2, "endpoint_subject": "device"}
        digest = "sha256:" + gate.canonical_digest(candidate)
        bundle = {"account_id": "account", "capability_certificates": [],
                  "generation_entries": [{"certificate": {"device_generation": n}} for n in (1, 2)]}
        pending = {"candidate": candidate, "current_endpoint_auth_bundle": bundle}
        request = {"account_id": "account", "endpoint_subject": "device", "holder_signature": "holder"}
        operation = "ak.gate.station.endpoint_reconfirmation.command.exchange.v1"
        initial = {"operation_id": operation, "request_body": dict(request, nonce="one"),
                   "explicit_request_headers": {}, "response_body": pending}
        confirmed = {"operation_id": operation, "explicit_request_headers": {},
                     "request_body": dict(request, nonce="two", candidate_digest=digest, candidate_pop_signature="pop"),
                     "response_body": dict(pending, candidate_pop_signature="pop")}
        for row in (initial, confirmed):
            row["explicit_request_headers"]["idempotency-key"] = "sha256:" + gate.canonical_digest(row["request_body"])
        rows = [{"operation_id": "ak.self.endpoint_reconfirmation.command.register.v1",
                 "explicit_request_headers": {"idempotency-key": digest},
                 "request_body": {"candidate": candidate}, "response_body": pending}, initial, confirmed]
        evidence = {"survivor": {"event": {"payload": {"endpoint_capability_certificate": prior}}},
                    "observations": {"exchanges": rows}}
        gate.survivor_reconfirmation(evidence)
        for obj, changes in ((prior, {"endpoint_subject": "different"}), (prior, {"device_generation": 2}),
                             (initial["request_body"], {"nonce": "two"}),
                             (initial["request_body"], {"candidate_digest": digest}),
                             (pending, {"candidate_digest": digest}),
                             (confirmed["request_body"], {"candidate_digest": "other"}),
                             (confirmed["explicit_request_headers"], {"idempotency-key": "other"}),
                             (bundle, {"capability_certificates": ["unexpected delegation"]}),
                             (confirmed["explicit_request_headers"], {"authorization": "injected"}),
                             (confirmed["response_body"], {"candidate_pop_signature": "changed"})):
            with self.subTest(changes=changes), patch.dict(obj, changes), self.assertRaises(ValueError):
                gate.survivor_reconfirmation(evidence)

    def test_recovery_handoff_binds_the_original_remove_and_both_deliveries(self):
        # Domain gate only. The native case accepts the real RFC Remove and
        # installs it in the MLS group before collecting the signed proof.
        def digest(value):
            return "sha256:" + gate.canonical_digest(value)

        def row(name, request, response):
            return {"operation_id": f"ak.{name}.v1", "request_body": request, "response_body": response}

        signature = base64.urlsafe_b64encode(b"s" * 64).decode().rstrip("=")
        key = base64.urlsafe_b64encode(b"k" * 32).decode().rstrip("=")
        scope = {"kind": "realm", "realm_id": "realm"}
        replacement = {"actor_id": {"account_id": {"station_id": "home"}}, "authorization_event_id": "auth"}
        entry = {"effective_scope": scope, "genesis_event_id": "genesis"}
        intent = {"replacement": replacement, "inventory_digest": "inventory", "inventory_entry": entry,
                  "nonce_base64url": "nonce"}
        request_digest = "sha256:" + hashlib.sha256(b"ak.mls.recovery_scope_cleanup_request.v1\n" +
            json.dumps(intent, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        handoff = {"realm_id": "realm", "from_generation": "0", "to_generation": "1", "from_service_id": "old",
                   "to_service_id": "new", "snapshot_id": "s", "old_authority_signature": "a",
                   "new_authority_acceptance_signature": "b"}
        head = {"stream_ref": scope, "stream_position": 9, "commit_id": "head"}
        activation = {"handoff": handoff, "snapshot": {"snapshot_id": "s"}, "final_stream_heads": [head],
                      "private_state": {"state_digest": "private"}}
        proof = dict(entry, state="removed", replacement=replacement, inventory_digest="inventory",
                     inventory_entry_digest=digest(entry), request_digest=request_digest, governance_station_id="old",
                     governance_generation="0", scope_cut=dict(head, event_id="remove"), group_state_event_id="remove",
                     epoch="2", nonce_base64url="nonce", attested_at="at", verification_method="signer", signature=signature)
        cleanup = {"retirement_proof": proof}
        attestor = {"proof_digest": digest(proof), "verification_method": "signer", "public_key_base64url": key}
        rows = [dict(row("peer.realm_authority.command.handoff", activation, handoff), url=url)
                for url in ("old", "new")]
        rows.append(row("self.mls.content_recovery.resource.get", {},
                        dict(state="prepared", inventory_blob_ref="blob", replacement=replacement, pcr_cut={"event_id": "auth"})))
        rows.append(row("self.mls.recovery_scope.command.reconcile",
                        dict(entry, authorization_event_id="auth", nonce_base64url="nonce", inventory_digest="inventory"),
                        {"delivery": {"cleanup": cleanup}, "attestor_signing_key": attestor}))
        operation = "peer.mls.recovery_scope.command.reconcile"
        rows.append(row(operation, {}, {"state": "pending"}))
        for destination, generation in (("old", "0"), ("new", "1")):
            att = dict(intent, destination_service_id=destination, delivery_challenge_base64url=destination, signature=signature)
            delivery = dict(request_digest=request_digest, authorization_digest=digest(att), proof_digest=digest(proof),
                            recipient_service_id="home", governance_station_id=destination, governance_generation=generation,
                            nonce_base64url="nonce", delivery_challenge_base64url=destination, signature=signature)
            rows.append(row(operation, {"attestation": att, "origin_resolution": {"service_id": "home"}},
                            {"cleanup": cleanup, "delivery_attestation": delivery}))
        evidence = {"processes": [{"origin": i} for i in range(6)],
                    "observations": {"exchanges": rows, "accepted_identity_material": [{}, {}, {}]}}
        gate.recovery_handoff(evidence)
        for obj, changes in ((proof, {"remaining_old_leaf_count": 0}), (cleanup, {"state": "removed"}),
                             (proof, {"group_state_event_id": "substituted"}), (proof, {"request_digest": "other"}),
                             (proof, {"inventory_entry_digest": "other"}), (head, {"stream_position": 8}),
                             (attestor, {"verification_method": "other"}), (delivery, {"proof_digest": "other"}),
                             (delivery, {"authorization_digest": "other"}), (delivery, {"recipient_service_id": "other"})):
            with self.subTest(changes=changes), patch.dict(obj, changes), self.assertRaises(ValueError):
                gate.recovery_handoff(evidence)

    def test_altered_or_unbound_native_original_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "native.json"
            path.write_text('{"accepted":true}', encoding="utf-8")
            result = {"evidence_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()}}
            gate.verify_executed_artifact(result, path)
            path.write_text('{"accepted":false}', encoding="utf-8")
            for record in (result, {}):
                with self.assertRaisesRegex(ValueError, "executed artifact"):
                    gate.verify_executed_artifact(record, path)

    def test_registered_resource_paths_match_one_segment_only(self):
        template = "/_arkret/self/security-transactions/{transaction_id}"
        self.assertTrue(gate.matches_registered_path(template, "/_arkret/self/security-transactions/ak:transaction:123"))
        for path in ("/_arkret/self/security-transactions/", "/_arkret/self/security-transactions/a/extra", "/_arkret/self/securityXtransactions/a"):
            self.assertFalse(gate.matches_registered_path(template, path))

    def test_registered_obligations_are_not_native_coverage(self):
        gate.declarations()
        with patch.object(sys, "argv", ["gate"]), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "evidence is required"):
                gate.main()

    def test_duplicate_obligation_cannot_hide_an_uncovered_operation(self):
        document = copy.deepcopy(gate.read(gate.CONTRACTS))
        document["operations"][1] = copy.deepcopy(document["operations"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            gate.declarations(document)

    def test_missing_obligation_is_detected_without_a_copied_scope_counter(self):
        document = copy.deepcopy(gate.read(gate.CONTRACTS))
        document["operations"].pop()
        with self.assertRaisesRegex(ValueError, "omits a current authority requirement"):
            gate.declarations(document)

    def test_changed_recursive_contract_requires_review(self):
        import check_operation_closures as closure
        operation = next(row for row in gate.declarations()["operations"] if row.get("request_schema_ref"))
        reference = operation["request_schema_ref"]
        original = closure.schema_closure
        # The same definition can occur in the request, response and error
        # closures. Mutate it consistently wherever that document is reached.
        nested = next(key for key in original(reference) if key != reference)
        replacement = closure.digest({"type": "null"})
        self.assertNotEqual(original(reference)[nested], replacement)
        def changed(ref):
            resolved = dict(original(ref))
            if nested in resolved:
                resolved[nested] = replacement
            return resolved
        with patch.object(closure, "schema_closure", side_effect=changed):
            rows = closure.operation_closures(closure.load(closure.CONTRACT))
        changed_hash = next(row["sha256"] for row in rows if row["operation"] == operation["operation_id"])
        self.assertNotEqual(operation["operation_closure_sha256"], changed_hash)

    def test_changed_operation_binding_and_unimplemented_case_are_rejected(self):
        for member, replacement in (("path", "/_arkret/wrong"),
                                    ("spec_operation_sha256", "0" * 64),
                                    ("error_mapping_sha256", "0" * 64),
                                    ("success_shape_kind", "empty_response"),
                                    ("native_case", "unimplemented_case")):
            document = copy.deepcopy(gate.read(gate.CONTRACTS))
            document["operations"][0][member] = replacement
            with self.subTest(member=member), self.assertRaises(ValueError):
                gate.declarations(document)

    def test_request_rejection_and_success_without_source_provenance_earn_no_credit(self):
        document = gate.declarations()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "run.log").write_text("test result: ok. 1 passed; 0 failed; 0 ignored;", encoding="utf-8")
            (directory / "sources.json").write_text("{}", encoding="utf-8")
            for exit_code, message in ((101, "execution failed"), (0, "provenance is incomplete")):
                (directory / "result.json").write_text(json.dumps({
                    "exit_code": exit_code, "sources_unchanged": True,
                    "log": "run.log", "source_fence": "sources.json", "command": ["cargo", "test"],
                }), encoding="utf-8")
                with self.subTest(exit_code=exit_code), self.assertRaisesRegex(ValueError, message):
                    gate.evidence_coverage(document, directory, directory / "result.json")

    def test_peer_signal_acknowledgement_alone_is_not_delivery(self):
        for status, body in [(200, ""), (200, "e30"), (204, "")]:
            evidence={"status":status,"response_base64url":body,"before":{},"after":{},"request":{"signals":[]},"received":{},"plaintext_base64url":""}
            with self.subTest(status=status,body=body), self.assertRaises(ValueError):
                gate.peer_signal(evidence,{"exchanges":[]})

    def test_empty_or_unaccepted_material_has_no_domain_proof(self):
        with self.assertRaises((KeyError, ValueError)):
            gate.account_identity_creation({"authority_originals": {}, "observations": {"exchanges": []}})

    def test_private_push_route_revocation_advances_the_same_registered_route_once(self):
        route = {"device_id": "device", "account_id": "account", "push_route": "route"}
        owner = {"kind": "account", "account_id": route["account_id"]}
        active = {"event_id": "first", "kind": "ak.device.push_route", "actor_id": owner,
                  "payload": {**route, "expected_server_revision": "0"}}
        revoked = {**active, "event_id": "second", "payload": {**route, "revoked": True,
                                                              "expected_server_revision": "1"}}
        response = {"revision": "2", "accepted_event_id": "second"}
        original = {"route": {"route_value": revoked["payload"], "revoked": True,
                               "accepted_event_id": "second", "revision": 2},
                    "event_original": {"outcome": response, "envelope": revoked},
                    "shared_events": 0, "stream_commits": 0}
        evidence = {"request": revoked, "registration": {"event": active},
                    "registered": {"push_registration_handle": "registration", "accepted_event_id": "first", "revision": "1"},
                    "unregistration": {"push_registration_handle": "registration", "event": revoked},
                    "response": response, "replay": response, "original": original, "after": original,
                    "device_authorization": {"event": {"actor_id": owner, "payload": {"device_id": "device"}}}}
        gate.actor_private(evidence)
        for mutate in (lambda row: row["response"].update(revision="1"),
                       lambda row: row["unregistration"].update(push_registration_handle="other"),
                       lambda row: row["device_authorization"]["event"]["payload"].update(device_id="other"),
                       lambda row: row["registration"].update(device_id="device"),
                       lambda row: row["registration"]["event"]["payload"].update(push_route="other")):
            changed = copy.deepcopy(evidence)
            mutate(changed)
            with self.assertRaises(ValueError):
                gate.actor_private(changed)

    def test_new_native_acknowledgements_cannot_replace_domain_effects(self):
        for proof in (gate.capture_blob, gate.recovery_handoff, gate.account_policy_recovery, gate.mls_interop,
                      gate.actor_private, gate.mimi_message, gate.watch_current,
                      gate.media_token, gate.peer_invite, gate.peer_keypackage_claims, gate.peer_contacts):
            with self.subTest(proof=proof.__name__), self.assertRaises((KeyError, ValueError)):
                proof({"accepted": True})
        with self.assertRaises((KeyError, ValueError)):
            gate.account_logout({"accepted": {"revoked": True}, "replay": {"revoked": False}}, {})
        with self.assertRaises((KeyError, ValueError)):
            gate.peer_events({"accepted": True}, {"exchanges": []})
        with self.assertRaises((KeyError, ValueError)):
            gate.peer_watch({"accepted": True}, {"exchanges": []})

    def test_cross_station_claim_cannot_use_one_logical_authority(self):
        evidence = {"request": {"service_binding": {"source_id": "same", "destination_id": "same"}}}
        with self.assertRaisesRegex(ValueError, "loopback"):
            gate.peer_keypackage_claims(evidence)

    def test_direct_peer_claim_without_completed_source_relay_is_not_coverage(self):
        request = {"service_binding": {"source_id": "source", "destination_id": "target"}}
        digest = "sha256:" + gate.canonical_digest(request)
        issued = {"claims": []}
        original = {"state": "claimed", "claim_outcome": issued}
        evidence = {"request": request, "source_description": {"service_id": "source"},
                    "destination_description": {"service_id": "target"}, "issued": issued,
                    "recovered": original, "queried": original, "query": {"request_digest": digest},
                    "originals": {"ledger": {"state": "claimed", "outcome": issued, "request_digest": digest}},
                    "observations": {"exchanges": []}}
        for source in ({}, {"state": "claimed", "outcome": issued, "request_digest": digest}):
            evidence["source_original"] = source
            with self.subTest(source=source), self.assertRaisesRegex(ValueError, "completed native claim"):
                gate.peer_keypackage_claims(evidence)

    def test_invite_attempt_times_do_not_replace_immutable_quarantine_and_quota(self):
        event = {"event_id": "invite", "actor_id": {"actor": "sender"}}
        account = {"account": "holder"}
        cell = {"revision": "1", "content": {"quarantine_entries": [{"invite_event_id": "invite",
                 "source_peer_actor_id": event["actor_id"], "account_id": account}]}}
        originals = {"quota": [{"source_digest": "source", "first_admitted_at": "2026-10-26T00:00:00.000Z"}],
                     "cells": [{"account_data_key": "ak.account.holder_quarantine", "payload": cell["content"], "revision": 1}]}
        replies = [{"status": "deferred", "received_at": f"2026-10-26T00:00:0{index}.000Z"} for index in (1, 2)]
        evidence = {"request": {"invite_event": event, "invite_commit": {}, "invite_address": {"account_id": account}},
                    "source": {"event": event, "commit": {}}, "quarantine_original": cell, "quarantine_after": cell,
                    "accepted": replies[0], "replay": replies[1], "before_originals": {"quota": []},
                    "originals": originals, "after_originals": copy.deepcopy(originals),
                    "attempts": [{"started_at": reply["received_at"], "completed_at": reply["received_at"], "response": reply}
                                 for reply in replies]}
        # Component contract only; this grants no executed native authority credit.
        gate.peer_invite(evidence)
        changed = copy.deepcopy(evidence)
        changed["after_originals"]["quota"].append({"source_digest": "second-charge"})
        with self.assertRaisesRegex(ValueError, "charged quota twice"):
            gate.peer_invite(changed)
        changed = copy.deepcopy(evidence)
        changed["replay"]["disclosed_outcome"] = "blocked"
        with self.assertRaisesRegex(ValueError, "opaque peer acknowledgement"):
            gate.peer_invite(changed)
        changed = copy.deepcopy(evidence)
        changed["attempts"][1]["started_at"] = "2026-10-26T00:00:03.000Z"
        with self.assertRaisesRegex(ValueError, "stored admission timestamp"):
            gate.peer_invite(changed)



class PeerEndpointBundleTests(unittest.TestCase):
    def test_only_the_attested_content_address_selects_one_bundle(self):
        bundle = {"account_id": "component"}
        tagged = bytes([1]) + hashlib.sha256(b'{"account_id":"component"}').digest()
        ref = "ak:endpoint_bundle:" + base64.urlsafe_b64encode(tagged).decode("ascii")
        row = {"endpoint_liveness_attestation": {"endpoint_bundle_ref": ref}}
        entry = {"endpoint_bundle_ref": ref, "bundle": bundle}
        keys = {"endpoint_auth_bundles": [entry]}
        self.assertEqual(gate.selected_endpoint_bundle(keys, row), bundle)
        for rows in ([], [entry, entry], [dict(entry, endpoint_bundle_ref="other")],
                     [dict(entry, bundle={"account_id":"other"})]):
            with self.assertRaises(ValueError):
                gate.selected_endpoint_bundle({"endpoint_auth_bundles": rows}, row)
        with self.assertRaises(ValueError):
            gate.selected_endpoint_bundle(keys, dict(row, endpoint_bundle_ref=ref))


class AppletInstallationProofGates(unittest.TestCase):
    """Component-only mutation tests. No process/crypto/native credit exists here."""
    @staticmethod
    def component():
        actor = {"kind":"account","account_id":{"principal_id":"component-human","station_id":"component-station"}}
        scope = {"kind":"realm","realm_id":"component-realm"}
        def original(kind, label, position, payload):
            return {"event":{"kind":kind,"scope_ref":scope,"actor_id":actor,
                             "event_id":"component-event-"+label,"payload":payload},
                    "commit":{"commit_id":"component-commit-"+label,"event_id":"component-event-"+label,
                              "stream_ref":scope,"stream_position":position}}
        reg = original("ak.applet.registration","registration",0,{})
        grant = original("ak.capability.grant","grant",1,{})
        revoke = original("ak.capability.revoke","revoke",2,{"grant_id":"component-grant","expected_commit_id":grant["commit"]["commit_id"]})
        package = {"applet_id":"component-applet","service_id":"component-service","registration_epoch":"component-epoch","package_digest":"component-package","requested_scopes":["ak.call.record"],
                   "webhook_signature_policy":{"key_ref":"component-service#key"}}
        grant["event"]["payload"]={"grant":{"issuer_actor_id":actor,"subject":{"kind":"service","service_id":"component-service"},
            "actions":["ak.call.record"],"resources":[scope],"constraints":[{"constraint_kind":"authority_control","constraint_subkind":"applet_authority",
            "applet_id":"component-applet","executed_by":{"kind":"service","service_id":"component-service"},"registration_epoch":"component-epoch"}]}}
        basis = {"effective_scope":scope,"install_actor_id":actor,"target_station_id":"component-station",
                 "applet_id":"component-applet","service_id":"component-service","package_digest":"component-package",
                 "approval_request":{},"actor_policy":{},"e2ee_policy":{},"widget_policy":{},
                 "registration_event":reg["event"],"capability_grant_events":[grant["event"]]}
        install_plan = {"applet_id":basis["applet_id"], "package_digest":basis["package_digest"]}
        request = {"applet_package":package,"authoring_request_basis":basis,"plan_digest":"sha256:"+gate.canonical_digest(install_plan)}
        install = {"install_handle":"component-install","applet_id":"component-applet","service_id":"component-service",
                   "registration_event_id":reg["event"]["event_id"],"registration_epoch":"component-epoch",
                   "capability_grant_ids":["component-grant"],"effective_status":"installed"}
        def snap(status, committed):
            grant_status = "active" if status=="installed" else "revoked"
            return {"installations":[{"record":{"install_handle":"component-install","status":status,"effective_scope":scope,"owner_actor_id":actor,
                        "target_station_id":"component-station","install_body_digest":"sha256:"+gate.canonical_digest(request)}}],
                    "sources":[{"install_handle":"component-install","grant_id":"component-grant","registration_event_ref":reg["event"]["event_id"],
                                "realm_id":"component-realm","applet_id":"component-applet","service_id":"component-service"}],
                    "grants":[{"grant_id":"component-grant","status":grant_status,"current_commit_id":(grant if status=="installed" else revoke)["commit"]["commit_id"]}],
                    "committed":committed,"events":[x["event"] for x in committed],
                    "quota_counters":[],"quota_buckets":[],"quota_consumptions":[]}
        before = {"installations":[],"sources":[],"grants":[],"committed":[],"events":[],"quota_counters":[],"quota_buckets":[],"quota_consumptions":[]}
        installed = snap("installed",[reg,grant]); revoked = snap("revoked",[reg,grant,revoke])
        registration_ref = {"event_id":reg["event"]["event_id"],"commit_id":reg["commit"]["commit_id"],"stream_ref":scope,"stream_position":0}
        def material(active):
            return {"applet_id":"component-applet","service_id":"component-service","effective_scope":scope,"registration":reg,"grant_events":[grant],
                    "current_binding":({"status":"active","registration_ref":registration_ref,"registration_epoch":"component-epoch","service_id":"component-service"} if active else {"status":"inactive"})}
        fences = [{"registration_event_id": reg["event"]["event_id"], "fence_scope": "runtime"}]
        plan = {"registration_event_id":reg["event"]["event_id"],"planned_fence_refs":fences,"capability_revocations":[{"grant_id":"component-grant","expected_commit_id":grant["commit"]["commit_id"]}],"membership_removals":[],"widget_token_refs":[]}
        revoke_request = {"revoke_plan_digest":"sha256:"+gate.canonical_digest(plan),"capability_revoke_events":[{"event":revoke["event"]}],"membership_state_events":[]}
        head = {"commit_id":revoke["commit"]["commit_id"],"stream_ref":scope,"stream_position":2}
        outcome = {"revoke_plan_digest":revoke_request["revoke_plan_digest"],"effective_stream_head":head,
                   "capability_revoke_commit_refs":[dict(head, event_id=revoke["event"]["event_id"])],
                   "membership_state_commit_refs":[], "applied_fence_refs":fences, "revoked_widget_token_ids":[]}
        evidence = {"realm_id":"component-realm","station_id":"component-station","actor_id":actor,"package":package,
                    "service_resolution":{"service_id":"component-service","service_kind":"applet_service","method_history_evidence":{"component_only":True}},
                    "install_request":request,"installed":install,"install_replay":install,"old_install_replay":install,"install_key":"component-install-key",
                    "registration":reg,"grant":grant,"revoke":revoke,
                    "snapshots":{"before":before,"after_preview":before,"installed":installed,"install_replay":installed,"revoke_preview":installed,"revoked":revoked,"after_replays":revoked},
                    "material_request":{"effective_scope":scope,"grant_ids":["component-grant"]},"active":material(True),"inactive":material(False),"still_inactive":material(False),
                    "revoke_preview_request":{"component":"preview"},"revoke_preview":{"revoke_plan":plan},"revoke_request":revoke_request,"revoke_key":"component-revoke-key",
                 "revoked":outcome,"revoke_replay":outcome,"invalid_material_signature":{"status":401,"problem":{"status":401,"type":"https://arkret.org/problems/signature_invalid","reason_code":"http_signature_invalid"}}}
        exchanges = []
        def exchange(operation, body, response, status=200, headers=None):
            raw = json.dumps(body,sort_keys=True,separators=(",",":")).encode()
            h = dict(headers or {})
            if operation=="ak.edge.applet.authority_material.read.resolve.v1":
                h.update({"source-service-id":"component-service","destination-service-id":"component-station",
                          "signature-input":'sig1=();keyid="component-service#key"',"signature":"component-only-not-crypto-proof",
                          "content-digest":"sha-256=:"+base64.b64encode(hashlib.sha256(raw).digest()).decode()+":"})
            response_bytes = json.dumps(response).encode()
            exchanges.append({"method":"POST","url":"https://station.test/" + operation,
                              "decoded_response_bytes_base64url":base64.urlsafe_b64encode(response_bytes).decode().rstrip("="),
                              "operation_id":operation,"request_body":body,"response_body":response,"response_status":status,
                              "explicit_request_headers":h,"request_json_base64url":base64.urlsafe_b64encode(raw).decode().rstrip("=")})
        intent = {k:copy.deepcopy(v) for k,v in basis.items() if k not in {"registration_event","capability_grant_events"}}
        exchange("ak.self.applet.install.read.preview.v1",{"install_intent":intent,"applet_package":copy.deepcopy(package)},{"plan":install_plan})
        operation = "ak.self.applet.command.install.v1"
        evidence["recovery_key"] = "recovery"
        installed["idempotency"] = []
        recovered = dict(installed, idempotency=[{"idempotency_key":"recovery", "response_body":install,
            "response_status":200, "request_hash":"sha256:"+gate.canonical_digest(request)}])
        transfer = original("ak.realm.owner.transfer","transfer",3,
            {"patch":{"controller_actor_id":{"kind":"account","account_id":{"principal_id":"successor"}}}})
        moved = dict(revoked, committed=revoked["committed"]+[transfer])
        evidence["transfer"] = transfer
        evidence["snapshots"].update(recovered=recovered, revoke_preview=recovered, transferred=moved, after_denial=moved)
        exchange(operation, request, {"type":"https://arkret.org/problems/capability_denied", "status":403,
            "reason_code":"applet_registration_unauthorized"}, 403, {"idempotency-key":"recovery"})
        evidence["denied"] = exchanges.pop()
        for key in [evidence["install_key"], evidence["install_key"], "recovery", evidence["install_key"], "recovery"]:
            exchange(operation, request, install, headers={"idempotency-key":key})
        def rejected(key, body, reason):
            code = "failed_precondition" if reason else "duplicate_conflict"
            problem = {"type":"https://arkret.org/problems/"+code, "status":409}
            if reason:
                problem["reason_code"] = reason
                problem["recovery_class"] = "resync_state_and_rebase"
            exchange(operation, body, problem, 409, {"idempotency-key":key})
            return exchanges.pop()
        wrong = dict(request, plan_digest="sha256:"+gate.canonical_digest("different plan"))
        evidence["install_conflict"] = rejected(evidence["install_key"], wrong, None)
        evidence["revision_errors"] = []
        for revision, reason in [(None, "commit_revision_mismatch"), (reg["commit"]["commit_id"], "applet_install_plan_mismatch")]:
            attempt = copy.deepcopy(wrong)
            event = attempt["authoring_request_basis"]["registration_event"]
            event["event_id"] = "probe-"+reason
            event["payload"]["expected_commit_id"] = revision
            evidence["revision_errors"].append(rejected(reason, attempt, reason))
        evidence["after_fence"] = rejected("fenced", request, "commit_revision_mismatch")
        evidence["active_probe"] = dict(material(True), grant_events=[], current_states=[])
        evidence["inactive_probe"] = dict(material(False), grant_events=[], current_states=[])
        del evidence["inactive_probe"]["registration"]
        for name in ["active", "active_probe", "inactive", "inactive_probe", "still_inactive"]:
            body = {"effective_scope": scope, "grant_ids": []} if name.endswith("_probe") else evidence["material_request"]
            exchange("ak.edge.applet.authority_material.read.resolve.v1", body, evidence[name])
        exchange("ak.self.applet.revoke.read.preview.v1",evidence["revoke_preview_request"],evidence["revoke_preview"])
        for _ in range(2):exchange("ak.self.applet.command.revoke.v1",revoke_request,outcome,headers={"idempotency-key":"component-revoke-key"})
        exchange("ak.self.applet.command.revoke.v1", dict(revoke_request, revoke_plan_digest="sha256:" + gate.canonical_digest("different plan")),
                 {"type":"https://arkret.org/problems/duplicate_conflict"}, 409, {"idempotency-key":"component-revoke-key"})
        evidence["revoke_conflict"] = exchanges.pop()
        evidence["observations"]={"exchanges":exchanges}
        # Keep each snapshot/response independent so a single mutation cannot
        # accidentally repair the linked value it is meant to falsify.
        return json.loads(json.dumps(evidence))

    def test_applet_installation_component_bindings_and_all_five_real_exchange_requirements(self):
        evidence=self.component()
        gate.applet_installations(evidence)
        operations={x["operation_id"] for x in evidence["observations"]["exchanges"]}
        self.assertEqual(len(operations),5)
        for operation in operations:
            changed=copy.deepcopy(evidence)
            changed["observations"]["exchanges"]=[x for x in changed["observations"]["exchanges"] if x["operation_id"]!=operation]
            with self.subTest(operation=operation),self.assertRaises(ValueError):gate.applet_installations(changed)

    def test_applet_probe_rejects_missing_original_and_revoked_disclosure(self):
        for change in (
            lambda e: e["active_probe"].pop("registration"),
            lambda e: e["inactive_probe"].update(registration=e["registration"]),
            lambda e: e["inactive_probe"].update(registration=None),
            lambda e: e["active_probe"].update(grant_events=[e["grant"]]),
        ):
            evidence = self.component()
            change(evidence)
            with self.assertRaisesRegex(ValueError, "installation probe"):
                gate.applet_installations(evidence)

    def test_applet_install_rejects_current_row_disclosure_and_wrong_recovery(self):
        for index, field in [(0, "current_registration"), (0, "detail"), (1, "recovery_class")]:
            evidence = self.component()
            row = evidence["revision_errors"][index]
            problem = row["response_body"]
            problem[field] = ("fail_terminal_no_retry" if field == "recovery_class" else
                              evidence["registration"]["commit"]["commit_id"])
            raw = json.dumps(problem).encode()
            row["decoded_response_bytes_base64url"] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
            with self.assertRaisesRegex(ValueError, "CAS/plan refusal"):
                gate.applet_installations(evidence)

    def test_applet_install_recovery_requires_distinct_keys_cas_and_fence(self):
        for tamper in [
            lambda x: x.update(recovery_key=x["install_key"]),
            lambda x: x["revision_errors"].reverse(),
            lambda x: x["revision_errors"].pop(),
            lambda x: x["revision_errors"][0]["explicit_request_headers"].update({"idempotency-key":"recovery"}),
            lambda x: x["revision_errors"][1].update(request_json_base64url="e30"),
            lambda x: x["after_fence"].update(decoded_response_bytes_base64url="e30"),
            lambda x: x["install_conflict"].update(response_status=200),
            lambda x: x["denied"].update(response_status=409),
            lambda x: x["transfer"]["event"]["payload"]["patch"].update(controller_actor_id=x["actor_id"]),
            lambda x: x["snapshots"]["after_denial"].update(events=[]),
            lambda x: x["snapshots"]["recovered"]["idempotency"].clear(),
        ]:
            evidence = self.component()
            tamper(evidence)
            with self.assertRaises(ValueError):
                gate.applet_installations(evidence)

    def test_applet_revoke_conflict_requires_separate_matching_originals(self):
        evidence = self.component()
        for mutate in (
            lambda x: x.pop("revoke_conflict"),
            lambda x: x["observations"]["exchanges"].append(x["revoke_conflict"]),
            lambda x: x["revoke_conflict"].update(response_status=200),
            lambda x: x["revoke_conflict"].update(method="GET"),
            lambda x: x["revoke_conflict"].update(url="https://other.test/revoke"),
            lambda x: x["revoke_conflict"]["explicit_request_headers"].update({"idempotency-key":"other"}),
            lambda x: x["revoke_conflict"]["request_body"].update(revoke_plan_digest="other"),
            lambda x: x["revoke_conflict"].update(request_json_base64url="e30"),
            lambda x: x["revoke_conflict"].update(decoded_response_bytes_base64url="e30"),
            lambda x: x["revoke_conflict"]["response_body"].update(type="other"),
        ):
            changed = copy.deepcopy(evidence)
            mutate(changed)
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises(ValueError):
                gate.applet_installations(changed)

    def test_applet_source_instance_original_current_and_replay_mutations_refuse(self):
        evidence=self.component()
        changes=[
            lambda x:x["observations"]["exchanges"][0]["response_body"]["plan"].update(package_digest="other-package"),
            lambda x:x["snapshots"]["installed"]["sources"][0].update(install_handle="other-instance"),
            lambda x:x["snapshots"]["revoked"]["grants"][0].update(status="active"),
            lambda x:x["snapshots"]["after_replays"]["events"].append({"unexpected":"queued"}),
            lambda x:x["inactive"]["current_binding"].update(status="active"),
            lambda x:x["grant"]["commit"].update(commit_id="other-original"),
            lambda x:x["revoke_request"]["capability_revoke_events"][0]["event"]["payload"].update(expected_commit_id="other-cid"),
            lambda x:x["revoked"].update(status="in_progress"),
            lambda x:x["snapshots"]["after_preview"]["events"].append({"unexpected":"preview-effect"}),
            lambda x:x["observations"]["exchanges"][1]["explicit_request_headers"].update({"idempotency-key":"new-key"}),
            lambda x:next(row for row in x["observations"]["exchanges"] if row["operation_id"] == "ak.edge.applet.authority_material.read.resolve.v1")["explicit_request_headers"].update({"source-service-id":"borrowed-station"}),
            lambda x:x["invalid_material_signature"].update(status=200),
            lambda x:x["invalid_material_signature"]["problem"].update(type="https://arkret.org/problems/invalid_request"),
            lambda x:x["invalid_material_signature"]["problem"].pop("reason_code"),
        ]
        for mutate in changes:
            changed=copy.deepcopy(evidence); mutate(changed)
            with self.subTest(mutation=changes.index(mutate)),self.assertRaises(ValueError):gate.applet_installations(changed)


def push_gateway_component_fixture():
    # Structural oracle input only. No producer is launched and no component
    # value, fake signature or receipt here can earn native operation credit.
    source, other, destination, device = "component-A", "component-B", "component-G", "component-device"
    method, did = "did:key:component-gateway#receipt", "did:key:component-gateway"
    request = {"push_registration_handle":"registration_component_0000000000","push_target_id":"component-target",
               "state":"active","push_key":"component-provider-token","app_id":"org.arkret.native-push","visible_notification_opted_in":False}
    def response(body):
        receipt = {key:body[key] for key in ("push_registration_handle","push_target_id","state")}
        receipt.update(request_digest="sha256:"+gate.canonical_digest(body),source_station_id=source,destination_gateway_id=destination,
                       stored_at="2026-11-16T00:00:00.000Z",proof={"verification_method":method,"audience":source,
                       "created_at":"2026-11-16T00:00:00.000Z","signature":"A"*86})
        return {"receipt":receipt}
    accepted = response(request)
    original = {"state":{"id":did,"assertionMethod":[method]}}
    gateway_process = {"origin":"https://127.0.0.1:1234","component":"not-a-native-process"}
    gateway = {"gateway_resolution":{"service_id":destination,"service_kind":"push_gateway",
               "method_history_evidence":{"log_entries":[copy.deepcopy(original)]},"normalized_did_document":{"did":did}},
               "gateway_history":{"did":did,"entries":[copy.deepcopy(original)]},
               "onboarded_station_resolution":{"service_id":source},"process":gateway_process}
    initial = {"gateway_registrations":[],"push_devices":[],"push_registration_handoff_intents":[],
               "canonical_events":[{"component":"event-original"}],"stream_commits":[{"component":"commit-original"}],
               "pcr_device_authorization_current_states":[{"component":"actual-selector-placeholder"}]}
    installed = copy.deepcopy(initial)
    installed["gateway_registrations"] = [{"source_station_id":source,"push_registration_handle":request["push_registration_handle"],
        "push_target_id":request["push_target_id"],"state":"active",
        "request_digest":accepted["receipt"]["request_digest"],"receipt_json":json.dumps(accepted["receipt"]),"route_ciphertext":"component-opaque-ciphertext"}]
    installed["push_registration_handoff_intents"] = [{"source_station_id":source,"push_registration_handle":request["push_registration_handle"],
        "request_digest":accepted["receipt"]["request_digest"],"receipt":copy.deepcopy(accepted["receipt"]),"status":"receipt_verified",
        "destination_gateway_id":destination,"canonical_request":"\\x"+"ab"*(40+len(json.dumps(request,sort_keys=True,separators=(",", ":")).encode()))}]
    installed["push_devices"] = [{"public_handoff":True,"device_id":device,"payload":{
        "push_registration_handle":request["push_registration_handle"],"push_target_id":request["push_target_id"]}}]
    notify = {"push_target_id":request["push_target_id"],"wakeup_kind":"message","devices":[{"push_registration_handle":request["push_registration_handle"]}]}
    notified = {"push_target_id":request["push_target_id"],"outcomes":[{"push_registration_handle":request["push_registration_handle"],"gateway_status":"accepted"}]}
    provider_body = {"push_key_hash":"pkh_" + hashlib.blake2s(request["push_key"].encode()).hexdigest()[:12], "app_id":"org.arkret.native-push","push_target_id":request["push_target_id"],"wakeup_kind":"message"}
    encoded = lambda value:base64.b64encode(json.dumps(value,sort_keys=True,separators=(",", ":")).encode()).decode()
    provider = {"deployment":"explicit_operator_connect_proxy","declared_provider_url":"https://1.1.1.1/deliver/wakeup",
                "connect_observations":[{"accepted":True,"request":"CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\n"}],
                "provider_received":[{"method":"POST","uri":"/deliver/wakeup",
                                      "raw_body_base64":encoded(provider_body),"body":provider_body}]}
    gateway["provider"] = copy.deepcopy(provider)
    revoked = {field:request[field] for field in ("push_registration_handle","push_target_id")} | {"state":"revoked"}
    revoked_response = response(revoked)
    terminal = copy.deepcopy(installed)
    terminal["gateway_registrations"][0].update(state="revoked",route_ciphertext=None,revocation_receipt_json=json.dumps(revoked_response["receipt"]))
    changed = copy.deepcopy(request)
    changed["push_key"] = "different-provider-token"
    problem = {"type":"https://arkret.org/problems/duplicate_conflict","status":409}
    denied = {"type":"https://arkret.org/problems/unauthenticated","status":401}
    rejected = {"push_target_id":request["push_target_id"],"outcomes":[{"push_registration_handle":request["push_registration_handle"],"gateway_status":"rejected","reason_code":"push_target_unknown"}]}
    account = {"principal_id": "component-owner", "station_id": source}
    event = {"kind": "ak.device.push_route", "event_id": "component-event",
             "actor_id": {"kind": "account", "account_id": account},
             "payload": {"account_id": account, "device_id": device, "push_gateway_id": destination,
                         "expected_server_revision": "0"}}
    value = {"source_station":source,"other_station":other,"device":device,"gateway":gateway,
             "accepted_request":request,"accepted":accepted,"registered":{key:request[key] for key in ("push_registration_handle","push_target_id")} |
                 {"accepted_event_id": event["event_id"], "revision": "1"},
             "historical_receipt":copy.deepcopy(accepted),
             "registration":{key:request[key] for key in ("push_key","app_id")}|{"event":event,"request_id":"ak:request:01964137-0000-7000-8000-000000000001"},"initial":initial,"installed":installed,
             "after_replay":copy.deepcopy(installed),"after_changed":copy.deepcopy(installed),"after_notify":copy.deepcopy(installed),
             "replay":copy.deepcopy(accepted),"notify":notify,"notified":notified,"duplicate":copy.deepcopy(notified),"notify_key":"component-notify-key",
             "provider_after_notify":copy.deepcopy(provider),"provider_after_duplicate":copy.deepcopy(provider),
             "wrong_before":copy.deepcopy(installed),"wrong_after":copy.deepcopy(installed),
             "revoked":revoked,"revoked_response":revoked_response,"after_revoke":terminal,"after_revive":copy.deepcopy(terminal),
             "revoked_notify":rejected,"processes":[{"component":str(index)} for index in range(4)]+[gateway_process],
             "observations":{"issuer_bindings":[{"component":"A"},{"component":"B"}],"exchanges":[]}}
    def actual(name, operation, body, result, status=200, sender=source):
        path = "/_arkret/edge/push/registrations/apply" if operation == "ak.edge.push.registration.command.apply.v1" else "/_arkret/edge/push/notify"
        url = gateway_process["origin"] + path
        headers = {"host":"127.0.0.1:1234","source-service-id":sender,
                   "destination-service-id":destination,"signature":f"component-signature-{name}",
                   "signature-input":f"component-signature-input-{name}"}
        if operation.endswith("notify.v1"):
            headers["idempotency-key"] = value["notify_key"]
        ingress = {"public_target":url,"private_request_target":url,"method":"POST","request_headers":[[key,base64.b64encode(item.encode()).decode()] for key,item in headers.items()],
                   "received_at":"2026-11-16T00:00:00.000Z","observed_at":"2026-11-16T00:00:41.000Z",
                   "request_body_base64":encoded(body),"response_body_base64":encoded(result),"response_status":status}
        value[name] = [{"ingress":ingress,"request":copy.deepcopy(body),"response":copy.deepcopy(result),"status":status}]
        if 200 <= status < 300:
            value["observations"]["exchanges"].append({"operation_id":operation,"request_body":copy.deepcopy(body),"response_body":copy.deepcopy(result),
                "url":url,"response_status":status,"explicit_request_headers":copy.deepcopy(headers),"observed_at":ingress["received_at"]})
    apply, wakeup = "ak.edge.push.registration.command.apply.v1", "ak.edge.push.command.notify.v1"
    actual("apply",apply,request,accepted)
    actual("replay_exchange",apply,request,accepted)
    actual("changed_exchange",apply,changed,problem,409)
    actual("notify_exchange",wakeup,notify,notified)
    actual("duplicate_exchange",wakeup,notify,notified)
    actual("wrong_exchange",wakeup,notify,denied,401,other)
    actual("revoke_exchange",apply,revoked,revoked_response)
    actual("revive_exchange",apply,request,accepted)
    actual("revoked_notify_exchange",wakeup,notify,rejected)
    return value


class NativePushGatewayProofGates(unittest.TestCase):
    def test_component_shape_is_accepted_without_any_native_execution_credit(self):
        gate.push_gateway(push_gateway_component_fixture())

    def test_registration_device_and_gateway_come_from_the_accepted_event(self):
        for mutate in (
                lambda value: value["registration"].update(device_id=value["device"]),
                lambda value: value["registration"]["event"]["payload"].update(device_id="another"),
                lambda value: value["registration"]["event"]["payload"].update(push_gateway_id="another"),
                lambda value: value["registered"].update(accepted_event_id="another"),
                lambda value: value["registered"].update(revision="2")):
            value = push_gateway_component_fixture()
            mutate(value)
            with self.assertRaises(ValueError):
                gate.push_gateway(value)

    def test_http2_authority_is_the_original_public_uri_without_a_synthetic_host_header(self):
        value = push_gateway_component_fixture()
        # HTTP/2 carries authority in its pseudo-header/URI. Preserve that
        # actual representation instead of inventing a received Host header.
        for name in ("apply","replay_exchange","changed_exchange","notify_exchange","duplicate_exchange",
                     "wrong_exchange","revoke_exchange","revive_exchange","revoked_notify_exchange"):
            value[name][0]["ingress"]["request_headers"] = [[key,item] for key,item in value[name][0]["ingress"]["request_headers"] if key != "host"]
        for exchange in value["observations"]["exchanges"]:
            exchange["explicit_request_headers"].pop("host")
        gate.push_gateway(value)

    def test_ack_or_cache_cannot_replace_the_actual_authority_provider_or_immutable_receipt(self):
        def change_tenant(value):
            value["installed"]["gateway_registrations"][0]["source_station_id"] = "other-tenant"
        def remove_provider(value):
            value["provider_after_notify"]["provider_received"] = []
        def double_dispatch(value):
            value["provider_after_notify"]["provider_received"] *= 2
        def plaintext_route(value):
            value["installed"]["gateway_registrations"][0]["route_ciphertext"] = value["accepted_request"]["push_key"]
        def rewrite_receipt(value):
            receipt = json.loads(value["installed"]["gateway_registrations"][0]["receipt_json"])
            receipt["proof"]["signature"] = "changed-original-signature"
            value["installed"]["gateway_registrations"][0]["receipt_json"] = json.dumps(receipt)
        def change_canonical_request(value):
            value["installed"]["push_registration_handoff_intents"][0]["canonical_request"] = "\\x00"
        def lose_source_identity(value):
            value["registered"].pop("push_registration_handle")
        def swap_private_target(value):
            value["apply"][0]["ingress"]["private_request_target"] = "http://127.0.0.1:1234/_arkret/edge/push/registrations/apply"
        def mutate_actual_bytes(value):
            value["apply"][0]["ingress"]["request_body_base64"] = base64.b64encode(b"{}").decode()
        def borrow_other_station(value):
            value["other_station"] = value["source_station"]
        def revive_terminal(value):
            value["after_revoke"]["gateway_registrations"][0]["route_ciphertext"] = "reanimated-route"
        def substitute_cache_key(value):
            value["notify_key"] = "another-key"
        def leak_private_body(value):
            value["provider_after_notify"]["provider_received"][0]["body"]["actor_id"] = "private-account"
        def substitute_native_subject(value):
            value["gateway"]["gateway_history"]["did"] = "did:webvh:zOther:other.example"
        def lose_native_gateway(value):
            value["gateway"]["gateway_history"]["entries"] = []
        def substitute_response_time(value):
            value["observations"]["exchanges"][0]["observed_at"] = value["apply"][0]["ingress"]["observed_at"]
        for mutate in (change_tenant, remove_provider, double_dispatch, plaintext_route, rewrite_receipt, change_canonical_request,
                       lose_source_identity, swap_private_target, mutate_actual_bytes, borrow_other_station, revive_terminal,
                       substitute_cache_key, leak_private_body, substitute_native_subject, lose_native_gateway, substitute_response_time):
            value = push_gateway_component_fixture()
            mutate(value)
            with self.subTest(mutation=mutate.__name__), self.assertRaises((ValueError, KeyError, IndexError, TypeError)):
                gate.push_gateway(value)


if __name__ == "__main__":
    unittest.main()
