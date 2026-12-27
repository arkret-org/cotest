"""Issuer ledger shape tests only. Synthetic examples do not earn native coverage."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_native_operation_contracts as gate


def sha(data):
    return hashlib.sha256(data).hexdigest()


class SessionIssuerProof(unittest.TestCase):
    def check_operation(self, phase, request, intent, identity, wrong_intent):
        body = {"status": "ok"}
        ledger = {"canonical_intent": "\\x" + b"sg1:sealed".hex(), "request_identity": identity,
                  "canonical_intent_digest": "\\x" + sha(intent), "outcome_digest": "\\x" + sha(b'{"status":"ok"}')}
        gate.session_issuer_operation(phase, ledger, request, "holder", body)
        for field, value in (("canonical_intent_digest", "\\x" + sha(wrong_intent)),
                             ("canonical_intent", "\\x" + intent.hex()),
                             ("request_identity", identity + "x"),
                             ("outcome_digest", "\\x" + sha(b'{}'))):
            with self.subTest(phase=phase, field=field), self.assertRaises(ValueError):
                gate.session_issuer_operation(phase, {**ledger, field: value}, request, "holder", body)
        with self.assertRaises(ValueError):
            gate.session_issuer_operation(phase, ledger, request, "other", body)
        return ledger, body

    def test_issue_binds_handoff_identity_and_holder_wrapper(self):
        signed = (b'{"accepted_device_possession_proof":{"account_id":"account","holder_jkt":"holder",'
                  b'"request_id":"request","signature":"test"}}')
        identity = b'{"account_id":"account","proof_kind":"account_handoff","request_id":"request"}'
        intent = b'{"holder_jkt":"holder","request":' + signed + b'}'
        self.check_operation("issued", json.loads(signed), intent, "sha256:" + sha(identity), signed)

    def test_refresh_binds_exact_signed_body_and_domain_prefixed_replay_key(self):
        signed = (b'{"accepted_device_possession_proof":{"holder_jkt":"holder",'
                  b'"predecessor_session_grant_ref":{"id":"prior"},"signature":"test"},'
                  b'"audience_id":"station","device_id":"device"}')
        prefix = "refresh:prior:sha256:"
        request = json.loads(signed)
        identity = prefix + sha(b"ak.session_grant_refresh.request.v1\n" + signed)
        wrapped = b'{"holder_jkt":"holder","request":' + signed + b'}'
        ledger, body = self.check_operation("refreshed", request, signed, identity, wrapped)
        for wrong in (prefix + sha(signed), identity.replace("prior", "other")):
            with self.assertRaises(ValueError):
                gate.session_issuer_operation("refreshed", dict(ledger, request_identity=wrong), request, "holder", body)
        # A changed signature with a recomputed storage hash cannot reuse the original replay key.
        request["accepted_device_possession_proof"]["signature"] = "changed"
        ledger["canonical_intent_digest"] = "\\x" + sha(signed.replace(b'"test"', b'"changed"'))
        with self.assertRaises(ValueError):
            gate.session_issuer_operation("refreshed", ledger, request, "holder", body)


if __name__ == "__main__":
    unittest.main()
