"""Check the signed descriptor and the exact durable results from both Stations."""
from datetime import datetime
from urllib.parse import urlsplit

OPERATIONS = ["ak.peer.agent.action_request.command.settle.v1",
              "ak.self.agent.action_request.command.settle.v1",
              "ak.self.agent.action_request.read.list.v1"]


def check(e, *, require, decode, digest):
    require(e["case"] == "agent_action_requests" and e["scope"] == OPERATIONS,
            "unexpected Agent action request scope")
    processes, h, g = e["processes"], e["home"], e["governor"]
    require(len(processes) == 4 and len({p["pid"] for p in processes}) == 4 and h != g,
            "two independent native Accounts and Stations are required")
    home, governor = [urlsplit(processes[k]["origin"]).netloc for k in (1, 3)]
    require(home != governor, "reused Station origin")
    o, event = e["originals"], e["request_event"]
    a, d, payload = o["home_attestation"], o["home_terminal"], event["payload"]
    descriptor = {k: payload[k] for k in ("request_id", "request_canonical_digest", "proposed_action")}
    descriptor["target_descriptor"] = payload["target"]
    require(set(a) == {"home_station_id", "controller_account_id", "agent_id", "target_realm_id",
                       "request_event_id", "descriptor_digest", "request_expires_at", "verification_method", "signature"}
            and a["descriptor_digest"] == "sha256:" + digest(descriptor), "invalid Home descriptor commitment")
    require(a == o["governor_attestation"] and d == o["governor_terminal"] and
            a["home_station_id"] == h == a["controller_account_id"]["station_id"] and
            a["signature"] and a["verification_method"] and event["kind"] == "ak.agent.action_request" and
            event["event_id"] == a["request_event_id"] == d["request_event_id"] and
            o["request"] == payload and all(payload[k] == a[k] for k in
                ("agent_id", "controller_account_id")) and
            descriptor["request_canonical_digest"] == "sha256:" + digest(e["proposal"]) and
            descriptor["proposed_action"] == e["proposal"]["action"] == "ak.message.create" and
            descriptor["target_descriptor"] == payload["target"] == e["proposal"]["target"] and
            a["target_realm_id"] == payload["target"]["realm_id"] and
            a["request_expires_at"] == payload["expires_at"],
            "home descriptor changed its private request or governor original")
    require(d["decision"] == "closed_expired" and set(d) == {"decision", "committed_at", "request_event_id"} and
            datetime.fromisoformat(d["committed_at"].replace("Z", "+00:00")) >
            datetime.fromisoformat(a["request_expires_at"].replace("Z", "+00:00")),
            "non-terminal or premature Agent request settlement")
    require(e["denial"]["status"] == 404 and e["denial"]["type"] == "https://arkret.org/problems/not_found",
            "foreign controller did not receive an opaque not-found response")
    submits = [x for x in e["observations"]["exchanges"]
               if x["operation_id"] == "ak.self.actor_private_events.command.submit.v1" and
               x["request_body"] == event]
    require(len(submits) == 1 and submits[0]["response_body"]["accepted_event_id"] == event["event_id"]
            and decode(submits[0]["request_json_base64url"]) == event,
            "missing native Agent private submission")
    rows = [x for x in e["observations"]["exchanges"] if x["operation_id"] in OPERATIONS]
    require([sum(x["operation_id"] == op for x in rows) for op in OPERATIONS] == [1, 2, 2],
            "missing peer replay, self settlement, self replay or pending list")
    proofs = set()
    pages = []
    for x in rows:
        peer, listing = x["operation_id"] == OPERATIONS[0], x["operation_id"] == OPERATIONS[2]
        target, headers = urlsplit(x["url"]), x["explicit_request_headers"]
        path = "/_arkret/" + ("peer" if peer else "self") + "/agent-action-requests"
        require(target.scheme == "https" and target.netloc == (governor if peer else home) and
                target.path == (path if listing else path + "/settle") and not target.query and
                x["method"] == ("GET" if listing else "POST") and x["response_status"] == 200 and
                decode(x["decoded_response_bytes_base64url"]) == x["response_body"],
                "Agent operation did not reach the correct native Station")
        if peer:
            require(headers["source-service-id"] == h and headers["destination-service-id"] == g and
                    all(headers.get(k) for k in ("signature", "signature-input", "content-digest")),
                    "missing signed H to G settlement")
        else:
            require(headers["authorization"].startswith("DPoP ") and headers["dpop"] and
                    headers["dpop"] not in proofs, "missing or recycled controller device proof")
            proofs.add(headers["dpop"])
        if listing:
            pages.append(x["response_body"]["requests"])
            require(x["response_body"]["subscribe_after_cursor"], "missing pending list resume cursor")
        else:
            expected = {"attestation": a} if peer else {"agent_id": a["agent_id"], "request_id": descriptor["request_id"]}
            require(decode(x["request_json_base64url"]) == x["request_body"] == expected and
                    x["response_body"] == d, "settlement or replay changed signed descriptor or terminal")
    require(pages == [[{"attestation": a, "descriptor": descriptor}], [{"attestation": a, "descriptor": descriptor, "terminal_decision": d}]],
            "pending or settled controller list leaked or changed a request")
