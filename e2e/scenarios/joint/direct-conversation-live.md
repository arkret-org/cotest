# Same-server Direct Conversation recovery

Live joint regression using two isolated Coauth accounts, the real Inkson client,
and Coland. Contact request/accept uses the signed protocol helper; conversation
creation, MLS preparation, message sends, reloads, and history rendering use Inkson.
Three independent tests cover ordinary initialization, interrupted acknowledgement,
and a founder sending while the peer device is offline.
All three require bidirectional plaintext delivery, readable history after reload, another
post-reload message, and both participants' encrypted presence to become online.

1. Establish an accepted direct-message Contact and open the same conversation on both clients.
2. Hold KeyPackage consume after Welcome delivery. In the offline case, hold claim before the Add.
3. While claim is held, verify that the founder cannot send at epoch zero.
   When only consume is held, verify that the first accepted pair Commit already permits
   the founder to send participant ciphertext at the installed epoch.
4. Remove the transport fault and reload both clients; require the same Realm/Strand and enabled composers.
5. After the peer joins, disconnect its device again, send another message, then
   require plaintext delivery on reconnect. Exchange messages in both directions.
6. Reload both clients, verify every authorized message and send another message.
7. Check each peer's encrypted presence independently with soft assertions; failures
   still fail the test, but do not prevent the message assertions from executing.
8. Reject invalid source proofs, missing receipt-retained Seals, and cryptographically
   rejected response records. Interrupted/offline cases additionally require a
   fetched secret chunk's exact record digest in a successful `installed` ack;
   a manifest acknowledgement or visible optimistic message alone does not pass.

No response is mocked as successful, no binding is inserted into storage, and no
ordinary Realm capability grant is injected to authorize the Direct Conversation.
The [cross-Station case](direct-cross-station.md) first renders the real outgoing pending Contact. Bob then
accepts through his authenticated Station. Alice's same open Contacts document
must expose the accepted Message action through the background projection refresh,
with the complete Principal and Station identity verified before opening Direct.
The fixture prepares two accounts without creating an ordinary Realm. All message assertions
target the separate `/direct/` route.

Run through the supported entry with a required scenario and forbidden skips:

```powershell
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-smoke -ServerCount 1 -StartCoauth -StartMocks -PlaywrightProject chrome -Grep 'same-server Direct Conversation' -RequireScenario joint/direct-conversation-live -ForbidSkippedTests
```

This covers interrupted acknowledgement and reload recovery. Expired Welcome/claim
recovery is a separate case; this test does not simulate elapsed claim expiry.
