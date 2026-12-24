# WebRTC Media Token Exchange (AKP-0010)

Verifies the `settings.media_service` foci -> media token exchange path against
a live coland instance.

## Setup

1. Register Alice; create a public realm she owns.
2. Project a `settings.media_service` epoch naming this deployment's
   `service_id` with two foci (closed `media_service_focus` shape:
   `focus_id` / `focus_kind` / `token_endpoint` / `connect_url` only):
   - `livekit-lhr` (`focus_kind = livekit`)
   - `arkret-native-reference` (`focus_kind = arkret_native`)
   Issuance configuration (`issuer_kid`, TTL, e2ee key source) is deployment
   configuration of the issuing service, never Realm cell state: the joint
   runner leaves `COLAND_MEDIA_ISSUER_KID` unset, so `issuer_kid` /
   `participant_binding.issuer_kid` anchors on `<service DID>#media-1`, and each
   focus `token_endpoint` origin must equal the deployment's public base URL
   (`POST /_arkret/self/calls/media-tokens/issue`) or issuance fails closed
   (media-service-binding.md §2.1/§3).
3. No `ak.call.state` commit and no `/_arkret/self/signal` signaling session
   are required: token exchange authorization is Realm membership + the
   `ak.call.join` capability + the durable ban set
   (media-service-binding.md §6 / call-state.md §4.1). The Realm owner holds
   all capabilities, so no explicit grant is needed for her.

## Steps & Expectations

- `POST /_arkret/self/calls/media-tokens/issue` for a configured `focus_id` returns a
  `CallMediaTokenExchangeResponseBody`:
  - `backend_kind = livekit`, `connect_url` echoes the focus config.
  - `participant_id` is a fresh `ak:rtc_participant:<uuidv7>` handle.
  - `participant_binding.scheme = ak.media.participant_binding.v1` with the full
    bound tuple (issuer_kid / realm_id / call_id / focus_id / actor_id /
    device_id / participant_id / issued_at / expires_at / signature).
  - `participant_binding.signature` is the single Realm-anchored media service
    assertion; the closed outcome has no redundant `service_signature`.
  - `backend_token` decodes to a LiveKit JWT: `iss` = the runner-configured
    `COLAND_LIVEKIT_API_KEY` (`did:web:media.example#media-token`, a backend
    credential distinct from the Realm-anchored issuer kid), `sub` =
    `participant_id`, `video.room` is the opaque backend room id derived
    from `(realm_id, call_id, focus_id)` (`ak_call_<sha256-prefix>`, never raw
    protocol ids), `canPublish`, `canPublishSources` = [microphone, camera]
    (no `screen_share` without `capability_refs`), `canSubscribe = true`, and
    `exp - iat` within the 600s TTL ceiling.
- The `arkret_native` focus returns a closed signed token object
  (`kid` / `signature` / `payload`); the payload carries `call_id` / `focus_id` /
  `participant_id` / `media` / `issued_at` / `expires_at` and never
  `actor_id` / `device_id` / `realm_id`.
- An unknown `focus_id` fails closed with 409 `focus_mismatch`.
- A Realm member lacking `ak.call.join` is refused with 403
  `capability_denied`; granting the capability admits them.

## Two-browser federation and renewal

Use two independent browser profiles and current human accounts. Run once with
both accounts on the same Station, then move the callee to a second Station.
Give each Station a TURN service with a distinct shared secret. Configure the
encrypted Realm to use the first Station's LiveKit focus.

1. Start a direct voice call and a direct video call from chat. On the other
   device measure the incoming ringtone and accept. Verify the signed join
   names the accepting account and device. Each browser requests ICE from its
   own Station. A direct call makes no SFU token request.
2. Repeat both media modes as group calls. Both browsers request credentials
   through their own authenticated Station. The participant bindings identify
   the Realm-assigned issuer and each device's own participant handle.
3. Check inbound audio energy increases on both devices while remote audio is
   playing. For video, also check decoded and displayed frames increase on both
   devices. For voice only, check the absence of inbound video frames.
4. In the cross-Station setup require TURN on both Stations and repeat direct
   and group video calls. Use short-lived credentials. Check the selected local
   candidate on each device is a relay both before and after renewal, the
   selected route changes, and media counters keep advancing. Check both home
   Stations issued new ICE credentials. For the group call, check both devices
   obtained renewed SFU bindings for their original participant handles.

Spec: crypto-media/media-service-binding.md §5/§8.1, bindings/livekit.md §2/§5,
conformance/conformance-vectors.md §12.10/§12.16-§12.19.
