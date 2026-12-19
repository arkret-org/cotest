# fixme debt

Generated: 2026-08-18T11:16:21.485Z

| metric | count |
|---|---:|
| total debt entries | 45 |
| playwright fixme | 17 |
| rust unimplemented scaffold files | 0 |
| rust unimplemented call sites | 0 |
| rust ignored tests | 28 |
| missing metadata | 0 |
| invalid metadata/body | 0 |
| expired expected_live_by | 0 |

## cotest#rust-ignored-test

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| rust-ignored-test | 2026Q3 | tracked | src/scenarios/federation_idempotency_historical_only.rs:481 | Rust #[ignore] test: live_multi_server_federation_historical_only_docker_e2e - TODO(federation-idempotency-e2e-docker): needs live soland + teabay + key rotation harness | src/scenarios/federation_idempotency_historical_only.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/_bootstrap_smoke.rs:121 | Rust #[ignore] test: joint_service_smoke - Issue: CT-6 (joint service bootstrap smoke) | tests/_bootstrap_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/_bootstrap_smoke.rs:20 | Rust #[ignore] test: dump_patched_coauth_config - Issue: C34.3 (coauth bootstrap config debug) | tests/_bootstrap_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/_bootstrap_smoke.rs:44 | Rust #[ignore] test: ephemeral_postgres_starts_and_stops - Issue: C34.3 (ephemeral Postgres helper smoke) | tests/_bootstrap_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/_bootstrap_smoke.rs:64 | Rust #[ignore] test: coauth_can_be_spawned_with_ephemeral_postgres - Issue: C34.3 (coauth bootstrap smoke) | tests/_bootstrap_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/_bootstrap_smoke.rs:90 | Rust #[ignore] test: floria_can_be_spawned_with_rendered_config - Issue: C34.3 (floria bootstrap smoke) | tests/_bootstrap_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/canonical_hash_convergence.rs:220 | Rust #[ignore] test: dump_canonical_digests - diagnostic — run with --nocapture to print canonical digests | tests/canonical_hash_convergence.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/canonical_hash_convergence.rs:378 | Rust #[ignore] test: dump_r3_2_identity_digests - diagnostic — run with --nocapture to regenerate the R3.2 identity digest baseline | tests/canonical_hash_convergence.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/chaos_inject_smoke.rs:40 | Rust #[ignore] test: testcontainers_postgres_bringup_smoke - Gating: requires `test-with-containers` feature + Linux + Docker daemon | tests/chaos_inject_smoke.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/chaos_kill_midwrite.rs:20 | Rust #[ignore] test: chaos_kill_midwrite_then_restart_recovery - destructive process-kill chaos test; requires COTEST_SOLAND_DATABASE_URL or Docker for ephemeral Postgres | tests/chaos_kill_midwrite.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/coauth_session_grant_response_loss.rs:9 | Rust #[ignore] test: committed_issue_response_loss_restarts_and_replays_exactly - destructive Coauth process-kill test; requires COAUTH_BIN or sibling binary plus Docker/PostgreSQL | tests/coauth_session_grant_response_loss.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:488 | Rust #[ignore] test: test_oa_cot_5_share_resolve_open_live - R3.3-followup: needs teabay strand/message access-gate | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:515 | Rust #[ignore] test: test_cot_1_handle_reassignment_full_strand_live - R3.2-followup: soland MID reducer + coauth issuer + inkson/floria refresh  not yet wired for the end-to-end handle reassignment strand | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:533 | Rust #[ignore] test: test_cot_1_teabay_list_handles_for_subject_end_to_end_live - R3.2-followup: teabay POST /_arkret/find/directory/list-handles-for-subject  endpoint not yet reachable end-to-end across services | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:550 | Rust #[ignore] test: test_cot_1_mention_render_fallback_transitions_live - R3.2-followup: inkson §3.8.2 mention renderer fallback transitions  (verified → cached → name-only → unresolved) not yet observable live | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:605 | Rust #[ignore] test: test_1_agent_fsm_active_paused_active_deactivated_terminal - R3.1: soland agent FSM reducer wiring not yet implemented | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:622 | Rust #[ignore] test: test_2_media_token_exchange_happy_path_plus_negatives - live cotest harness for media-token exchange is not wired yet | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:681 | Rust #[ignore] test: test_5_recovery_policy_state_machine_live - root-anchored live registry entry + atomic re-anchor harness not yet wired | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:806 | Rust #[ignore] test: test_7_cx_member_identity_update_live - R3.1: soland MID reducer + ak.profile.update field-level delta wiring not yet implemented | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/conformance_vectors.rs:927 | Rust #[ignore] test: test_8_handle_rename_round_trip_live - R3.1: live coauth + soland + teabay handle wire rename not yet visible at runtime | tests/conformance_vectors.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/federation_network_partition_recovery.rs:82 | Rust #[ignore] test: federation_partition_then_heal_converges_on_canonical_frontier - C.8 controlled partition simulation; opt-in only — full 3-soland wire version tracked under CT-1 | tests/federation_network_partition_recovery.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/full_stack_e2e.rs:33 | Rust #[ignore] test: full_stack_e2e - T8.1 — full multi-service E2E; live leg spawns coauth/soland/teabay/floria. Run with --ignored when all *_BIN env vars (or sibling-checkout builds) are available. | tests/full_stack_e2e.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/handle_to_join_e2e.rs:38 | Rust #[ignore] test: handle_to_join_e2e - T3.5 — exercises the Handle → Join chain; live leg spawns coauth/soland/teabay binaries. Run with --ignored when COAUTH_BIN / SOLAND_BIN / TEABAY_BIN (or sibling-checkout builds) are available. | tests/handle_to_join_e2e.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/live_coauth_human_approval.rs:13 | Rust #[ignore] test: live_coauth_returns_closed_human_approval_error - requires a live coauth instance and COTEST_COAUTH_AGENT_APPROVAL_REQUEST_JSON | tests/live_coauth_human_approval.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/production_rejects_placeholder_proof_e2e.rs:29 | Rust #[ignore] test: production_rejects_placeholder_proof_e2e - T1.3 — spawns soland binary; run with --ignored when SOLAND_BIN or a sibling-checkout build is available. | tests/production_rejects_placeholder_proof_e2e.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/soland_teabay_directory_sync.rs:23 | Rust #[ignore] test: profile_update_visible_in_teabay_search_within_30s - requires DATABASE_URL + teabay/coauth binaries; CT-6 bootstrap is ready | tests/soland_teabay_directory_sync.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/teabay_resolve_realm.rs:23 | Rust #[ignore] test: teabay_resolve_realm_three_lookups - needs teabay binary + DATABASE_URL | tests/teabay_resolve_realm.rs | - | - | 1 |
| rust-ignored-test | 2026Q3 | tracked | tests/teabay_unsigned_ingest.rs:35 | Rust #[ignore] test: teabay_rejects_unsigned_ingest - TB-1 middleware landed; this test still requires teabay binary + Postgres in the cotest harness for execution. Run with --ignored to exercise. | tests/teabay_unsigned_ingest.rs | - | - | 1 |

## soland#accepted-control-move-seal-finalization

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/models/core-object-invariants.spec.ts:268 | Phase B — stale ak.strand.move head_eq rejects atomically; the same seal basis admits a fresh position CAS | e2e/scenarios/models/core-object-invariants.md | - | - | 1 |

## soland#discovery-organization-verified-badge-gap

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/discovery/organization-verified-badge.spec.ts:125 | Case B: active owner / directory_certifier relationship shows the badge | e2e/scenarios/discovery/organization-verified-badge.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/discovery/organization-verified-badge.spec.ts:175 | Case C: revoked / expired relationship clears the badge | e2e/scenarios/discovery/organization-verified-badge.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/discovery/organization-verified-badge.spec.ts:96 | Case A: Realm without a relationship does not show a verified organization badge | e2e/scenarios/discovery/organization-verified-badge.md | - | - | 1 |

## soland#encryption-realm-recovery-key-gap

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/encryption/realm-recovery-key.spec.ts:447 | org_recovery_key: every epoch is RRK-sealed; after total member loss the org HPKE-opens and restores history | e2e/scenarios/encryption/realm-recovery-key.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/encryption/realm-recovery-key.spec.ts:636 | no-live-member fallback: RRK holder re-seals an epoch range to a later joiner who then decrypts history | e2e/scenarios/encryption/realm-recovery-key.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/encryption/realm-recovery-key.spec.ts:870 | C2 durability_recovery_recipient_unverified: the client sealer rejects an undesignated RRK VM before emitting ak.realm_key.share | e2e/scenarios/encryption/realm-recovery-key.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/encryption/realm-recovery-key.spec.ts:904 | C3 eager-seal RYW: an unaccepted RRK share leaves history_secret retained and available for retry | e2e/scenarios/encryption/realm-recovery-key.md | - | - | 1 |

## soland#governance-organization-bootstrap-gap

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-bootstrap.spec.ts:136 | Case C: expired / revoked delegation cannot issue nor be accepted | e2e/scenarios/governance/organization-bootstrap.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-bootstrap.spec.ts:32 | Case A: human admin without delegation cannot issue an organization statement | e2e/scenarios/governance/organization-bootstrap.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-bootstrap.spec.ts:67 | Case B: DID controller / governance service / account authority delegation issues successfully | e2e/scenarios/governance/organization-bootstrap.md | - | - | 1 |

## soland#governance-organization-policy-gap

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-policy.spec.ts:120 | Case A: a Realm without an organization statement inherits no policy or badge | e2e/scenarios/governance/organization-policy.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-policy.spec.ts:151 | Case B: active verified statement with covering scope inherits policy + badge | e2e/scenarios/governance/organization-policy.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-policy.spec.ts:233 | Case C: revoke (and expiry) immediately drops inheritance + badge | e2e/scenarios/governance/organization-policy.md | - | - | 1 |
| playwright-fixme | 2026Q3 | tracked | e2e/tests/governance/organization-policy.spec.ts:299 | Case D: sponsor relationship is not owner/governance — no inheritance | e2e/scenarios/governance/organization-policy.md | - | - | 1 |

## soland#space-lifecycle-spec-convergence

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/models/core-object-invariants.spec.ts:407 | Phase C — ak.space.archive does NOT cascade; tombstone with live dependents fails; post-tombstone writes are rejected | e2e/scenarios/models/core-object-invariants.md | - | - | 1 |

## soland#view-projection-materializer

| kind | expected_live_by | status | file:line | title | user_promise | missing | invalid | call_sites |
|---|---|---|---|---|---|---|---|---:|
| playwright-fixme | 2026Q3 | tracked | e2e/tests/models/core-object-invariants.spec.ts:643 | Phase E — Board projection on a fresh Space with no registered View returns the derived default (NOT 404); unknown renderer fails closed | e2e/scenarios/models/core-object-invariants.md | - | - | 1 |
