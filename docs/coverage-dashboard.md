# journey implementation inventory

Generated from `e2e/scenarios/user-journeys.md` by `scripts/generate-e2e-coverage.ps1`.
This static inventory does not claim runtime verification; use an Arkret Joint Product E2E run report for executed evidence.

| Journey | Implemented | Promised | Coverage | Blocking fixme |
|---|---:|---:|---:|---:|
| UJ-A - First login and multi-device recovery | 35 | 35 | 100.0% | 0 |
| UJ-B - Workspace creation, invites, and archive visibility | 5 | 5 | 100.0% | 0 |
| UJ-C - Daily messaging, edits, reactions, receipts, and mentions | 30 | 30 | 100.0% | 0 |
| UJ-D - Encrypted realm lifecycle and cross-device decrypt | 10 | 10 | 100.0% | 0 |
| UJ-E - Federation and cross-domain collaboration | 20 | 20 | 100.0% | 0 |
| UJ-F - Kanban collaboration and concurrent work | 43 | 43 | 100.0% | 0 |
| UJ-G - Privacy rights, governance, and GDPR | 19 | 19 | 100.0% | 0 |
| UJ-H - Calls, push, and cross-platform sync | 3 | 3 | 100.0% | 0 |

## UJ-A - First login and multi-device recovery

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| encryption/key-backup | domain-fallback | 5 | 5 | 0 |
| identity/account-profile-ui | domain-fallback | 1 | 1 | 0 |
| identity/coauth-handle-length-ui | domain-fallback | 1 | 1 | 0 |
| identity/consent-grant | domain-fallback | 10 | 10 | 0 |
| identity/device-key-lifecycle | domain-fallback | 1 | 1 | 0 |
| identity/multi-device | domain-fallback | 2 | 2 | 0 |
| identity/oidc-login-flow | domain-fallback | 3 | 3 | 0 |
| identity/onboarding | domain-fallback | 2 | 2 | 0 |
| identity/passkey-login-flow | domain-fallback | 1 | 1 | 0 |
| identity/provider-application-sessions | domain-fallback | 1 | 1 | 0 |
| identity/recovery | domain-fallback | 4 | 4 | 0 |
| identity/recovery-key-to-encrypted-realm | domain-fallback | 1 | 1 | 0 |
| identity/registration-contact-validation | domain-fallback | 1 | 1 | 0 |
| identity/registration-continuation | domain-fallback | 0 | 0 | 0 |
| identity/saved-account-session-switch | domain-fallback | 2 | 2 | 0 |

## UJ-B - Workspace creation, invites, and archive visibility

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| spaces/admin-section-route | domain-fallback | 1 | 1 | 0 |
| spaces/moderation-ban | domain-fallback | 3 | 3 | 0 |
| spaces/realm-profile | domain-fallback | 1 | 1 | 0 |

## UJ-C - Daily messaging, edits, reactions, receipts, and mentions

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| discovery/notifications | domain-fallback | 2 | 2 | 0 |
| messaging/chat-advanced | domain-fallback | 8 | 8 | 0 |
| messaging/chat-projection-api | domain-fallback | 4 | 4 | 0 |
| messaging/current-index-capacity | domain-fallback | 1 | 1 | 0 |
| messaging/local-search-authorization | domain-fallback | 1 | 1 | 0 |
| messaging/local-search-crypto | domain-fallback | 2 | 2 | 0 |
| messaging/local-search-holder | domain-fallback | 2 | 2 | 0 |
| messaging/local-search-lifecycle | domain-fallback | 1 | 1 | 0 |
| messaging/mls-admission-cost | domain-fallback | 1 | 1 | 0 |
| messaging/send-continuity | domain-fallback | 1 | 1 | 0 |
| messaging/timeline-history | domain-fallback | 1 | 1 | 0 |
| messaging/triad-collaboration | domain-fallback | 6 | 6 | 0 |

## UJ-D - Encrypted realm lifecycle and cross-device decrypt

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| encryption/key-backup | domain-fallback | 5 | 5 | 0 |
| encryption/signal-nonce-allocator | domain-fallback | 5 | 5 | 0 |

## UJ-E - Federation and cross-domain collaboration

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| federation/contact-graph-federation | domain-fallback | 5 | 5 | 0 |
| federation/cross-server | domain-fallback | 10 | 10 | 0 |
| federation/three-server-p0 | domain-fallback | 5 | 5 | 0 |

## UJ-F - Kanban collaboration and concurrent work

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| kanban/calendar | domain-fallback | 1 | 1 | 0 |
| kanban/cross-member-encrypted | domain-fallback | 2 | 2 | 0 |
| kanban/encrypted-board-delivery | domain-fallback | 1 | 1 | 0 |
| kanban/encrypted-board-history | domain-fallback | 1 | 1 | 0 |
| kanban/encrypted-board-membership | domain-fallback | 1 | 1 | 0 |
| kanban/encrypted-board-transport | domain-fallback | 1 | 1 | 0 |
| kanban/end-to-end | domain-fallback | 9 | 9 | 0 |
| kanban/project-simulation | domain-fallback | 7 | 7 | 0 |
| workflows/community-event | domain-fallback | 1 | 1 | 0 |
| workflows/cross-station-relief | domain-fallback | 2 | 2 | 0 |
| workflows/daily-standup | domain-fallback | 3 | 3 | 0 |
| workflows/incident-response | domain-fallback | 3 | 3 | 0 |
| workflows/kanban-week | domain-fallback | 1 | 1 | 0 |
| workflows/sprint-planning | domain-fallback | 4 | 4 | 0 |
| workflows/support-escalation | domain-fallback | 3 | 3 | 0 |
| workflows/team-onboarding | domain-fallback | 3 | 3 | 0 |

## UJ-G - Privacy rights, governance, and GDPR

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| governance/personal-blocklist | domain-fallback | 6 | 6 | 0 |
| identity/consent-grant | domain-fallback | 10 | 10 | 0 |
| spaces/moderation-ban | domain-fallback | 3 | 3 | 0 |

## UJ-H - Calls, push, and cross-platform sync

| spec | mapping | implemented | promised | blocking |
|---|---|---:|---:|---:|
| calls/webrtc | domain-fallback | 1 | 1 | 0 |
| discovery/notifications | domain-fallback | 2 | 2 | 0 |
