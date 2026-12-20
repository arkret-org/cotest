//! Shared test support for Cotest, on a build edge that excludes the UI and
//! server implementation crates.
//!
//! This crate owns the canonical provisioning support and the package boundary
//! for `cotest-wire`.
//!
//! What must stay true as it grows: the dependency direction is
//! `cotest` / test tooling -> `cotest-test-support` -> Garth / SDK. This crate
//! never depends back on the root `cotest` package, on `inkson`, on Dioxus, or
//! on the `coland-*` implementation crates. Process and container lifecycles
//! stay in the runner and in `_helpers/coauth_bootstrap.rs`; this crate is
//! handed endpoints, identities and trust material, and never starts a service.

#![deny(unsafe_code)]

pub mod agent_runtime;
pub mod content_crypto_fixture;
pub mod garth_client;
pub mod mls_join_admission;
pub mod mls_wire;
pub mod native_content;
pub mod operation_observation;
pub mod provisioning;
pub mod session;
pub mod session_grant_issuer_ledger;
pub mod wire;
