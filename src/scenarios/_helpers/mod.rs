//! Scenario helpers shared by more than one scenario submodule.
//!
//! Anything used by a single scenario stays inline in that scenario; this
//! module exists so the scenario submodules stay single-responsibility.

pub(crate) mod acceptance_footprint;
pub mod bridge;
pub mod canonical_api;
pub mod coauth_bootstrap;
pub mod did_host;
pub(crate) mod encrypted_message;
pub mod external_binary;
pub mod floria_bootstrap;
pub mod health;
pub mod http;
pub mod joint_service_bootstrap;
pub mod live_gate;
pub mod managed_applet_host;
pub mod mock_http;
pub(crate) mod native_account;
pub(crate) mod native_issuer_binding;
pub mod protocol_values;
pub(crate) mod published_organization;
pub(crate) mod recovery_scope;
pub mod service_metrics;
