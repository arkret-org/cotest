//! Bridge-contract scenarios.
//!
//! Each submodule is single-responsibility:
//! - [`discovery`] — `/_coland/gate/auth/bridge/describe` smoke check
//!   (`principal_bridge_contracts_are_discoverable`). Push-gateway discovery is canonical
//!   `ServiceDescribe` and is covered by the push conformance suite.
//! - [`session_grant`] — coauth-backed session-grant presentation support
//!   (`session_grant_presentation_uses_configured_coauth_introspection`).
//!
//! Helpers shared by 2+ scenarios live in
//! [`crate::scenarios::_helpers::bridge`].

pub mod discovery;
pub mod session_grant;

pub use discovery::principal_bridge_contracts_are_discoverable;
pub use session_grant::session_grant_presentation_uses_configured_coauth_introspection;
