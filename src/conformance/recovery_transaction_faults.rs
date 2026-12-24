//! Owned-process and PostgreSQL Recovery fault cases.
//! Reference phases and cryptographic projections live in the resilience runner.
mod native;
pub(crate) use native::{
    activate_recovery_group, process, replacement_client, prepare_remote_claim, sql,
};
pub use native::{
    forwarded_member_post_state, forwarded_recovery_post_state, run_native_recovery_fault_case,
};

pub(crate) use native::run_availability;
