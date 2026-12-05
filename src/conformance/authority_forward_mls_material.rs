//! All canonical MLS publication cases use their reviewed native consumers.
use anyhow::Result;

pub use crate::scenarios::authority_forward_mls_material_live::ENTRYPOINT;

pub const REVIEWED_CASES: [&str; 7] = [
    "forwarded_genesis_is_admitted_stored_and_served",
    "the_forwarding_station_verifies_inline_material",
    "material_presence_follows_the_event_kind",
    "carried_bytes_address_the_genesis_refs",
    "member_length_bounds_the_carrier",
    "addressed_bytes_must_be_the_epoch_zero_public_state",
    "every_commit_publishes_exact_post_state",
];

pub fn run_authority_forward_mls_material_suite() -> Result<super::SuiteExecutionResult> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(crate::harness::heap_future(
            crate::scenarios::authority_forward_mls_material_live::run_reviewed_cases,
        ))
}
