use anyhow::{Result, anyhow, ensure};
use arkret_wire::{ErrorCode, ErrorStatusContext, EventKind};

use super::coland_components::moderation::run_moderation_dismiss_and_concurrent_fold_vector;

pub fn run_downstream_impact_contract_suite() -> Result<()> {
    run_moderation_dismiss_and_concurrent_fold_vector()?;
    run_error_status_context_vector()?;
    for code in ErrorCode::ALL {
        ensure!(
            ErrorCode::from_wire(code.as_str()).as_ref() == Some(code),
            "error code {} failed to round-trip",
            code.as_str()
        );
    }
    for kind in EventKind::ALL {
        let parsed = EventKind::try_new(kind.as_str())
            .ok_or_else(|| anyhow!("invalid registered event kind {}", kind.as_str()))?;
        ensure!(
            parsed.as_str() == kind.as_str() && parsed.descriptor().is_some(),
            "missing descriptor for {}",
            kind.as_str()
        );
    }
    Ok(())
}

pub fn run_error_status_context_vector() -> Result<()> {
    for code in [ErrorCode::AccountLocked, ErrorCode::AccountDeactivated] {
        assert_eq!(
            code.http_status_in(ErrorStatusContext::ProtectedResource),
            401
        );
        assert_eq!(
            code.http_status_in(ErrorStatusContext::SessionIssuanceOrRefresh),
            403
        );
    }
    if ErrorCode::ServiceUnavailable.http_status() != 503 {
        return Err(anyhow!("service_unavailable must map to HTTP 503"));
    }
    Ok(())
}
