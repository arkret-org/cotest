//! A loaded fixture supplies obligations. Only assertion-bearing observations
//! from the same layer and implementation may discharge them.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};

use crate::CaseRef;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Layer {
    InTreeContract,
    SdkPure,
    ServicePg,
    MultiStationLive,
    ClientHost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Unmapped,
    Unexecuted,
    ZeroAssertions,
    Failed,
    Passed,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Obligation {
    pub case: CaseRef,
    pub implementation: String,
    pub layer: Layer,
}

#[derive(Debug, Default)]
pub struct ExecutionLedger {
    rows: BTreeMap<Obligation, Status>,
}

impl ExecutionLedger {
    pub fn declare(&mut self, key: Obligation, mapped: bool) -> Result<()> {
        ensure!(
            !key.case.case_id.is_empty()
                && !key.case.fixture_ref.is_empty()
                && !key.implementation.is_empty(),
            "empty execution identity"
        );
        ensure!(
            !self.rows.contains_key(&key),
            "duplicate declaration {key:?}"
        );
        self.rows.insert(
            key,
            if mapped {
                Status::Unexecuted
            } else {
                Status::Unmapped
            },
        );
        Ok(())
    }

    pub fn record(&mut self, key: &Obligation, assertions: usize, passed: bool) -> Result<()> {
        let Some(status) = self.rows.get_mut(key) else {
            anyhow::bail!("unknown execution {key:?}");
        };
        ensure!(
            *status == Status::Unexecuted,
            "unmapped or duplicate execution {key:?}"
        );
        *status = if assertions == 0 {
            Status::ZeroAssertions
        } else if passed {
            Status::Passed
        } else {
            Status::Failed
        };
        Ok(())
    }

    pub fn rows(&self) -> &BTreeMap<Obligation, Status> {
        &self.rows
    }

    pub fn assert_complete(&self) -> Result<()> {
        ensure!(!self.rows.is_empty(), "no declared cases");
        for (key, status) in &self.rows {
            ensure!(*status == Status::Passed, "{key:?}: {status:?}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loaded_or_reference_only_cannot_become_live_evidence() -> Result<()> {
        let mut ledger = ExecutionLedger::default();
        let contract = Obligation {
            case: CaseRef {
                fixture_ref: "fixtures/test.json".into(),
                case_id: "expiry".into(),
            },
            implementation: "reference".into(),
            layer: Layer::InTreeContract,
        };
        let live = Obligation {
            implementation: "station".into(),
            layer: Layer::ServicePg,
            ..contract.clone()
        };
        ledger.declare(contract.clone(), true)?;
        assert!(ledger.assert_complete().is_err());
        ledger.record(&contract, 1, true)?;
        ledger.assert_complete()?;
        assert!(ledger.record(&contract, 1, true).is_err());
        assert!(ledger.record(&live, 1, true).is_err());
        ledger.declare(live.clone(), true)?;
        ledger.record(&live, 0, true)?;
        assert_eq!(ledger.rows()[&live], Status::ZeroAssertions);
        assert!(ledger.assert_complete().is_err());
        let host = Obligation {
            layer: Layer::ClientHost,
            ..live.clone()
        };
        ledger.declare(host.clone(), false)?;
        assert!(ledger.record(&host, 1, true).is_err());
        assert_eq!(ledger.rows()[&host], Status::Unmapped);
        let sdk = Obligation {
            layer: Layer::SdkPure,
            ..live
        };
        ledger.declare(sdk.clone(), true)?;
        ledger.record(&sdk, 1, false)?;
        assert_eq!(ledger.rows()[&sdk], Status::Failed);
        Ok(())
    }
}
