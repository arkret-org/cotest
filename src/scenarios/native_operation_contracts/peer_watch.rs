//! The original Account Station forwards only its own Actor's exact read.
use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::Member;
pub(super) async fn exercise(
    governor: &ArkretServer,
    _home: &ArkretServer,
    owner: &Member,
    watcher: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<Value> {
    super::watch_current::exercise(governor, owner, watcher, realm).await
}
pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    ensure!(
        observations
            .exchanges
            .iter()
            .any(|row| row.operation_id.as_str() == "ak.peer.strand.watch.read.current.v1"),
        "own Watch read did not cross its original Account Station"
    );
    super::watch_current::verify(observations, evidence)
}
