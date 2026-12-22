use anyhow::{Context, Result};
use arkret_models_discovery::{
    DirectoryRealmSearchResponseBody, DirectoryResolveRealmRequestBody,
    DirectorySearchRealmsRequestBody,
};
use arkret_wire::{
    BindingKind, OperationBindingPair, Problem, RealmId, ServiceOperationId,
    operation_bundle_descriptor,
};
use reqwest::{Client, StatusCode};
use serde_json::Value as JsonValue;

use crate::harness::NonProtocolTestBody;
use crate::harness::external_binary::{
    FLAGON_SPEC, locate_external_binary, try_spawn_with_extra_env,
};
use crate::scenarios::_helpers::coauth_bootstrap::{EphemeralPg, spawn_ephemeral_postgres_for};

enum DirectoryTarget {
    Attached(String),
    Spawned(Box<OwnedDirectory>),
}

struct OwnedDirectory {
    process: crate::harness::external_binary::SpawnedExternalProcess,
    // The process drops before its independently leased database.
    _database: EphemeralPg,
}

impl DirectoryTarget {
    fn base_url(&self) -> &str {
        match self {
            Self::Attached(base_url) => base_url,
            Self::Spawned(directory) => &directory.process.base_url,
        }
    }

    fn url(&self, path: &str) -> String {
        let base = self.base_url().trim_end_matches('/');
        if path.starts_with('/') {
            format!("{base}{path}")
        } else {
            format!("{base}/{path}")
        }
    }

    fn is_spawned(&self) -> bool {
        matches!(self, Self::Spawned(_))
    }
}

pub async fn flagon_directory_service_profile_is_discoverable() -> Result<()> {
    assert_current_v1_registry_contract()?;

    let Some(directory) = directory_target().await? else {
        crate::scenarios::_helpers::live_gate::skip_or_fail(
            "flagon_directory_service_profile_is_discoverable",
            "set FLAGON_BASE_URL or build Flagon and provide COTEST_FLAGON_DATABASE_URL",
        )?;
        return Ok(());
    };
    let http = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;

    let health = get_json(&http, directory.url("/health")).await?;
    assert_eq!(health["ok"], true);

    let describe = get_json_with_operation(
        &http,
        directory.url("/_arkret/find/directory/describe"),
        ServiceOperationId::FIND_DIRECTORY_READ_DESCRIBE_V1,
    )
    .await?;
    assert!(
        describe["service_id"]
            .as_str()
            .is_some_and(|service_id| !service_id.is_empty())
    );
    if directory.is_spawned() {
        assert_eq!(
            describe["service_id"],
            "ak:did_core:web:flagon.cotest.local"
        );
    }
    assert_array_exact(
        &describe,
        "supported_profiles",
        &["ak.profile.directory_service.v1"],
    );
    assert_array_exact(
        &describe,
        "supported_operation_bundles",
        &["ak.operation_bundle.directory_service.public_read.v1"],
    );
    assert_array_exact(&describe, "resource_kinds", &["realm"]);
    assert!(describe.get("accepted_resource_kinds").is_none());
    assert!(describe.get("ingest_modes").is_none());
    assert!(describe.get("x_flagon_limitations").is_none());

    verify_public_queries(&http, directory.base_url(), &describe).await?;

    for request in [
        http.post(directory.url("/_arkret/find/directory/announce")),
        http.post(directory.url("/_arkret/find/directory/withdraw")),
    ] {
        let response = request
            .json(&NonProtocolTestBody::new(serde_json::json!({})))
            .send()
            .await?;
        assert!(
            matches!(
                response.status(),
                StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "retired Directory {} unexpectedly reachable: {}",
            response.url().path(),
            response.status()
        );
    }
    Ok(())
}

fn assert_current_v1_registry_contract() -> Result<()> {
    let bundle =
        operation_bundle_descriptor("ak.operation_bundle.directory_service.public_read.v1")
            .context("missing generated Directory public-read bundle")?;
    let expected_members = [
        OperationBindingPair {
            operation_id: ServiceOperationId::FindDirectoryReadDescribeV1,
            binding_kind: BindingKind::HttpJson,
        },
        OperationBindingPair {
            operation_id: ServiceOperationId::FindDirectoryRealmReadResolveV1,
            binding_kind: BindingKind::HttpJson,
        },
        OperationBindingPair {
            operation_id: ServiceOperationId::FindDirectoryRealmReadSearchV1,
            binding_kind: BindingKind::HttpJson,
        },
    ];
    assert_eq!(bundle.members, expected_members);
    assert!(
        operation_bundle_descriptor("ak.operation_bundle.directory_service.http_core.v1").is_none()
    );
    for retired_command in ["announce", "withdraw"] {
        assert!(
            ServiceOperationId::from_wire(&format!(
                "ak.find.directory.command.{retired_command}.v1"
            ))
            .is_none(),
            "retired Directory {retired_command} must be absent from the registry"
        );
    }
    Ok(())
}

async fn directory_target() -> Result<Option<DirectoryTarget>> {
    if let Ok(base_url) = std::env::var("FLAGON_BASE_URL")
        && !base_url.trim().is_empty()
    {
        return Ok(Some(DirectoryTarget::Attached(base_url)));
    }
    if locate_external_binary(&FLAGON_SPEC).is_none() {
        return Ok(None);
    }
    let Some(database) = spawn_ephemeral_postgres_for("COTEST_FLAGON_DATABASE_URL")? else {
        return Ok(None);
    };
    let Some(process) = try_spawn_with_extra_env(
        &FLAGON_SPEC,
        &[("DATABASE_URL", database.connect_url.as_str())],
    )
    .await?
    else {
        return Ok(None);
    };
    Ok(Some(DirectoryTarget::Spawned(Box::new(OwnedDirectory {
        process,
        _database: database,
    }))))
}

async fn get_json(http: &Client, url: String) -> Result<JsonValue> {
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = response.status();
    let body = response.text().await?;
    assert_eq!(status, StatusCode::OK, "GET {url}: {body}");
    serde_json::from_str(&body).with_context(|| format!("decode JSON from {url}"))
}

async fn get_json_with_operation(
    http: &Client,
    url: String,
    operation_id: &str,
) -> Result<JsonValue> {
    let target = url::Url::parse(&url)?;
    assert_eq!(
        ServiceOperationId::from_http_request("GET", target.path())
            .map(|operation| operation.as_str()),
        Some(operation_id)
    );
    let response = http
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = response.status();
    let body = response.text().await?;
    assert_eq!(status, StatusCode::OK, "GET {url}: {body}");
    serde_json::from_str(&body).with_context(|| format!("decode JSON from {url}"))
}

fn assert_array_exact(value: &JsonValue, key: &str, expected: &[&str]) {
    let items = value[key]
        .as_array()
        .unwrap_or_else(|| panic!("{key} must be an array"));
    assert_eq!(
        items
            .iter()
            .map(|item| item.as_str().unwrap_or("<non-string>"))
            .collect::<Vec<_>>(),
        expected,
        "{key} must be exact"
    );
}

/// Real current-v1 Directory exclusion evidence on a dedicated initialized PG.
/// Unknown paths are negative probes, never registered operation substitutes.
pub(crate) async fn verify_consent_discovery_exclusions() -> Result<()> {
    let db =
        crate::scenarios::human_device_producer_live::database("consent-directory-exclusions")?
            .context("Consent exclusion evidence requires PostgreSQL")?;
    let directory = try_spawn_with_extra_env(&FLAGON_SPEC, &[("DATABASE_URL", &db.connect_url)])
        .await?
        .context("Consent exclusion evidence requires prebuilt Flagon")?;
    let http = Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let describe = get_json_with_operation(
        &http,
        format!("{}/_arkret/find/directory/describe", directory.base_url),
        ServiceOperationId::FIND_DIRECTORY_READ_DESCRIBE_V1,
    )
    .await?;
    assert_array_exact(&describe, "resource_kinds", &["realm"]);
    assert_current_v1_registry_contract()?;
    verify_public_queries(&http, &directory.base_url, &describe).await?;
    let before = directory_index_digest(&db.connect_url).await?;
    for path in [
        "/_arkret/find/directory/search-users",
        "/_arkret/find/directory/announce",
        "/_arkret/find/directory/withdraw",
        "/_arkret/find/directory/psi/rotate",
        "/_arkret/find/directory/private-contacts",
    ] {
        let response = http
            .post(format!("{}{path}", directory.base_url))
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await?;
        anyhow::ensure!(
            matches!(response.status().as_u16(), 404 | 405 | 410),
            "excluded discovery probe did not return an explicit unavailable route: {path}: {}",
            response.status()
        );
    }
    anyhow::ensure!(
        before == directory_index_digest(&db.connect_url).await?,
        "excluded discovery or PSI attempt changed the actual public index"
    );
    eprintln!(
        "[consent-exclusion] actual_directory_operations=3 excluded_calls=5 index_changed=0 psi_rotation=0"
    );
    Ok(())
}

fn signed_directory_query(
    http: &Client,
    base: &str,
    destination: &arkret_wire::DidCoreId,
    operation: ServiceOperationId,
    body: &impl serde::Serialize,
) -> Result<reqwest::RequestBuilder> {
    use arkret_signatures::http_signature::{
        ContentDigest, ContentDigestAlgorithm, HttpSignatureScenario, SignedRequestParts,
        sign_http_message_for_scenario,
    };
    let target = url::Url::parse(&format!("{base}{}", operation.descriptor().http_path))?;
    let bytes = arkret_canonical::canonical_json_bytes(body)?;
    let digest = ContentDigest::compute(&bytes, ContentDigestAlgorithm::Sha256).wire_value;
    let (_, seed) = crate::harness::test_service_signing_key("directory-reader");
    let headers = vec![
        ("content-type".into(), "application/json".into()),
        ("content-digest".into(), digest.clone()),
        (
            "source-service-id".into(),
            "ak:did_core:web:directory-reader.cotest.local".into(),
        ),
        ("destination-service-id".into(), destination.to_string()),
    ];
    let signed = sign_http_message_for_scenario(
        &SignedRequestParts {
            method: "POST".into(),
            target_uri: target.to_string(),
            authority: target[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            path: target.path().into(),
            headers: headers.clone(),
            body_digest: Some(digest),
        },
        HttpSignatureScenario::ServiceToServiceV1,
        &["content-digest"],
        "sig1",
        "did:web:directory-reader.cotest.local#federation-fanout-key",
        arkret_canonical::Timestamp::now().as_second(),
        &ed25519_dalek::SigningKey::from_bytes(&seed),
    )?;
    let mut request = http.post(target).body(bytes);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    Ok(request
        .header("signature-input", signed.signature_input_header)
        .header("signature", signed.signature_header))
}

/// Verify successful search and the blinded not-found path for exact resolution.
async fn verify_public_queries(http: &Client, base_url: &str, describe: &JsonValue) -> Result<()> {
    let base = base_url.trim_end_matches('/');
    let destination: arkret_wire::DidCoreId =
        serde_json::from_value(describe["service_id"].clone())?;
    let response = signed_directory_query(
        http,
        base,
        &destination,
        ServiceOperationId::FindDirectoryRealmReadSearchV1,
        &DirectorySearchRealmsRequestBody {
            query: "cotest".to_owned(),
            cursor: None,
            limit: None,
        },
    )?
    .send()
    .await?
    .error_for_status()?;
    let page: DirectoryRealmSearchResponseBody = response.json().await?;
    page.validate()?;
    anyhow::ensure!(
        page.has_more == page.next_cursor.is_some(),
        "invalid Directory continuation"
    );

    let probe = DirectoryResolveRealmRequestBody {
        realm_id: RealmId::new("ak:realm:AZAySZA7XRDeJ9cO4MqaDWrJD-rqPk6Cudk7CCzsDQz1")?,
    };
    let response = signed_directory_query(
        http,
        base,
        &destination,
        ServiceOperationId::FindDirectoryRealmReadResolveV1,
        &probe,
    )?
    .send()
    .await?;
    anyhow::ensure!(
        response.status() == StatusCode::NOT_FOUND,
        "unknown Directory realm must be blinded with a 404"
    );
    let problem: Problem = response.json().await?;
    anyhow::ensure!(
        problem.code().contains("not_found"),
        "resolve did not reach its public blinded not-found handling"
    );
    Ok(())
}

async fn directory_index_digest(url: &str) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let value: JsonValue = db.query_one("SELECT coalesce(jsonb_agg(to_jsonb(e) ORDER BY realm_id),'[]'::jsonb) FROM directory_public_realm_entries e", &[])?.get(0);
        Ok(Sha256::digest(arkret_canonical::canonical_json_bytes(&value)?).to_vec())
    }).await?
}
