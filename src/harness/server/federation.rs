use super::*;

impl ArkretServer {
    /// Re-anchor a fixture after its explicit owned-Station key rotation.
    /// Neither the method nor the key comes from a Consent response.
    pub fn reanchor_consent_current_client(
        &self,
        client: &TestActorClient,
        expected_public_key: [u8; 32],
    ) -> Result<TestActorClient> {
        anyhow::ensure!(
            client.service_id == self.service_id.as_str(),
            "Consent authority rotation belongs to another Station"
        );
        let (old_method, old_key) = client
            .consent_current_authority
            .as_ref()
            .context("Consent authority rotation requires its original configured anchor")?;
        let method =
            arkret_wire::DidUrl::new(format!("{}#federation-fanout-key", self.service_did))
                .map_err(anyhow::Error::msg)?;
        let public_key = self.federation_signing_key()?.verifying_key().to_bytes();
        anyhow::ensure!(
            old_method == &method && public_key == expected_public_key && old_key != &public_key,
            "Consent authority rotation differs from the explicit harness configuration"
        );
        let mut anchored = client.clone();
        anchored.consent_current_authority = Some((method, public_key));
        Ok(anchored)
    }

    /// POST `body` to this Station's peer `path` as a request `source` signs
    /// with its own federation key under the service-to-service RFC 9421
    /// profile (`federation.md` §3.2), naming `destination` as the
    /// Destination-Service-ID. A scenario uses it to put exact or deliberately
    /// broken peer bodies in front of the receiver's own checks.
    pub async fn signed_peer_post(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
    ) -> Result<(StatusCode, Vec<u8>)> {
        self.signed_peer_post_with_idempotency_key(source, path, body, destination, None)
            .await
    }

    /// [`Self::signed_peer_post`] carrying the command's `Idempotency-Key`,
    /// covered by the transport signature like every signed peer header.
    pub async fn signed_peer_post_with_idempotency_key(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let request = self.signed_peer_post_request_with_idempotency_key(
            source,
            path,
            body,
            destination,
            idempotency_key,
        )?;
        let response = self
            .http_client
            .execute(request)
            .await
            .with_context(|| format!("signed peer POST {path}"))?;
        let status = response.status();
        Ok((status, response.bytes().await?.to_vec()))
    }

    /// Construct the exact signed peer request without sending it. A live
    /// replay test can clone and resend the identical RFC 9421 transcript
    /// after the source service's accepted DID key state changes.
    pub fn signed_peer_post_request_with_idempotency_key(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<reqwest::Request> {
        self.signed_peer_request("POST", source, path, body, destination, idempotency_key)
    }

    /// Fetch the hosted method history at the path committed by the DID.
    /// Keep the destination pinned to the owned test process.
    pub(crate) async fn hosted_webvh_history(
        &self,
        did: &arkret_wire::Did,
    ) -> Result<Vec<serde_json::Value>> {
        let location = url::Url::parse(&arkret_identity::DidWebvhResolver::log_url(did)?)?;
        anyhow::ensure!(
            location.origin() == self.base_url().origin(),
            "wrong hosted webvh locator"
        );
        let path = location.path();
        let text = self
            .http()
            .get(self.url(path))
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        let entries: Vec<serde_json::Value> = text
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        anyhow::ensure!(!entries.is_empty(), "hosted history is empty");
        arkret_signatures::webvh::validate_webvh_history_at(
            did,
            &entries,
            arkret_canonical::Timestamp::now(),
        )?;
        Ok(entries)
    }

    pub fn signed_peer_get_request(
        &self,
        source: &ArkretServer,
        path: &str,
        destination: &DidCoreId,
    ) -> Result<reqwest::Request> {
        self.signed_peer_request("GET", source, path, &[], destination, None)
    }

    pub(super) fn signed_peer_request(
        &self,
        method: &str,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<reqwest::Request> {
        use arkret_signatures::http_signature::{
            Component, ContentDigest, ContentDigestAlgorithm, SignedRequestParts,
            canonical_message, format_signature_input_component_list, parse_signature_input,
            sign_message,
        };
        let target = self.url(path);
        let authority = match (self.base_url.host_str(), self.base_url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => return Err(anyhow!("the Station base URL has no host")),
        };
        let content_digest = (!body.is_empty())
            .then(|| ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value);
        let mut headers = vec![
            (
                "source-service-id".to_owned(),
                source.service_id().to_string(),
            ),
            ("destination-service-id".to_owned(), destination.to_string()),
        ];
        let mut covered = vec![
            Component::Method,
            Component::TargetUri,
            Component::Authority,
            Component::Header("source-service-id".to_owned()),
            Component::Header("destination-service-id".to_owned()),
        ];
        if let Some(digest) = &content_digest {
            headers.push(("content-type".to_owned(), "application/json".to_owned()));
            headers.push(("content-digest".to_owned(), digest.clone()));
            covered.insert(3, Component::Header("content-digest".to_owned()));
        }
        if source.trust_domain() != self.trust_domain() {
            for (name, domain) in [
                ("source-trust-domain", source.trust_domain()),
                ("destination-trust-domain", self.trust_domain()),
            ] {
                headers.push((name.to_owned(), domain.to_string()));
                covered.push(Component::Header(name.to_owned()));
            }
        }
        if let Some(key) = idempotency_key {
            headers.push(("idempotency-key".to_owned(), key.to_owned()));
            covered.push(Component::Header("idempotency-key".to_owned()));
        }
        let created = arkret_canonical::Timestamp::now().as_second();
        let keyid = format!("{}#federation-fanout-key", source.service_did());
        let nonce = arkret_signatures::http_signature::fresh_transport_nonce()
            .expect("transport randomness");
        let signature_input = format!(
            "{};created={created};expires={};nonce=\"{nonce}\";keyid=\"{keyid}\";alg=\"ed25519\"",
            format_signature_input_component_list("sig1", &covered)
                .map_err(|error| anyhow!("{error}"))?,
            created
                + if path == "/_arkret/peer/signals/relay" {
                    5
                } else {
                    300
                },
        );
        let parsed = parse_signature_input(&signature_input).map_err(|error| anyhow!("{error}"))?;
        let base = canonical_message(
            &SignedRequestParts {
                method: method.to_owned(),
                target_uri: target.clone(),
                authority,
                path: url::Url::parse(&target)?.path().to_owned(),
                headers: headers.clone(),
                body_digest: content_digest,
            },
            &parsed,
        )
        .map_err(|error| anyhow!("{error}"))?;
        let signature = sign_message(&base, &source.federation_signing_key()?);
        let mut request = self
            .http_client
            .request(reqwest::Method::from_bytes(method.as_bytes())?, &target);
        if !body.is_empty() {
            request = request.body(body.to_vec());
        }
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request
            .header("signature-input", signature_input)
            .header("signature", format!("sig1=:{signature}:"))
            .build()
            .with_context(|| format!("build signed peer {method} {path}"))
    }
}
