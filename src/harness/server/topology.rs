use super::*;

impl TestServerGroup {
    pub async fn single(name: &str) -> Result<Self> {
        Ok(Self {
            servers: vec![ArkretServer::spawn(name).await?],
            docker_network: None,
        })
    }

    /// Spawn a mutually wired pre-built Coland mesh while giving every node
    /// its own environment. Durable cross-service scenarios use this to bind
    /// each process to a distinct PostgreSQL database without weakening the
    /// normal role-scoped Describe federation bootstrap.
    pub async fn try_multi_external_with_node_envs(
        name: &str,
        node_envs: &[Vec<(String, String)>],
    ) -> Result<Option<Self>> {
        use crate::scenarios::_helpers::external_binary::{COLAND_SPEC, locate_external_binary};

        let Some(bin_path) = locate_external_binary(&COLAND_SPEC) else {
            return Ok(None);
        };
        let servers =
            Self::spawn_external_federated_with_node_envs(name, node_envs, &bin_path).await?;
        Ok(Some(Self {
            servers,
            docker_network: None,
        }))
    }

    /// Spawn `count` pre-built coland binaries with each node wired to every
    /// other through endpoint-only `COLAND_FEDERATION_PEERS` entries. Ports
    /// are reserved up front and each node resolves the peer service DID from
    /// standard describe after startup. Without the resulting mutual mesh, an inbound
    /// `/_arkret/peer/events` submission can never resolve the source peer's
    /// ServiceDescribe, so the federation profile gate falls back to
    /// `federation_minimal` and rejects core kinds like `ak.message.create`.
    ///
    /// The outbound dispatcher is disabled (`COLAND_FEDERATION_OUTBOUND=false`)
    /// because federation scenarios drive cross-server delivery with explicit
    /// `/_arkret/peer/events` POSTs; leaving the background dispatcher on would
    /// race those deterministic submissions with unsolicited broadcasts.
    async fn spawn_external_federated(
        name: &str,
        count: usize,
        bin_path: &Path,
    ) -> Result<Vec<ArkretServer>> {
        let mut databases = Vec::with_capacity(count);
        let mut node_envs = Vec::with_capacity(count);
        for _ in 0..count {
            let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?
                .context(
                    "federated Coland Cotest runtime requires one isolated PostgreSQL database per node",
                )?;
            node_envs.push(vec![(
                "DATABASE_URL".to_owned(),
                database.connect_url.clone(),
            )]);
            databases.push(database);
        }
        let mut servers =
            Self::spawn_external_federated_with_node_envs(name, &node_envs, bin_path).await?;
        for (server, database) in servers.iter_mut().zip(databases) {
            server._database = Some(database);
        }
        Ok(servers)
    }

    async fn spawn_external_federated_with_node_envs(
        name: &str,
        node_envs: &[Vec<(String, String)>],
        bin_path: &Path,
    ) -> Result<Vec<ArkretServer>> {
        let count = node_envs.len();
        if count == 0 {
            return Err(anyhow!("federated Coland group requires at least one node"));
        }
        let shared_trust_domain = test_trust_domain(name);
        let tls = Arc::new(HarnessTls::new()?);
        struct Pending {
            name: String,
            port: ReservedPort,
            metrics: ReservedPort,
            url: String,
        }

        let mut pending = Vec::with_capacity(count);
        for index in 0..count {
            let node_name = format!("{name}-{index}");
            let port = reserve_port()?;
            let metrics = reserve_port()?;
            let url = format!("https://127.0.0.1:{}", port.port());
            pending.push(Pending {
                name: node_name,
                port,
                metrics,
                url,
            });
        }

        let peer_lists: Vec<String> = (0..count)
            .map(|index| {
                pending
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != index)
                    .map(|(_, peer)| peer.url.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect();

        let mut servers = Vec::with_capacity(count);
        for (index, node) in pending.into_iter().enumerate() {
            let mut owned_env = node_envs[index].clone();
            owned_env.retain(|(key, _)| {
                !matches!(
                    key.as_str(),
                    "COLAND_FEDERATION_PEERS" | "COLAND_TRUST_DOMAIN"
                )
            });
            if !owned_env
                .iter()
                .any(|(key, _)| key == "COLAND_FEDERATION_OUTBOUND")
            {
                owned_env.push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "false".to_owned()));
            }
            owned_env.push((
                "COLAND_FEDERATION_PEERS".to_owned(),
                peer_lists[index].clone(),
            ));
            owned_env.push((
                "COLAND_TRUST_DOMAIN".to_owned(),
                shared_trust_domain.clone(),
            ));
            let extra_env = owned_env
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>();
            match ArkretServer::spawn_external_binary_with_ports_env_and_tls(
                &node.name,
                bin_path,
                node.port,
                node.metrics,
                &extra_env,
                tls.clone(),
                true,
            )
            .await
            {
                Ok(server) => servers.push(server),
                Err(error) => {
                    drop(servers);
                    return Err(error);
                }
            }
        }
        Ok(servers)
    }

    pub async fn multi(name: &str, count: usize) -> Result<Self> {
        // In process mode, spawn the pre-built Coland binaries as a
        // mutually-wired federation mesh so inbound
        // `/_arkret/peer/events` submissions can resolve each peer's
        // ServiceDescribe (see `spawn_external_federated`). Docker mode uses
        // the container path below.
        if sut_runtime_mode() == SutRuntimeMode::Process {
            use crate::scenarios::_helpers::external_binary::{
                COLAND_SPEC, locate_external_binary,
            };
            if let Some(bin_path) = locate_external_binary(&COLAND_SPEC) {
                let servers = Self::spawn_external_federated(name, count, &bin_path).await?;
                return Ok(Self {
                    servers,
                    docker_network: None,
                });
            }
        }

        let docker_network = if sut_runtime_mode() == SutRuntimeMode::Docker {
            let network_name = format!(
                "cotest-{}-{}-{}",
                sanitize_runtime_name(name),
                std::process::id(),
                arkret_canonical::Timestamp::now().as_millisecond()
            );
            docker_create_network(&network_name)?;
            Some(network_name)
        } else {
            None
        };
        let mut servers = Vec::with_capacity(count);
        let shared_trust_domain = test_trust_domain(name);
        for index in 0..count {
            match ArkretServer::spawn_with_network_and_env(
                &format!("{name}-{index}"),
                docker_network.as_deref(),
                &[("COLAND_TRUST_DOMAIN", shared_trust_domain.as_str())],
            )
            .await
            {
                Ok(server) => servers.push(server),
                Err(error) => {
                    drop(servers);
                    if let Some(network_name) = &docker_network {
                        let _ = docker_remove_network(network_name);
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            servers,
            docker_network,
        })
    }

    pub fn server(&self, index: usize) -> &ArkretServer {
        &self.servers[index]
    }

    pub fn server_mut(&mut self, index: usize) -> &mut ArkretServer {
        &mut self.servers[index]
    }

    pub fn server_pair_mut(
        &mut self,
        first: usize,
        second: usize,
    ) -> (&mut ArkretServer, &mut ArkretServer) {
        assert!(first < second);
        let (before, after) = self.servers.split_at_mut(second);
        (&mut before[first], &mut after[0])
    }

    pub fn len(&self) -> usize {
        self.servers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }
}

impl Drop for TestServerGroup {
    fn drop(&mut self) {
        self.servers.clear();
        if let Some(network_name) = self.docker_network.take() {
            let _ = docker_remove_network(&network_name);
        }
    }
}
