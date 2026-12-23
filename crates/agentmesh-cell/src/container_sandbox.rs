use agentmesh_core::{
    CellId, CellSandboxPort, ConversationCellSpec, CoreError, LlmMessage, ProposedMessage, Result,
};
use async_trait::async_trait;
use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig};
use bollard::query_parameters::{CreateContainerOptionsBuilder, RemoveContainerOptionsBuilder};
use tracing::info;

/// Optional ephemeral Docker/Podman container sandbox (`--features container`, T-14).
/// Runs with `network_mode: "none"`, read-only rootfs, and `cap_drop: ["ALL"]`.
pub struct ContainerCellSandbox {
    docker: Docker,
    image: String,
}

impl ContainerCellSandbox {
    pub fn connect_local(image: String) -> Result<Self> {
        let docker = Docker::connect_with_local_defaults()
            .map_err(|e| CoreError::ConfigError(format!("docker connect: {e}")))?;
        Ok(Self { docker, image })
    }

    fn container_name(cell_id: CellId) -> String {
        format!("agentmesh-cell-{}", cell_id.0)
    }

    /// Build hardened ephemeral container config with zero external network access.
    pub fn hardened_config(&self) -> ContainerCreateBody {
        ContainerCreateBody {
            image: Some(self.image.clone()),
            host_config: Some(HostConfig {
                network_mode: Some("none".into()),
                readonly_rootfs: Some(true),
                cap_drop: Some(vec!["ALL".into()]),
                memory: Some(128 * 1024 * 1024),
                ..Default::default()
            }),
            ..Default::default()
        }
    }
}

#[async_trait]
impl CellSandboxPort for ContainerCellSandbox {
    async fn propose_turn(
        &self,
        cell: &ConversationCellSpec,
        _transcript: &[LlmMessage],
        turn_index: u32,
    ) -> Result<ProposedMessage> {
        let name = Self::container_name(cell.cell_id);
        let opts = CreateContainerOptionsBuilder::new().name(&name).build();
        let cfg = self.hardened_config();
        let _ = self
            .docker
            .create_container(Some(opts), cfg)
            .await
            .map_err(|e| CoreError::CellTerminated(format!("container create: {e}")))?;
        info!(cell_id = %cell.cell_id, "created isolated network-none cell container");
        Ok(ProposedMessage {
            cell_id: cell.cell_id,
            turn_index,
            content: String::new(),
        })
    }

    async fn cleanup(&self, cell_id: CellId) -> Result<()> {
        let name = Self::container_name(cell_id);
        let opts = RemoveContainerOptionsBuilder::new().force(true).build();
        let _ = self.docker.remove_container(&name, Some(opts)).await;
        Ok(())
    }
}
