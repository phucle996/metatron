use metatron_core::{NamespaceSpec, PermMask, ReplicationMode};
use serde::{Deserialize, Serialize};

fn default_one_u16() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetaCommand {
    RegisterNode {
        node_id: u32,
        client_addr: String,
        peer_addr: String,
        core_count: u16,
        now_ms: u64,
    },
    MarkNodeAlive {
        node_id: u32,
        alive: bool,
        now_ms: u64,
    },
    RemoveNode {
        node_id: u32,
    },
    CreateNamespace {
        spec: NamespaceSpec,
        replication_mode: ReplicationMode,
        replication_factor: u8,
        #[serde(default = "default_one_u16")]
        durable_partitions: u16,
    },
    DropNamespace {
        ns_id: u32,
    },
    UpsertUserGrant {
        username: String,
        password_salt: Option<Vec<u8>>,
        password_hash: Option<Vec<u8>>,
        ns_id: u32,
        perms: PermMask,
    },
    RevokeUserGrant {
        username: String,
        ns_id: u32,
    },
    PromoteDurablePrimary {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        new_primary: u32,
        min_epoch: u64,
    },
    ReportReplicaLsn {
        ns_id: u32,
        #[serde(default)]
        partition_id: u16,
        node_id: u32,
        applied_lsn: u64,
    },
}
