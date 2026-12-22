use metatron_core::{NsId, PermMask};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSession {
    pub username: String,
    pub ns_id: NsId,
    pub perms: PermMask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserGrant {
    pub ns_id: NsId,
    pub perms: PermMask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub username: String,
    pub salt: [u8; 16],
    pub pass_hash: [u8; 32],
    pub grants: Vec<UserGrant>,
    pub enabled: bool,
}
