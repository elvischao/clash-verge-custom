use crate::{
    config::encrypt::{decrypt_data, encrypt_data},
    utils::dirs,
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use tokio::fs;

const AUTH_FILE: &str = "auth.json";

/// Persisted panel login. Only the subscription URL is kept: it is the sole
/// credential needed after sign-in, and it never leaves the backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSession {
    pub email: String,
    pub subscribe_url: String,
    /// Profile created from `subscribe_url`, so re-login refreshes instead of duplicating.
    pub profile_uid: Option<String>,
}

/// Login state shown in the UI, without the credential.
#[derive(Debug, Clone, Serialize, specta::Type)]
pub struct AuthAccount {
    pub email: String,
    pub subscribe_url: String,
}

impl From<&AuthSession> for AuthAccount {
    fn from(session: &AuthSession) -> Self {
        Self {
            email: session.email.clone(),
            subscribe_url: session.subscribe_url.clone(),
        }
    }
}

fn path() -> Result<std::path::PathBuf> {
    Ok(dirs::app_home_dir()?.join(AUTH_FILE))
}

pub async fn load() -> Result<Option<AuthSession>> {
    let file = path()?;
    if !fs::try_exists(&file).await.unwrap_or(false) {
        return Ok(None);
    }

    let encrypted = fs::read_to_string(&file).await?;
    let json = decrypt_data(encrypted.trim()).map_err(|e| anyhow::anyhow!("failed to decrypt auth file: {e}"))?;

    Ok(Some(serde_json::from_str(&json)?))
}

pub async fn save(session: &AuthSession) -> Result<()> {
    let json = serde_json::to_string(session)?;
    let encrypted = encrypt_data(&json).map_err(|e| anyhow::anyhow!("failed to encrypt auth file: {e}"))?;

    fs::write(path()?, encrypted).await?;
    Ok(())
}

pub async fn clear() -> Result<()> {
    let file = path()?;
    if fs::try_exists(&file).await.unwrap_or(false) {
        fs::remove_file(file).await?;
    }
    Ok(())
}
