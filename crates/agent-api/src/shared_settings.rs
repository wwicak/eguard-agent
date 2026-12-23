use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::credentials::{replace_user_readable, shared_dir};

const SETTINGS_FILE: &str = "agent-settings.json";

/// Applied agent settings the tray needs. `agent.conf` is readable by
/// administrators only, while the tray runs as the signed-in user, so the
/// service publishes the few values that are safe to show. Never add secrets.
///
/// Users cannot write the file: the tray sends its API token to the server
/// address found here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSettings {
    /// `section.key` as in `agent.conf`.
    values: BTreeMap<String, String>,
}

impl SharedSettings {
    pub fn set(&mut self, section: &str, key: &str, value: impl ToString) {
        self.values
            .insert(format!("{section}.{key}"), value.to_string());
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        self.values
            .get(&format!("{section}.{key}"))
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    }

    pub fn path() -> PathBuf {
        shared_dir().join(SETTINGS_FILE)
    }

    /// Missing or malformed files count as empty.
    pub fn load() -> Self {
        Self::load_from(&Self::path())
    }

    /// Writes only when the content changed. Returns whether it wrote.
    pub fn publish(&self) -> Result<bool> {
        self.publish_to(&Self::path())
    }

    fn load_from(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    fn publish_to(&self, path: &Path) -> Result<bool> {
        if path.exists() && Self::load_from(path) == *self {
            return Ok(false);
        }
        replace_user_readable(path, &serde_json::to_vec_pretty(self)?)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publishes_only_changes_and_reads_them_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tray").join(SETTINGS_FILE);
        assert_eq!(SharedSettings::load_from(&path), SharedSettings::default());

        let mut settings = SharedSettings::default();
        settings.set("agent", "server_addr", "10.0.0.5:50053");
        settings.set("ztna", "enabled", true);
        assert!(settings.publish_to(&path).unwrap());
        assert!(!settings.publish_to(&path).unwrap());

        let loaded = SharedSettings::load_from(&path);
        assert_eq!(loaded.get("agent", "server_addr"), Some("10.0.0.5:50053"));
        assert_eq!(loaded.get("ztna", "enabled"), Some("true"));
        assert_eq!(loaded.get("ztna", "missing"), None);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_not_writable_by_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        SharedSettings::default().publish_to(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o022, 0);
    }
}
