use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const CREDENTIALS_FILE: &str = "ztna-agent-credentials.json";

/// Agent identity plus the API token the server issued for exactly that id.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCredentials {
    pub agent_id: String,
    #[serde(rename = "agent_api_token")]
    pub token: String,
}

impl fmt::Debug for AgentCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentCredentials")
            .field("agent_id", &self.agent_id)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Authentication failures only a re-enrollment can fix. The text is shown to
/// the user as is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentAuthError {
    /// No usable token on this device (e.g. upgraded without re-enrolling).
    Missing,
    /// The server answered 401.
    Rejected,
}

impl fmt::Display for AgentAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::Missing => "This device is not registered for ZTNA access yet.",
            Self::Rejected => "The server did not accept this device's ZTNA registration.",
        };
        write!(
            f,
            "{reason} Reinstall eGuard with a new installer from the admin portal."
        )
    }
}

impl std::error::Error for AgentAuthError {}

pub fn is_agent_auth_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AgentAuthError>().is_some()
}

/// Credentials file in the directory the agent service shares with the tray.
/// Nothing is cached: every load sees the latest enrollment.
#[derive(Debug, Clone)]
pub struct CredentialStore {
    path: PathBuf,
}

impl CredentialStore {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join(CREDENTIALS_FILE),
        }
    }

    /// Always the shared directory, never the tray's per-user fallback: only
    /// the service writes credentials.
    pub fn shared() -> Self {
        Self::in_dir(&shared_dir())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unreadable, malformed and blank files all count as missing.
    pub fn load(&self) -> std::result::Result<AgentCredentials, AgentAuthError> {
        let raw = fs::read_to_string(&self.path).map_err(|_| AgentAuthError::Missing)?;
        let parsed: AgentCredentials =
            serde_json::from_str(&raw).map_err(|_| AgentAuthError::Missing)?;
        let credentials = AgentCredentials {
            agent_id: parsed.agent_id.trim().to_string(),
            token: parsed.token.trim().to_string(),
        };
        if credentials.agent_id.is_empty() || credentials.token.is_empty() {
            return Err(AgentAuthError::Missing);
        }
        Ok(credentials)
    }

    /// Atomically replaces the credentials. The file is readable, but not
    /// writable, by standard users from the moment it is created.
    pub fn save(&self, credentials: &AgentCredentials) -> Result<()> {
        replace_user_readable(&self.path, &serde_json::to_vec(credentials)?)
    }
}

/// Atomically replaces a file that standard users may read but not write.
pub(crate) fn replace_user_readable(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = path.with_extension(format!("{}-{nonce}.tmp", std::process::id()));
    let written = write_new(&tmp, data).and_then(|()| fs::rename(&tmp, path));
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written.with_context(|| format!("write {}", path.display()))
}

fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = create_user_readable(path)?;
    file.write_all(data)?;
    file.sync_all()
}

#[cfg(unix)]
fn create_user_readable(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
}

/// The shared directory grants Users modify by inheritance, so the file needs
/// its own protected DACL: SYSTEM and Administrators full, Users read. Setting
/// it at creation leaves no window in which a user could open it for writing.
#[cfg(target_os = "windows")]
fn create_user_readable(path: &Path) -> io::Result<File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, GENERIC_WRITE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
    };

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: all pointers outlive the calls; the descriptor is freed once and
    // the returned handle is owned by exactly one `File`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
        .map_err(io::Error::from)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: false.into(),
        };
        let handle = CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            Some(&attributes),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        );
        let _ = LocalFree(HLOCAL(descriptor.0));
        Ok(File::from_raw_handle(handle.map_err(io::Error::from)?.0))
    }
}

pub(crate) fn shared_dir() -> PathBuf {
    if let Some(dir) = std::env::var("EGUARD_TRAY_DATA_DIR")
        .ok()
        .map(|raw| raw.trim().to_string())
        .filter(|raw| !raw.is_empty())
    {
        return PathBuf::from(dir);
    }
    if cfg!(target_os = "windows") {
        return PathBuf::from(r"C:\ProgramData\eGuard\tray");
    }
    dirs::data_local_dir()
        .unwrap_or_default()
        .join("eGuard")
        .join("tray")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials(token: &str) -> AgentCredentials {
        AgentCredentials {
            agent_id: "agent-1".into(),
            token: token.into(),
        }
    }

    #[test]
    fn save_replaces_the_previous_token_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let store = CredentialStore::in_dir(&dir.path().join("tray"));
        assert_eq!(store.load(), Err(AgentAuthError::Missing));
        store.save(&credentials("first")).unwrap();
        store.save(&credentials("second")).unwrap();
        assert_eq!(store.load(), Ok(credentials("second")));
        let files = fs::read_dir(dir.path().join("tray")).unwrap().count();
        assert_eq!(files, 1);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_not_writable_by_other_users() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let store = CredentialStore::in_dir(dir.path());
        store.save(&credentials("t")).unwrap();
        let mode = fs::metadata(store.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o022, 0);
    }

    #[test]
    fn blank_or_malformed_files_count_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let store = CredentialStore::in_dir(dir.path());
        for raw in ["", "{", r#"{"agent_id":"a","agent_api_token":" "}"#] {
            fs::write(store.path(), raw).unwrap();
            assert_eq!(store.load(), Err(AgentAuthError::Missing), "{raw}");
        }
    }

    #[test]
    fn debug_output_never_contains_the_token() {
        let printed = format!("{:?}", credentials("sekret"));
        assert!(printed.contains("agent-1") && !printed.contains("sekret"));
    }

    #[test]
    fn user_message_says_how_to_fix_it() {
        for err in [AgentAuthError::Missing, AgentAuthError::Rejected] {
            assert!(err
                .to_string()
                .contains("Reinstall eGuard with a new installer from the admin portal"));
        }
    }
}
