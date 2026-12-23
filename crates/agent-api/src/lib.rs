//! Authenticated agent ZTNA API shared by the agent service and the tray:
//! where it lives (`base_url`), who is calling (`credentials`) and how a call
//! is sent (`client`).

mod base_url;
mod client;
mod credentials;
mod shared_settings;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use base_url::{agent_api_base_url, DEFAULT_AGENT_API_BASE_URL};
pub use client::{AgentApiClient, AGENT_ID_HEADER, AGENT_TOKEN_HEADER, API_PREFIX};
pub use credentials::{is_agent_auth_error, AgentAuthError, AgentCredentials, CredentialStore};
pub use shared_settings::SharedSettings;
