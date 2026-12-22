use agent_api::{AgentApiClient, CredentialStore, DEFAULT_AGENT_API_BASE_URL};
use anyhow::{anyhow, Context, Result};
use reqwest::{Method, Response};
use tracing::info;

use crate::types::{TunnelDecision, TunnelRequest, TunnelSession};

#[derive(Debug, Clone)]
pub struct TunnelClientConfig {
    pub base_url: String,
    pub request_timeout_secs: u64,
}

impl Default for TunnelClientConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_AGENT_API_BASE_URL.to_string(),
            request_timeout_secs: 10,
        }
    }
}

#[derive(Clone)]
pub struct TunnelClient {
    api: AgentApiClient,
}

impl TunnelClient {
    /// Uses the credentials the agent service shares with the tray.
    pub fn new(cfg: TunnelClientConfig) -> Result<Self> {
        Self::with_credentials(cfg, CredentialStore::shared())
    }

    pub fn with_credentials(cfg: TunnelClientConfig, credentials: CredentialStore) -> Result<Self> {
        let timeout = std::time::Duration::from_secs(cfg.request_timeout_secs);
        Ok(Self {
            api: AgentApiClient::new(&cfg.base_url, credentials, Some(timeout))?,
        })
    }

    pub async fn request_tunnel(&self, req: &TunnelRequest) -> Result<TunnelDecision> {
        let base_url = self.api.base_url();
        info!(base_url = %base_url, app_id = %req.app_id, forward_host = ?req.forward_host, forward_port = ?req.forward_port, "ztna request_tunnel send start");
        let request = self.api.post_as_agent("/tunnel/request", req)?;
        let resp = self.api.send(request, "ztna request_tunnel").await?;
        info!(base_url = %base_url, status = %resp.status(), "ztna request_tunnel send complete");
        let decision = ensure_success(resp, "request_tunnel")?
            .json::<TunnelDecision>()
            .await
            .context("decode ztna tunnel decision")?;
        info!(status = %decision.status, has_grant = decision.grant.is_some(), "ztna request_tunnel decode complete");
        Ok(decision)
    }

    pub async fn release_tunnel(&self, session_id: &str) -> Result<()> {
        let request = self
            .api
            .request(Method::POST, "/tunnel/release")?
            .json(&serde_json::json!({ "session_id": session_id }));
        let resp = self.api.send(request, "ztna release_tunnel").await?;
        ensure_success(resp, "release_tunnel").map(drop)
    }

    pub async fn list_sessions(&self) -> Result<Vec<TunnelSession>> {
        let request = self.api.request(Method::GET, "/sessions")?;
        let resp = self.api.send(request, "ztna list_sessions").await?;
        let value = ensure_success(resp, "list_sessions")?
            .json::<serde_json::Value>()
            .await
            .context("decode ztna sessions payload")?;
        let sessions = value
            .get("sessions")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        serde_json::from_value::<Vec<TunnelSession>>(sessions).context("parse ztna sessions")
    }
}

fn ensure_success(resp: Response, what: &str) -> Result<Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(anyhow!("ztna {what} failed: status={}", resp.status()))
    }
}

#[cfg(test)]
mod tests {
    use agent_api::test_support::{store_with, MockServer};
    use agent_api::{is_agent_auth_error, AGENT_ID_HEADER, AGENT_TOKEN_HEADER};

    use super::*;

    fn client(url: &str, store: CredentialStore) -> TunnelClient {
        let cfg = TunnelClientConfig {
            base_url: url.to_string(),
            request_timeout_secs: 5,
        };
        TunnelClient::with_credentials(cfg, store).unwrap()
    }

    fn tunnel_request() -> TunnelRequest {
        TunnelRequest {
            agent_id: "stale".into(),
            app_id: "ssh-prod".into(),
            agent_wg_public_key: "pk".into(),
            forward_host: None,
            forward_port: None,
            preferred_transport: "wireguard".into(),
        }
    }

    #[tokio::test]
    async fn every_call_uses_the_agent_route_and_both_headers() {
        let server = MockServer::start(200, r#"{"status":"pending","sessions":[]}"#);
        let dir = tempfile::tempdir().unwrap();
        let client = client(server.url(), store_with(dir.path(), "agent-1", "token-1"));
        client.request_tunnel(&tunnel_request()).await.unwrap();
        client.release_tunnel("s-1").await.unwrap();
        client.list_sessions().await.unwrap();

        let seen = server.requests();
        let lines: Vec<&str> = seen.iter().map(|r| r.line.as_str()).collect();
        assert_eq!(
            lines,
            [
                "POST /api/v1/agent/ztna/tunnel/request",
                "POST /api/v1/agent/ztna/tunnel/release",
                "GET /api/v1/agent/ztna/sessions",
            ]
        );
        for request in &seen {
            assert_eq!(request.header(AGENT_ID_HEADER), Some("agent-1"));
            assert_eq!(request.header(AGENT_TOKEN_HEADER), Some("token-1"));
        }
        assert!(seen[0].body.contains(r#""agent_id":"agent-1""#));
        assert!(seen[1].body.contains("s-1"));
    }

    #[tokio::test]
    async fn missing_token_makes_no_request() {
        let server = MockServer::start(200, "{}");
        let dir = tempfile::tempdir().unwrap();
        let client = client(server.url(), CredentialStore::in_dir(dir.path()));
        let err = client.request_tunnel(&tunnel_request()).await.unwrap_err();
        assert!(is_agent_auth_error(&err));
        assert!(server.requests().is_empty());
    }
}
