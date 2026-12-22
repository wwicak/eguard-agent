use agent_api::{AgentApiClient, CredentialStore};
use anyhow::{anyhow, Context, Result};
use reqwest::{Method, Response};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct PamHttpClient {
    api: AgentApiClient,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckoutRequest {
    pub agent_id: String,
    pub app_id: String,
    pub credential_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_duration_min: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temp_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckoutEnvelope {
    pub status: String,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub checkout: Option<CheckoutRecord>,
    #[serde(default)]
    pub credential: Option<ResolvedCredential>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub mfa_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CheckoutRecord {
    pub id: i64,
    pub credential_id: i64,
    pub agent_id: String,
    #[serde(default)]
    pub user_id: String,
    pub status: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ResolvedCredential {
    pub id: i64,
    pub credential_type: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key_pem: String,
    #[serde(default)]
    pub passphrase: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ListCheckoutsEnvelope {
    pub status: String,
    #[serde(default)]
    pub checkouts: Vec<PamCheckoutRecord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PamCheckoutRecord {
    pub id: i64,
    pub credential_id: i64,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BrowserTerminalSessionRequest {
    pub agent_id: String,
    pub app_id: String,
    pub credential_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_duration_min: Option<i32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ApprovalStatusEnvelope {
    pub status: String,
    #[serde(default)]
    pub mfa_status: Option<String>,
    #[serde(default)]
    pub challenge_id: Option<String>,
    #[serde(default)]
    pub checkout: Option<CheckoutRecord>,
    #[serde(default)]
    pub credential: Option<ResolvedCredential>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrowserTerminalSessionEnvelope {
    pub status: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub expires_at: String,
    #[serde(default)]
    pub checkout_id: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BastionSessionRequest {
    pub agent_id: String,
    pub app_id: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BastionSessionEnvelope {
    pub status: String,
    #[serde(default)]
    pub session: Option<BastionSessionRecord>,
    #[serde(default)]
    pub profile: Option<BastionProfileRecord>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BastionSessionRecord {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub profile_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub launch_url: String,
    #[serde(default)]
    pub access_token: String,
    #[serde(default)]
    pub proxy_host: String,
    #[serde(default)]
    pub proxy_port: i32,
    #[serde(default)]
    pub proxy_username: String,
    #[serde(default)]
    pub proxy_password: String,
    #[serde(default)]
    pub proxy_mode: String,
    #[serde(default)]
    pub proxy_host_key_hint: String,
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BastionProfileRecord {
    #[serde(default)]
    pub profile_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub bastion_host: String,
    #[serde(default)]
    pub bastion_port: i32,
    #[serde(default)]
    pub jump_username: String,
    #[serde(default)]
    pub web_launch_url: String,
}

impl PamHttpClient {
    /// Uses the credentials the agent service shares with the tray.
    pub fn new(base_url: impl AsRef<str>) -> Result<Self> {
        Self::with_credentials(base_url, CredentialStore::shared())
    }

    pub fn with_credentials(
        base_url: impl AsRef<str>,
        credentials: CredentialStore,
    ) -> Result<Self> {
        Ok(Self {
            api: AgentApiClient::new(base_url.as_ref(), credentials, None)?,
        })
    }

    pub async fn checkout(&self, req: &CheckoutRequest) -> Result<CheckoutEnvelope> {
        let request = self.api.post_as_agent("/pam/checkouts", req)?;
        let resp = self.api.send(request, "pam checkout request").await?;
        if matches!(resp.status().as_u16(), 202 | 403 | 409) {
            return decode(resp, "pam pending/deny response").await;
        }
        decode(
            ensure_success(resp, "pam checkout")?,
            "pam checkout response",
        )
        .await
    }

    pub async fn list_checkouts(&self) -> Result<ListCheckoutsEnvelope> {
        let request = self.api.request(Method::GET, "/pam/checkouts")?;
        let resp = self.api.send(request, "pam list checkouts request").await?;
        decode(
            ensure_success(resp, "pam list checkouts")?,
            "pam list checkouts response",
        )
        .await
    }

    pub async fn approval_status(&self, challenge_id: &str) -> Result<ApprovalStatusEnvelope> {
        let request = self
            .api
            .request(Method::GET, "/tunnel/approval-status")?
            .query(&[("challenge_id", challenge_id)]);
        let resp = self
            .api
            .send(request, "pam approval status request")
            .await?;
        if matches!(resp.status().as_u16(), 200 | 409) {
            return decode(resp, "pam approval status response").await;
        }
        Err(anyhow!(
            "pam approval status failed: status={}",
            resp.status()
        ))
    }

    pub async fn checkin(&self, checkout_id: i64, reason: Option<&str>) -> Result<()> {
        let request = self
            .api
            .request(
                Method::POST,
                &format!("/pam/checkouts/{checkout_id}/checkin"),
            )?
            .json(&serde_json::json!({ "reason": reason.unwrap_or("") }));
        let resp = self.api.send(request, "pam checkin request").await?;
        ensure_success(resp, "pam checkin").map(drop)
    }

    pub async fn create_browser_terminal_session(
        &self,
        req: &BrowserTerminalSessionRequest,
    ) -> Result<BrowserTerminalSessionEnvelope> {
        let request = self.api.post_as_agent("/browser-terminal/session", req)?;
        let resp = self
            .api
            .send(request, "browser terminal session request")
            .await?;
        decode(
            ensure_success(resp, "browser terminal session")?,
            "browser terminal session response",
        )
        .await
    }

    pub async fn create_bastion_session(
        &self,
        req: &BastionSessionRequest,
    ) -> Result<BastionSessionEnvelope> {
        let request = self.api.post_as_agent("/bastion-sessions", req)?;
        let resp = self.api.send(request, "bastion session request").await?;
        decode(
            ensure_success(resp, "bastion session")?,
            "bastion session response",
        )
        .await
    }

    pub async fn touch_bastion_session_connected(&self, session_id: &str) -> Result<()> {
        let path = format!("/bastion-sessions/{}/connected", session_id.trim());
        let request = self.api.request(Method::POST, &path)?;
        let resp = self
            .api
            .send(request, "bastion session connected request")
            .await?;
        ensure_success(resp, "bastion session connected").map(drop)
    }

    pub async fn close_bastion_session(&self, session_id: &str) -> Result<()> {
        let path = format!("/bastion-sessions/{}", session_id.trim());
        let request = self.api.request(Method::DELETE, &path)?;
        let resp = self
            .api
            .send(request, "bastion session close request")
            .await?;
        ensure_success(resp, "bastion session close").map(drop)
    }
}

fn ensure_success(resp: Response, what: &str) -> Result<Response> {
    if resp.status().is_success() {
        Ok(resp)
    } else {
        Err(anyhow!("{what} failed: status={}", resp.status()))
    }
}

async fn decode<T: DeserializeOwned>(resp: Response, what: &'static str) -> Result<T> {
    resp.json().await.with_context(|| format!("decode {what}"))
}

#[cfg(test)]
mod tests {
    use agent_api::test_support::{store_with, MockServer};
    use agent_api::{is_agent_auth_error, AGENT_ID_HEADER, AGENT_TOKEN_HEADER};

    use super::*;

    fn checkout_request() -> CheckoutRequest {
        CheckoutRequest {
            agent_id: "stale-id-from-agent-conf".into(),
            app_id: "ssh-prod".into(),
            credential_id: 7,
            user_id: None,
            reason: None,
            requested_duration_min: None,
            source_ip: None,
            temp_token: None,
        }
    }

    #[tokio::test]
    async fn every_call_uses_the_agent_route_and_both_headers() {
        let server = MockServer::start(200, r#"{"status":"ok"}"#);
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), "agent-1", "token-1");
        let client = PamHttpClient::with_credentials(server.url(), store).unwrap();

        client.checkout(&checkout_request()).await.unwrap();
        client.list_checkouts().await.unwrap();
        client.approval_status("c 1").await.unwrap();
        client.checkin(9, Some("done")).await.unwrap();
        client
            .create_browser_terminal_session(&BrowserTerminalSessionRequest {
                agent_id: "stale".into(),
                app_id: "ssh-prod".into(),
                credential_id: 7,
                user_id: None,
                requested_duration_min: None,
            })
            .await
            .unwrap();
        client
            .create_bastion_session(&BastionSessionRequest {
                agent_id: "stale".into(),
                app_id: "ssh-prod".into(),
            })
            .await
            .unwrap();
        client.touch_bastion_session_connected("s-1").await.unwrap();
        client.close_bastion_session("s-1").await.unwrap();

        let seen = server.requests();
        let lines: Vec<&str> = seen.iter().map(|r| r.line.as_str()).collect();
        assert_eq!(
            lines,
            [
                "POST /api/v1/agent/ztna/pam/checkouts",
                "GET /api/v1/agent/ztna/pam/checkouts",
                "GET /api/v1/agent/ztna/tunnel/approval-status?challenge_id=c+1",
                "POST /api/v1/agent/ztna/pam/checkouts/9/checkin",
                "POST /api/v1/agent/ztna/browser-terminal/session",
                "POST /api/v1/agent/ztna/bastion-sessions",
                "POST /api/v1/agent/ztna/bastion-sessions/s-1/connected",
                "DELETE /api/v1/agent/ztna/bastion-sessions/s-1",
            ]
        );
        for request in &seen {
            assert_eq!(request.header(AGENT_ID_HEADER), Some("agent-1"));
            assert_eq!(request.header(AGENT_TOKEN_HEADER), Some("token-1"));
            assert!(!request.body.contains("stale"), "{}", request.body);
        }
    }

    #[tokio::test]
    async fn missing_token_makes_no_request() {
        let server = MockServer::start(200, "{}");
        let dir = tempfile::tempdir().unwrap();
        let client =
            PamHttpClient::with_credentials(server.url(), CredentialStore::in_dir(dir.path()))
                .unwrap();
        let err = client.checkout(&checkout_request()).await.unwrap_err();
        assert!(is_agent_auth_error(&err));
        assert!(server.requests().is_empty());
    }

    #[tokio::test]
    async fn policy_denial_is_still_returned_as_a_decision() {
        let server = MockServer::start(403, r#"{"status":"denied","reason":"hours"}"#);
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), "agent-1", "t");
        let client = PamHttpClient::with_credentials(server.url(), store).unwrap();
        let denied = client.checkout(&checkout_request()).await.unwrap();
        assert_eq!(denied.reason.as_deref(), Some("hours"));
    }
}
