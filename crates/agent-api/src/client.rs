use std::time::Duration;

use anyhow::{Context, Result};
use reqwest::header::HeaderValue;
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use serde::Serialize;

use crate::{agent_api_base_url, AgentAuthError, AgentCredentials, CredentialStore};

pub const API_PREFIX: &str = "/api/v1/agent/ztna";
pub const AGENT_ID_HEADER: &str = "X-Eguard-Agent-Id";
pub const AGENT_TOKEN_HEADER: &str = "X-Eguard-Agent-Token";

/// Sends authenticated calls to the agent ZTNA API. Credentials are read per
/// call, so a re-enrollment takes effect without restarting the caller.
#[derive(Debug, Clone)]
pub struct AgentApiClient {
    http: Client,
    base_url: String,
    credentials: CredentialStore,
}

impl AgentApiClient {
    pub fn new(
        base_url: &str,
        credentials: CredentialStore,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        // The auth headers are custom, so reqwest would replay them to another
        // host on a redirect. The API never redirects.
        let mut builder = Client::builder().redirect(reqwest::redirect::Policy::none());
        if let Some(timeout) = timeout {
            builder = builder.timeout(timeout);
        }
        Ok(Self {
            http: builder.build().context("build agent api http client")?,
            base_url: agent_api_base_url(base_url),
            credentials,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// `path` is relative to [`API_PREFIX`]. Fails without any network traffic
    /// when the device has no token.
    pub fn request(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        self.authenticated(&self.credentials.load()?, method, path)
    }

    /// POST whose body names the calling agent. The id always comes from the
    /// credentials: the server rejects a body that disagrees with the header.
    pub fn post_as_agent(&self, path: &str, body: &impl Serialize) -> Result<RequestBuilder> {
        let credentials = self.credentials.load()?;
        let mut body = serde_json::to_value(body).context("encode agent api request")?;
        body["agent_id"] = credentials.agent_id.as_str().into();
        Ok(self
            .authenticated(&credentials, Method::POST, path)?
            .json(&body))
    }

    fn authenticated(
        &self,
        credentials: &AgentCredentials,
        method: Method,
        path: &str,
    ) -> Result<RequestBuilder> {
        let agent_id =
            HeaderValue::from_str(&credentials.agent_id).map_err(|_| AgentAuthError::Missing)?;
        let mut token =
            HeaderValue::from_str(&credentials.token).map_err(|_| AgentAuthError::Missing)?;
        token.set_sensitive(true);
        Ok(self
            .http
            .request(method, format!("{}{API_PREFIX}{path}", self.base_url))
            .header(AGENT_ID_HEADER, agent_id)
            .header(AGENT_TOKEN_HEADER, token))
    }

    /// Sends a request; 401 becomes [`AgentAuthError::Rejected`], every other
    /// status is left to the caller.
    pub async fn send(&self, request: RequestBuilder, what: &'static str) -> Result<Response> {
        let response = request
            .send()
            .await
            .with_context(|| format!("send {what}"))?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(AgentAuthError::Rejected.into());
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::is_agent_auth_error;
    use crate::test_support::{store_with, MockServer};

    async fn get(client: &AgentApiClient) -> Result<Response> {
        client
            .send(client.request(Method::GET, "/sessions")?, "test")
            .await
    }

    #[tokio::test]
    async fn sends_both_headers_and_picks_up_a_new_token() {
        let server = MockServer::start(200, "{}");
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), "agent-1", "old");
        let client = AgentApiClient::new(server.url(), store.clone(), None).unwrap();
        get(&client).await.unwrap();
        store
            .save(&AgentCredentials {
                agent_id: "agent-2".into(),
                token: "new".into(),
            })
            .unwrap();
        get(&client).await.unwrap();

        let seen = server.requests();
        assert_eq!(seen[0].line, "GET /api/v1/agent/ztna/sessions");
        assert_eq!(seen[0].header(AGENT_ID_HEADER), Some("agent-1"));
        assert_eq!(seen[0].header(AGENT_TOKEN_HEADER), Some("old"));
        assert_eq!(seen[1].header(AGENT_ID_HEADER), Some("agent-2"));
        assert_eq!(seen[1].header(AGENT_TOKEN_HEADER), Some("new"));
    }

    #[tokio::test]
    async fn missing_token_fails_without_calling_the_server() {
        let server = MockServer::start(200, "{}");
        let dir = tempfile::tempdir().unwrap();
        let client =
            AgentApiClient::new(server.url(), CredentialStore::in_dir(dir.path()), None).unwrap();
        let err = get(&client).await.unwrap_err();
        assert_eq!(err.downcast_ref(), Some(&AgentAuthError::Missing));
        assert!(server.requests().is_empty());
    }

    #[tokio::test]
    async fn unauthorized_is_reported_once_as_rejected() {
        let server = MockServer::start(401, r#"{"error":"agent_authentication_required"}"#);
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), "agent-1", "stale");
        let client = AgentApiClient::new(server.url(), store, None).unwrap();
        let err = get(&client).await.unwrap_err();
        assert!(is_agent_auth_error(&err));
        assert!(!format!("{err:?}").contains("stale"));
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        let other = MockServer::start(200, "{}");
        let server = MockServer::redirecting_to(other.url());
        let dir = tempfile::tempdir().unwrap();
        let store = store_with(dir.path(), "agent-1", "t");
        let client = AgentApiClient::new(server.url(), store, None).unwrap();
        assert_eq!(get(&client).await.unwrap().status(), 302);
        assert!(other.requests().is_empty());
    }
}
