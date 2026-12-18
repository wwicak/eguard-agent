//! Read-only server address resolution.
//!
//! `AgentConfig::load()` has side effects (legacy bootstrap rewrite, missing
//! config recovery) and `AgentConfig::default()` probes the host (MAC/agent-id
//! detection). Short-lived helper commands such as `uninstall-authorize` only
//! need the server address, so this module mirrors the precedence of
//! `load()` for `server_addr` without touching disk state:
//!
//! 1. agent.conf `[agent] server_addr|server`, overridden by `[server] address(+grpc_port)`
//! 2. bootstrap.conf `[server] address(+grpc_port)` (only when it parses and validates)
//! 3. env `EGUARD_SERVER_ADDR` / `EGUARD_SERVER` — only when nothing above set it,
//!    or when `EGUARD_SERVER_ADDR_FORCE` is truthy.

use serde::Deserialize;

use super::bootstrap::parse_bootstrap_config;
use super::crypto::read_agent_config_text;
use super::paths::{resolve_bootstrap_path, resolve_config_path};
use super::util::{env_non_empty, format_server_addr, non_empty, parse_bool};

#[derive(Debug, Default, Deserialize)]
struct ServerAddrFile {
    #[serde(default)]
    agent: Option<ServerAddrAgentSection>,
    #[serde(default)]
    server: Option<ServerAddrServerSection>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerAddrAgentSection {
    #[serde(default)]
    server_addr: Option<String>,
    #[serde(default)]
    server: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct ServerAddrServerSection {
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    grpc_port: Option<u16>,
}

/// Resolve the configured server address (`host[:port]`) without side effects.
pub(crate) fn resolve_server_addr_readonly() -> Option<String> {
    let agent_conf = resolve_config_path()
        .ok()
        .flatten()
        .and_then(|path| read_agent_config_text(&path).ok());
    let bootstrap = resolve_bootstrap_path()
        .ok()
        .flatten()
        .and_then(|path| std::fs::read_to_string(path).ok());
    let env_server = env_non_empty("EGUARD_SERVER_ADDR").or_else(|| env_non_empty("EGUARD_SERVER"));
    let force = env_non_empty("EGUARD_SERVER_ADDR_FORCE")
        .map(|value| parse_bool(&value))
        .unwrap_or(false);

    resolve_server_addr_from_sources(
        agent_conf.as_deref(),
        bootstrap.as_deref(),
        env_server,
        force,
    )
}

pub(crate) fn resolve_server_addr_from_sources(
    agent_conf: Option<&str>,
    bootstrap: Option<&str>,
    env_server: Option<String>,
    force_env: bool,
) -> Option<String> {
    let mut addr = agent_conf.and_then(server_addr_from_agent_conf);

    if let Some(from_bootstrap) = bootstrap.and_then(server_addr_from_bootstrap) {
        addr = Some(from_bootstrap);
    }

    let env_server = non_empty(env_server).map(|v| v.trim().to_string());
    if force_env || addr.is_none() {
        if let Some(env_server) = env_server {
            addr = Some(env_server);
        }
    }

    addr.filter(|v| !v.trim().is_empty())
}

fn server_addr_from_agent_conf(raw: &str) -> Option<String> {
    let parsed: ServerAddrFile = toml::from_str(raw).ok()?;
    let mut addr = parsed
        .agent
        .and_then(|agent| non_empty(agent.server_addr).or_else(|| non_empty(agent.server)));
    if let Some(server) = parsed.server {
        if let Some(address) = non_empty(server.address) {
            addr = Some(format_server_addr(&address, server.grpc_port));
        }
    }
    addr.map(|v| v.trim().to_string())
}

fn server_addr_from_bootstrap(raw: &str) -> Option<String> {
    let cfg = parse_bootstrap_config(raw).ok()?;
    let address = non_empty(cfg.address)?;
    Some(format_server_addr(&address, cfg.grpc_port))
}

#[cfg(test)]
mod tests {
    use super::resolve_server_addr_from_sources;

    #[test]
    fn agent_conf_agent_section_server_addr_is_used() {
        let conf = "[agent]\nserver_addr = \"10.0.0.5:50052\"\n";
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), None, None, false).as_deref(),
            Some("10.0.0.5:50052")
        );
    }

    #[test]
    fn agent_conf_server_section_overrides_agent_section() {
        let conf =
            "[agent]\nserver = \"old:1\"\n[server]\naddress = \"edr.example\"\ngrpc_port = 50052\n";
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), None, None, false).as_deref(),
            Some("edr.example:50052")
        );
    }

    #[test]
    fn valid_bootstrap_overrides_agent_conf() {
        let conf = "[agent]\nserver_addr = \"10.0.0.5:50052\"\n";
        let bootstrap =
            "[server]\naddress = 10.0.0.9\ngrpc_port = 50053\nenrollment_token = abc\nschema_version = 1\n";
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), Some(bootstrap), None, false).as_deref(),
            Some("10.0.0.9:50053")
        );
    }

    #[test]
    fn invalid_bootstrap_is_ignored() {
        let conf = "[agent]\nserver_addr = \"10.0.0.5:50052\"\n";
        let bootstrap = "[server]\naddress = 10.0.0.9\n"; // missing enrollment_token
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), Some(bootstrap), None, false).as_deref(),
            Some("10.0.0.5:50052")
        );
    }

    #[test]
    fn env_only_applies_when_nothing_configured_or_forced() {
        let conf = "[agent]\nserver_addr = \"10.0.0.5:50052\"\n";
        let env = Some("192.0.2.1:50053".to_string());
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), None, env.clone(), false).as_deref(),
            Some("10.0.0.5:50052")
        );
        assert_eq!(
            resolve_server_addr_from_sources(Some(conf), None, env.clone(), true).as_deref(),
            Some("192.0.2.1:50053")
        );
        assert_eq!(
            resolve_server_addr_from_sources(None, None, env, false).as_deref(),
            Some("192.0.2.1:50053")
        );
    }

    #[test]
    fn nothing_configured_yields_none() {
        assert_eq!(
            resolve_server_addr_from_sources(None, None, None, false),
            None
        );
        assert_eq!(
            resolve_server_addr_from_sources(Some("not toml ["), None, Some("  ".into()), false),
            None
        );
    }
}
