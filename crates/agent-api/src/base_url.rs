use std::net::Ipv6Addr;

use url::Url;

/// Agent listener: the only port serving the authenticated agent API.
const AGENT_API_PORT: u16 = 50053;
/// Loopback-only admin gateway; older installs still have it configured.
const ADMIN_GATEWAY_PORT: u16 = 50054;
/// gRPC transport port that a scheme-less `server_addr` usually carries.
const TRANSPORT_PORT: u16 = 50052;

pub const DEFAULT_AGENT_API_BASE_URL: &str = "http://127.0.0.1:50053";

/// Maps a configured controller URL or server address to the agent API base URL.
///
/// Scheme and host are kept. A missing (or scheme-default) port and the retired
/// :50054 become :50053; any other explicit port is kept. Scheme-less addresses
/// are transport addresses: the agent listener speaks plain HTTP, and their
/// :50052 is mapped too. Unparsable input is returned as is, so the request
/// fails instead of reaching some other endpoint.
pub fn agent_api_base_url(configured: &str) -> String {
    let trimmed = configured.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let has_scheme = trimmed.contains("://");
    let candidate = if has_scheme {
        trimmed.to_string()
    } else {
        format!("http://{}", authority(trimmed))
    };
    let Ok(mut url) = Url::parse(&candidate) else {
        return candidate;
    };
    let remap = match url.port() {
        None | Some(ADMIN_GATEWAY_PORT) => true,
        Some(TRANSPORT_PORT) => !has_scheme,
        Some(_) => false,
    };
    if remap && url.set_port(Some(AGENT_API_PORT)).is_err() {
        return candidate;
    }
    url.as_str().trim_end_matches('/').to_string()
}

/// Brackets bare IPv6 addresses and unwraps legacy `[host]` values.
fn authority(address: &str) -> String {
    let inner = address
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(address);
    if inner.parse::<Ipv6Addr>().is_ok() {
        format!("[{inner}]")
    } else {
        inner.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_every_configured_form_to_the_agent_listener() {
        for (configured, expected) in [
            ("http://10.0.0.5:50054", "http://10.0.0.5:50053"),
            ("https://edr.example:50054/", "https://edr.example:50053"),
            (" http://10.0.0.5:50053 ", "http://10.0.0.5:50053"),
            ("https://edr.example", "https://edr.example:50053"),
            ("http://[fd00::1]:50054", "http://[fd00::1]:50053"),
            ("10.0.0.5", "http://10.0.0.5:50053"),
            ("[10.0.0.5]", "http://10.0.0.5:50053"),
            ("10.0.0.5:50052", "http://10.0.0.5:50053"),
            ("edr.example:50054", "http://edr.example:50053"),
            ("fd00::1", "http://[fd00::1]:50053"),
            ("[fd00::1]:50052", "http://[fd00::1]:50053"),
        ] {
            assert_eq!(agent_api_base_url(configured), expected, "{configured}");
        }
    }

    #[test]
    fn keeps_other_explicit_ports_and_does_not_touch_hosts_containing_the_port() {
        assert_eq!(
            agent_api_base_url("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            agent_api_base_url("http://h50054.example:50054"),
            "http://h50054.example:50053"
        );
        assert_eq!(agent_api_base_url("  "), "");
        assert_eq!(
            agent_api_base_url(DEFAULT_AGENT_API_BASE_URL),
            DEFAULT_AGENT_API_BASE_URL
        );
    }
}
