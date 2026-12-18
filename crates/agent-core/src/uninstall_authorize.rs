//! `eguard-agent uninstall-authorize --token <t>` — one-shot uninstall gate.
//!
//! Invoked by the MSI deferred custom action `CaAuthorizeUninstall` (as
//! SYSTEM, before services are stopped or files removed). It consumes the
//! server-issued one-time uninstall token via
//! `POST /api/v1/agent-install/uninstall-token/validate` and exits:
//!
//! * `0` — server answered 200 `{"status":"validated"}` (token consumed)
//! * `2` — token rejected (401/403), or missing/malformed
//! * `3` — server unreachable or unexpected response
//! * `4` — no server address configured
//!
//! It prints exactly one reason line to stderr and never echoes the token.
//! It does not need the agent service to be running and has no side effects
//! on agent configuration.

use std::ffi::OsString;
use std::io::Read;
use std::time::Duration;

pub(crate) const SUBCOMMAND: &str = "uninstall-authorize";

const VALIDATE_PATH: &str = "/api/v1/agent-install/uninstall-token/validate";
const TOKEN_HEADER: &str = "X-Uninstall-Token";
const HTTPS_PORT_ENV: &str = "EGUARD_AGENT_UPDATE_HTTPS_PORT";
const DEFAULT_HTTPS_PORT: &str = "1443";
const MAX_TOKEN_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitCode {
    Authorized = 0,
    Rejected = 2,
    Unreachable = 3,
    ConfigMissing = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub(crate) code: ExitCode,
    pub(crate) reason: String,
}

impl Outcome {
    fn new(code: ExitCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenSource {
    Literal(String),
    Stdin,
}

/// Result of one HTTP attempt against a candidate endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Attempt {
    Response { status: u16, body: String },
    Transport(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Authorized,
    Rejected(String),
    /// Try the next candidate endpoint, if any.
    Retryable(String),
}

/// True when argv[1] selects this subcommand.
pub(crate) fn is_invocation(args: &[OsString]) -> bool {
    args.get(1).and_then(|arg| arg.to_str()) == Some(SUBCOMMAND)
}

/// Entry point; returns the process exit code.
pub(crate) fn run(args: &[OsString]) -> i32 {
    let outcome = execute(args);
    eprintln!("{SUBCOMMAND}: {}", outcome.reason);
    outcome.code as i32
}

fn execute(args: &[OsString]) -> Outcome {
    let args: Vec<String> = args
        .iter()
        .skip(2)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    let source = match parse_args(&args) {
        Ok(source) => source,
        Err(reason) => return Outcome::new(ExitCode::Rejected, reason),
    };
    let raw_token = match source {
        TokenSource::Literal(value) => value,
        TokenSource::Stdin => match read_token_from_stdin() {
            Ok(value) => value,
            Err(reason) => return Outcome::new(ExitCode::Rejected, reason),
        },
    };
    let token = match normalize_token(&raw_token) {
        Ok(token) => token,
        Err(reason) => return Outcome::new(ExitCode::Rejected, reason),
    };

    let Some(server_addr) = crate::config::resolve_server_addr_readonly() else {
        return Outcome::new(
            ExitCode::ConfigMissing,
            "no server address configured (agent.conf/bootstrap.conf/EGUARD_SERVER_ADDR)",
        );
    };
    let https_port = std::env::var(HTTPS_PORT_ENV)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_HTTPS_PORT.to_string());
    let candidates = match endpoint_candidates(&server_addr, &https_port) {
        Ok(candidates) => candidates,
        Err(reason) => return Outcome::new(ExitCode::ConfigMissing, reason),
    };

    let client = match build_client() {
        Ok(client) => client,
        Err(reason) => return Outcome::new(ExitCode::Unreachable, reason),
    };
    authorize_with(&candidates, |url| post_token(&client, url, &token))
}

fn parse_args(args: &[String]) -> Result<TokenSource, String> {
    let mut token: Option<TokenSource> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let value = if arg == "--token" {
            iter.next()
                .cloned()
                .ok_or_else(|| "--token requires a value".to_string())?
        } else if let Some(value) = arg.strip_prefix("--token=") {
            value.to_string()
        } else {
            return Err(format!("unexpected argument '{}'", redact_arg(arg)));
        };
        if token.is_some() {
            return Err("--token given more than once".to_string());
        }
        token = Some(if value == "-" {
            TokenSource::Stdin
        } else {
            TokenSource::Literal(value)
        });
    }
    token.ok_or_else(|| "uninstall token required (--token <token> or --token -)".to_string())
}

/// Unknown args may be a mistyped token; only show a short, safe prefix.
fn redact_arg(arg: &str) -> String {
    if arg.starts_with('-') && arg.len() <= 32 && !arg.contains('=') {
        arg.to_string()
    } else {
        "<redacted>".to_string()
    }
}

fn read_token_from_stdin() -> Result<String, String> {
    let mut buf = String::new();
    std::io::stdin()
        .take((MAX_TOKEN_LEN * 4) as u64)
        .read_to_string(&mut buf)
        .map_err(|err| format!("failed reading token from stdin: {err}"))?;
    Ok(buf.lines().next().unwrap_or_default().to_string())
}

fn normalize_token(raw: &str) -> Result<String, String> {
    let token = raw.trim().trim_matches('"').trim();
    if token.is_empty() {
        return Err("uninstall token required".to_string());
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err("uninstall token too long".to_string());
    }
    if token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("uninstall token contains invalid characters".to_string());
    }
    Ok(token.to_string())
}

/// Split `server_addr` into a URL host token and optional explicit port.
fn split_host_port(server_addr: &str) -> Option<(String, Option<u16>)> {
    let raw = server_addr.trim();
    let raw = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let authority = raw.split('/').next().unwrap_or_default().trim();
    if authority.is_empty() {
        return None;
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return Some((format!("[{host}]"), port));
    }

    match authority.matches(':').count() {
        0 => Some((authority.to_string(), None)),
        1 => {
            let (host, port) = authority.split_once(':')?;
            if host.is_empty() {
                return None;
            }
            Some((host.to_string(), port.parse::<u16>().ok()))
        }
        // Bare IPv6 literal without port.
        _ => Some((format!("[{authority}]"), None)),
    }
}

/// Primary: `https://<host>:<https_port>` (Caddy admin listener, proxies
/// `/api/v1/agent-install/*` unauthenticated to the agent server).
/// Fallback: the agent transport port from `server_addr` over plain HTTP
/// (50052 Caddy h1/h2c, or 50053 agent server direct), which serves the
/// same public route.
fn endpoint_candidates(server_addr: &str, https_port: &str) -> Result<Vec<String>, String> {
    let (host, port) = split_host_port(server_addr)
        .ok_or_else(|| "configured server address is not usable".to_string())?;
    let https_port = https_port
        .parse::<u16>()
        .map_err(|_| format!("invalid {HTTPS_PORT_ENV} value"))?;

    let mut candidates = vec![format!("https://{host}:{https_port}{VALIDATE_PATH}")];
    if let Some(port) = port.filter(|port| *port != https_port) {
        candidates.push(format!("http://{host}:{port}{VALIDATE_PATH}"));
    }
    Ok(candidates)
}

fn classify(attempt: &Attempt) -> Verdict {
    match attempt {
        Attempt::Transport(reason) => Verdict::Retryable(format!("server unreachable: {reason}")),
        Attempt::Response { status: 200, body } => {
            let validated = serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|value| {
                    value
                        .get("status")
                        .and_then(|s| s.as_str())
                        .map(|s| s == "validated")
                })
                .unwrap_or(false);
            if validated {
                Verdict::Authorized
            } else {
                Verdict::Retryable("unexpected 200 response from server".to_string())
            }
        }
        Attempt::Response {
            status: status @ (401 | 403),
            body,
        } => Verdict::Rejected(format!(
            "token invalid, expired or already used (HTTP {status}{})",
            server_error_suffix(body)
        )),
        Attempt::Response { status, body } => Verdict::Retryable(format!(
            "unexpected HTTP {status} from server{}",
            server_error_suffix(body)
        )),
    }
}

/// Server error codes are short fixed identifiers; never echo arbitrary body text.
fn server_error_suffix(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("error")
                .and_then(|e| e.as_str())
                .map(str::to_string)
        })
        .filter(|code| {
            code.len() <= 64
                && code
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        })
        .map(|code| format!(": {code}"))
        .unwrap_or_default()
}

pub(crate) fn authorize_with(
    candidates: &[String],
    mut post: impl FnMut(&str) -> Attempt,
) -> Outcome {
    let mut last = "no server endpoint candidates".to_string();
    for url in candidates {
        match classify(&post(url)) {
            Verdict::Authorized => {
                return Outcome::new(ExitCode::Authorized, "uninstall token validated")
            }
            Verdict::Rejected(reason) => return Outcome::new(ExitCode::Rejected, reason),
            Verdict::Retryable(reason) => last = reason,
        }
    }
    Outcome::new(ExitCode::Unreachable, last)
}

fn build_client() -> Result<reqwest::blocking::Client, String> {
    // The admin listener (1443) presents the server's web certificate, which
    // is commonly self-signed and is NOT issued by the agent mTLS CA, so the
    // agent's transport trust anchor cannot verify it. Accepting it mirrors
    // windows-bootstrap and the previous uninstall.ps1. The token is one-time
    // and consumed by this very request, and anyone able to redirect this
    // call already holds local admin (agent.conf is SYSTEM/Administrators only).
    reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("failed building HTTP client: {err}"))
}

fn post_token(client: &reqwest::blocking::Client, url: &str, token: &str) -> Attempt {
    match client
        .post(url)
        .header(TOKEN_HEADER, token)
        .header(reqwest::header::CONTENT_LENGTH, "0")
        .send()
    {
        Ok(response) => {
            let status = response.status().as_u16();
            let body = response.text().unwrap_or_default();
            Attempt::Response { status, body }
        }
        Err(err) => Attempt::Transport(describe_transport_error(&err)),
    }
}

fn describe_transport_error(err: &reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connect failed"
    } else {
        "request failed"
    };
    match err.url() {
        Some(url) => format!(
            "{kind} ({}://{}:{})",
            url.scheme(),
            url.host_str().unwrap_or("?"),
            url.port_or_known_default().unwrap_or(0)
        ),
        None => kind.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn uninstall_authorize_parses_token_forms() {
        assert_eq!(
            parse_args(&s(&["--token", "abc"])),
            Ok(TokenSource::Literal("abc".into()))
        );
        assert_eq!(
            parse_args(&s(&["--token=abc"])),
            Ok(TokenSource::Literal("abc".into()))
        );
        assert_eq!(parse_args(&s(&["--token", "-"])), Ok(TokenSource::Stdin));
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["--token"])).is_err());
        assert!(parse_args(&s(&["--token", "a", "--token", "b"])).is_err());
    }

    #[test]
    fn uninstall_authorize_unknown_arg_error_never_echoes_secret_like_values() {
        let err = parse_args(&s(&["deadbeefdeadbeefdeadbeef"])).unwrap_err();
        assert!(!err.contains("deadbeef"), "{err}");
        let err = parse_args(&s(&["--tok=deadbeef"])).unwrap_err();
        assert!(!err.contains("deadbeef"), "{err}");
    }

    #[test]
    fn uninstall_authorize_normalizes_token() {
        assert_eq!(normalize_token("  abc123\r\n"), Ok("abc123".into()));
        assert_eq!(normalize_token("\"abc123\""), Ok("abc123".into()));
        assert!(normalize_token("   ").is_err());
        assert!(normalize_token("ab c").is_err());
        assert!(normalize_token(&"a".repeat(MAX_TOKEN_LEN + 1)).is_err());
    }

    #[test]
    fn uninstall_authorize_candidates_follow_server_addr() {
        assert_eq!(
            endpoint_candidates("10.0.0.5:50052", "1443").unwrap(),
            vec![
                format!("https://10.0.0.5:1443{VALIDATE_PATH}"),
                format!("http://10.0.0.5:50052{VALIDATE_PATH}"),
            ]
        );
        assert_eq!(
            endpoint_candidates("edr.example", "1443").unwrap(),
            vec![format!("https://edr.example:1443{VALIDATE_PATH}")]
        );
        assert_eq!(
            endpoint_candidates("https://edr.example:1443/x", "1443").unwrap(),
            vec![format!("https://edr.example:1443{VALIDATE_PATH}")]
        );
        assert_eq!(
            endpoint_candidates("[fd00::1]:50053", "8443").unwrap(),
            vec![
                format!("https://[fd00::1]:8443{VALIDATE_PATH}"),
                format!("http://[fd00::1]:50053{VALIDATE_PATH}"),
            ]
        );
        assert_eq!(
            endpoint_candidates("fd00::1", "1443").unwrap(),
            vec![format!("https://[fd00::1]:1443{VALIDATE_PATH}")]
        );
        assert!(endpoint_candidates("", "1443").is_err());
        assert!(endpoint_candidates("host:50052", "nope").is_err());
    }

    fn resp(status: u16, body: &str) -> Attempt {
        Attempt::Response {
            status,
            body: body.to_string(),
        }
    }

    #[test]
    fn uninstall_authorize_only_validated_200_authorizes() {
        let urls = s(&["https://a", "http://b"]);
        let out = authorize_with(&urls, |_| resp(200, r#"{"status":"validated"}"#));
        assert_eq!(out.code, ExitCode::Authorized);

        let out = authorize_with(&urls, |_| resp(200, "<html>portal</html>"));
        assert_eq!(out.code, ExitCode::Unreachable);
        let out = authorize_with(&urls, |_| resp(200, r#"{"status":"ok"}"#));
        assert_eq!(out.code, ExitCode::Unreachable);
    }

    #[test]
    fn uninstall_authorize_rejection_stops_without_fallback() {
        let urls = s(&["https://a", "http://b"]);
        for status in [401, 403] {
            let mut calls = 0;
            let out = authorize_with(&urls, |_| {
                calls += 1;
                resp(status, r#"{"error":"invalid_uninstall_token"}"#)
            });
            assert_eq!(out.code, ExitCode::Rejected);
            assert_eq!(calls, 1, "a rejected token must not be retried");
            assert!(
                out.reason.contains("invalid_uninstall_token"),
                "{}",
                out.reason
            );
        }
    }

    #[test]
    fn uninstall_authorize_falls_back_on_transport_or_server_error() {
        let urls = s(&["https://a", "http://b"]);
        let out = authorize_with(&urls, |url| {
            if url == "https://a" {
                Attempt::Transport("connect failed".into())
            } else {
                resp(200, r#"{"status":"validated"}"#)
            }
        });
        assert_eq!(out.code, ExitCode::Authorized);

        let out = authorize_with(&urls, |url| {
            if url == "https://a" {
                resp(502, "")
            } else {
                resp(403, "{}")
            }
        });
        assert_eq!(out.code, ExitCode::Rejected);

        let out = authorize_with(&urls, |_| Attempt::Transport("timeout".into()));
        assert_eq!(out.code, ExitCode::Unreachable);
        assert!(out.reason.contains("unreachable"), "{}", out.reason);
    }

    #[test]
    fn uninstall_authorize_server_error_suffix_is_sanitized() {
        assert_eq!(
            server_error_suffix(r#"{"error":"uninstall_token_required"}"#),
            ": uninstall_token_required"
        );
        assert_eq!(server_error_suffix(r#"{"error":"Token ABC leaked"}"#), "");
        assert_eq!(server_error_suffix("not json"), "");
    }

    #[test]
    fn uninstall_authorize_exit_codes_are_stable() {
        assert_eq!(ExitCode::Authorized as i32, 0);
        assert_eq!(ExitCode::Rejected as i32, 2);
        assert_eq!(ExitCode::Unreachable as i32, 3);
        assert_eq!(ExitCode::ConfigMissing as i32, 4);
    }

    #[test]
    fn uninstall_authorize_invocation_detection() {
        let args: Vec<OsString> = vec!["eguard-agent.exe".into(), SUBCOMMAND.into()];
        assert!(is_invocation(&args));
        let args: Vec<OsString> = vec!["eguard-agent.exe".into(), "--version".into()];
        assert!(!is_invocation(&args));
    }
}
