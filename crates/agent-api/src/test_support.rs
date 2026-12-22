//! Minimal recording HTTP/1.1 server for client tests.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::{AgentCredentials, CredentialStore};

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// `METHOD /path?query`
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub struct MockServer {
    url: String,
    seen: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl MockServer {
    /// Answers every request with the same status and JSON body.
    pub fn start(status: u16, body: &str) -> Self {
        Self::serve(format!(
            "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ))
    }

    pub fn redirecting_to(location: &str) -> Self {
        Self::serve(format!(
            "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ))
    }

    fn serve(response: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let url = format!("http://{}", listener.local_addr().expect("mock addr"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if let Some(request) = read_request(&stream) {
                    log.lock().unwrap().push(request);
                }
                let _ = (&stream).write_all(response.as_bytes());
            }
        });
        Self { url, seen }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.seen.lock().unwrap().clone()
    }
}

fn read_request(stream: &TcpStream) -> Option<RecordedRequest> {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).ok()?;
    let line = first.trim().strip_suffix(" HTTP/1.1")?.to_string();
    let mut headers = Vec::new();
    loop {
        let mut raw = String::new();
        reader.read_line(&mut raw).ok()?;
        let Some((key, value)) = raw.trim().split_once(':') else {
            break;
        };
        headers.push((key.to_string(), value.trim().to_string()));
    }
    let mut request = RecordedRequest {
        line,
        headers,
        body: String::new(),
    };
    let length = request
        .header("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    request.body = String::from_utf8_lossy(&body).into_owned();
    Some(request)
}

pub fn store_with(dir: &Path, agent_id: &str, token: &str) -> CredentialStore {
    let store = CredentialStore::in_dir(dir);
    store
        .save(&AgentCredentials {
            agent_id: agent_id.into(),
            token: token.into(),
        })
        .expect("save test credentials");
    store
}
