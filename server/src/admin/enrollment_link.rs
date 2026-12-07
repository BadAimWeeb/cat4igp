use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};

use axum::{
    Json,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand08::{RngCore, rngs::OsRng};
use serde::{Deserialize, de::DeserializeOwned};
use tokio::time::Instant;

use super::{Web, failure};

pub(super) const REDEEM_PATH: &str = "/enrollment-link/redeem";
const PREFIX: &str = "cat4igp-bundle-v1.";
const ENVELOPE_OVERHEAD: usize = 12 + 16; // nonce + GCM tag
const MAX_PLAINTEXT: usize = 16 * 1024;
const CREATE_BODY_LIMIT: usize = 24 * 1024;
const REDEEM_BODY_LIMIT: usize = 256;
const CAPACITY: usize = 256;
const TTL: Duration = Duration::from_secs(10 * 60);
type Token = [u8; 32];

#[derive(Default)]
pub(super) struct Store {
    entries: HashMap<Token, (Instant, String)>,
}

impl Store {
    pub(super) fn shared() -> Arc<Mutex<Self>> {
        let store = Arc::new(Mutex::new(Self::default()));
        let weak = Arc::downgrade(&store);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let Some(store) = weak.upgrade() else { break };
                store.lock().unwrap().expire(Instant::now());
            }
        });
        store
    }

    fn expire(&mut self, now: Instant) {
        self.entries.retain(|_, (deadline, _)| *deadline > now);
    }

    fn insert(&mut self, blob: String, now: Instant) -> Option<Token> {
        if self.entries.len() == CAPACITY {
            self.expire(now);
            if self.entries.len() == CAPACITY {
                return None;
            }
        }
        let mut token = [0; 32];
        OsRng.try_fill_bytes(&mut token).ok()?;
        // Even in the event of a collision, never replace a live entry.
        match self.entries.entry(token) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert((now + TTL, blob));
                Some(token)
            }
            std::collections::hash_map::Entry::Occupied(_) => None,
        }
    }

    fn take(&mut self, token: &Token, now: Instant) -> Option<String> {
        let (deadline, blob) = self.entries.remove(token)?;
        (deadline > now).then_some(blob)
    }
}

fn valid_blob(blob: &str) -> bool {
    let Some(encoded) = blob.strip_prefix(PREFIX) else { return false };
    let len = encoded.len();
    if len < (4 * ENVELOPE_OVERHEAD).div_ceil(3)
        || len > (4 * (MAX_PLAINTEXT + ENVELOPE_OVERHEAD)).div_ceil(3)
        || len % 4 == 1
        || !encoded.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    // Canonical unpadded base64url has zero bits in the unused suffix of the
    // last symbol. The server does not need to decode or copy the ciphertext.
    let last = encoded.as_bytes()[len - 1];
    match len % 4 {
        2 => b"AQgw".contains(&last),
        3 => b"AEIMQUYcgkosw048".contains(&last),
        _ => true,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRequest {
    blob: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemRequest {
    token: String,
}

async fn bounded_json<T: DeserializeOwned>(mut request: Request, limit: usize) -> Result<T, Response> {
    let invalid = || failure(StatusCode::BAD_REQUEST, "invalid enrollment link request");
    let mut lengths = request.headers().get_all(header::CONTENT_LENGTH).iter();
    let declared_length = if let Some(raw) = lengths.next() {
        let raw = raw.to_str().map_err(|_| invalid())?;
        if lengths.next().is_some() || !raw.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid());
        }
        let length = raw.parse::<usize>().map_err(|_| invalid())?;
        if length > limit {
            return Err(failure(StatusCode::PAYLOAD_TOO_LARGE, "enrollment link request too large"));
        }
        Some(length)
    } else {
        None
    };
    if request.uri().query().is_some() {
        return Err(invalid());
    }
    DefaultBodyLimit::max(limit).apply(&mut request);
    let body = Bytes::from_request(request, &()).await
        .map_err(|error| failure(error.status(), "invalid enrollment link request"))?;
    if declared_length.is_some_and(|length| length != body.len()) {
        return Err(invalid());
    }
    if body.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(&body).map_err(|_| invalid())
}

pub(super) async fn create(State(web): State<Web>, request: Request) -> Response {
    let CreateRequest { blob } = match bounded_json(request, CREATE_BODY_LIMIT).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if !valid_blob(&blob) {
        return failure(StatusCode::BAD_REQUEST, "invalid encrypted enrollment bundle");
    }
    let token = web.enrollment_links.lock().unwrap().insert(blob, Instant::now());
    match token {
        Some(token) => Json(serde_json::json!({"token": URL_SAFE_NO_PAD.encode(token)})).into_response(),
        None => failure(StatusCode::SERVICE_UNAVAILABLE, "enrollment link storage unavailable"),
    }
}

pub(super) async fn redeem(State(web): State<Web>, request: Request) -> Response {
    let RedeemRequest { token } = match bounded_json(request, REDEEM_BODY_LIMIT).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let mut decoded = [0; 32];
    if token.len() != 43 || URL_SAFE_NO_PAD.decode_slice(token, &mut decoded) != Ok(decoded.len()) {
        return failure(StatusCode::BAD_REQUEST, "invalid enrollment link token");
    }
    let blob = web.enrollment_links.lock().unwrap().take(&decoded, Instant::now());
    match blob {
        Some(blob) => blob.into_response(),
        None => failure(StatusCode::NOT_FOUND, "enrollment link expired or unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::Connection;
    use serde_json::{Value, json};
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn blob(length: usize) -> String {
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(vec![0xab; length]))
    }

    #[test]
    fn enrollment_link_store_rejects_overflow_and_expiry_without_evicting_live_entries() {
        let start = Instant::now();
        let mut store = Store::default();
        let old = store.insert("old".into(), start).unwrap();
        let later = start + Duration::from_secs(1);
        let live = store.insert("live".into(), later).unwrap();
        for _ in 2..CAPACITY {
            assert!(store.insert("other".into(), later).is_some());
        }
        let deadline = start + TTL;
        assert!(store.insert("overflow".into(), deadline - Duration::from_nanos(1)).is_none());
        let replacement = store.insert("new".into(), deadline).unwrap();
        assert_eq!(store.take(&old, deadline), None);
        assert_eq!(store.take(&live, deadline).as_deref(), Some("live"));
        assert_eq!(store.take(&replacement, deadline + TTL), None);
    }

    async fn request(
        address: SocketAddr,
        method: &str,
        path: &str,
        headers: &str,
        framing: &str,
    ) -> (u16, String, String) {
        let mut socket = tokio::net::TcpStream::connect(address).await.unwrap();
        socket.write_all(format!("{method} /admin{path} HTTP/1.1\r\nHost: controller.example\r\nConnection: close\r\n{headers}{framing}").as_bytes()).await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), socket.read_to_string(&mut response)).await.unwrap().unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        (head.split_whitespace().nth(1).unwrap().parse().unwrap(), head.to_ascii_lowercase(), body.into())
    }

    async fn post(address: SocketAddr, path: &str, headers: &str, body: &str) -> (u16, String, String) {
        request(address, "POST", path, headers, &format!("Content-Length: {}\r\n\r\n{body}", body.len())).await
    }

    fn assert_status(response: (u16, String, String), expected: u16) -> String {
        assert_eq!(response.0, expected);
        assert!(response.1.contains("\r\ncache-control: no-store"));
        response.2
    }

    #[tokio::test]
    async fn enrollment_link_routes_guard_create_and_consume_exactly_once() {
        use crate::admin::{Operation, read, test_credentials, test_gateway};

        let mut conn = diesel::SqliteConnection::establish(":memory:").unwrap();
        crate::db::migrate(&mut conn, true).unwrap();
        let (jobs, mut queue) = tokio::sync::mpsc::channel(4);
        let worker = tokio::spawn(async move {
            while let Some(job) = queue.recv().await {
                let crate::DatabaseJob::Admin { operation: operation @ Operation::SessionRevoked(_), reply } = job else {
                    panic!("unexpected database job");
                };
                let _ = reply.send(read(&mut conn, operation).map_err(|err| err.to_string()));
            }
        });
        let (keys, cookie) = test_credentials();
        let (address, gateway) = test_gateway(jobs, keys).await;
        let json_header = "Content-Type: application/json\r\n";
        let origin = "Origin: https://controller.example\r\n";
        let authenticated = format!("{json_header}{origin}Cookie: __Host-cat4igp={cookie}\r\n");
        let cross_origin = format!("{json_header}Origin: https://untrusted.example\r\nCookie: __Host-cat4igp={cookie}\r\n");
        let envelope = blob(MAX_PLAINTEXT + ENVELOPE_OVERHEAD);
        let create = "/enrollment-link";
        let payload = json!({"blob":envelope}).to_string();
        assert_status(post(address, create, &format!("{json_header}{origin}"), &payload).await, 401);
        assert_status(post(address, create, &cross_origin, &payload).await, 403);

        let noncanonical = format!("{PREFIX}{}B", "A".repeat(37));
        for malformed in [blob(ENVELOPE_OVERHEAD - 1), blob(MAX_PLAINTEXT + ENVELOPE_OVERHEAD + 1),
            format!("{envelope}="), envelope.replacen("-v1.", "-v2.", 1), noncanonical] {
            assert_status(post(address, create, &authenticated, &json!({"blob":malformed}).to_string()).await, 400);
        }
        assert_status(post(address, create, &authenticated, &" ".repeat(CREATE_BODY_LIMIT + 1)).await, 413);
        let minted = assert_status(post(address, create, &authenticated, &payload).await, 200);
        let minted: Value = serde_json::from_str(&minted).unwrap();
        let token = minted["token"].as_str().unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(token).unwrap().len(), 32);
        let input = json!({"token":token}).to_string();
        let redeem = REDEEM_PATH;

        assert_status(request(address, "GET", redeem, "", "\r\n").await, 401);
        assert_status(post(address, redeem, "Content-Type: text/plain\r\n", &input).await, 415);
        assert_status(post(address, &format!("{redeem}?token={token}"), json_header, &input).await, 400);
        for malformed in [format!("{input}{{}}"), format!(r#"["{token}"]"#),
            format!(r#"{{"token":"{token}","token":"{token}"}}"#),
            json!({"token":token,"key":"unexpected"}).to_string(),
            json!({"token":format!("{token}=")}).to_string(),
            json!({"token":format!("{}B", &token[..42])}).to_string()] {
            assert_status(post(address, redeem, json_header, &malformed).await, 400);
        }
        let oversized = format!("{input}{}", " ".repeat(REDEEM_BODY_LIMIT));
        assert_status(post(address, redeem, json_header, &oversized).await, 413);
        assert_status(request(address, "POST", redeem, json_header, &format!(
            "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{oversized}\r\n0\r\n\r\n", oversized.len())).await, 413);

        let (first, second) = tokio::join!(
            post(address, redeem, json_header, &input),
            post(address, redeem, json_header, &input),
        );
        let (winner, loser) = if first.0 == 200 { (first, second) } else { (second, first) };
        assert!(winner.1.contains("\r\ncontent-type: text/plain"));
        assert_eq!(assert_status(winner, 200), envelope);
        let not_found = assert_status(loser, 404);
        assert_eq!(assert_status(post(address, redeem, json_header, &input).await, 404), not_found);
        assert!(!not_found.contains(token));

        gateway.abort();
        let _ = gateway.await;
        worker.await.unwrap();
    }
}
