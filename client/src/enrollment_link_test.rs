use super::*;
use crate::Cli;
use clap::{Parser, error::ErrorKind};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

const KEY: [u8; 32] = [0x42; 32];
const PLAINTEXT: &str = r#"{"version":1}"#;
// Generated independently with Node's AES-256-GCM and a nonce of [0x17; 12].
const BLOB: &str = "cat4igp-bundle-v1.FxcXFxcXFxcXFxcXh4Dr1w6cEHazoFyC0WzounvfJvzrkn1-EjeEWDw";

#[test]
fn registration_requires_one_source() {
    for args in [&[][..], &["--bundle", "file", "--url", "-"], &["--resume", "--url", "-"]] {
        let error = Cli::try_parse_from(["client", "register-bundle"].into_iter().chain(args.iter().copied()));
        assert!(matches!(error, Err(e) if matches!(e.kind(), ErrorKind::MissingRequiredArgument | ErrorKind::ArgumentConflict)));
    }
    for args in [&["--resume"][..], &["--bundle", "file"], &["--url", "-"]] {
        assert!(Cli::try_parse_from(["client", "register-bundle"].into_iter().chain(args.iter().copied())).is_ok());
    }
}

#[test]
fn link_requires_https_and_canonical_fragment() {
    let key = URL_SAFE_NO_PAD.encode(KEY);
    let token = URL_SAFE_NO_PAD.encode([0x52; 32]);
    let hosted = Link::parse(&format!("https://localhost:5443{REDEEM_PATH}#{key}.{token}")).unwrap();
    assert_eq!(hosted.url.as_str(), format!("https://localhost:5443{REDEEM_PATH}"));
    assert_eq!(hosted.key, KEY);
    assert_eq!(hosted.token.as_deref(), Some(token.as_str()));
    let paste = Link::parse(&format!("https://paste.test/raw?q=x%2Fy#{key}")).unwrap();
    assert_eq!(paste.url.as_str(), "https://paste.test/raw?q=x%2Fy");
    assert!(paste.token.is_none());

    for input in [
        format!("http://paste.test/raw#{key}"),
        format!("https:////paste.test/raw#{key}"),
        format!("https://user:password@paste.test/raw#{key}"),
        format!("https://@paste.test/raw#{key}"),
        format!(" https://paste.test/raw#{key}"),
        format!("https://paste.test/ra\tw#{key}"),
        format!("https://paste.test/raw#{key}="),
        format!("https://paste.test/raw#{}J", &key[..42]), // Nonzero unused tail bits.
        format!("https://paste.test/raw#{}%49", &key[..42]),
        format!("https://paste.test/raw#{key}#{key}"),
        format!("https://paste.test/raw#{key}.{token}"),
        format!("https://paste.test{REDEEM_PATH}#{key}"),
        format!("https://paste.test{REDEEM_PATH}?#{key}.{token}"),
        format!("https://paste.test/admin/one/../enrollment-link/redeem#{key}.{token}"),
        format!("https://paste.test{REDEEM_PATH}#{key}.{token}.extra"),
        "https://paste.test/raw".to_owned(),
    ] {
        assert!(matches!(Link::parse(&input), Err(INVALID_LINK)), "accepted {input}");
    }
}

#[test]
fn decrypts_v1_without_accepting_modified_ciphertext() {
    assert_eq!(decrypt(BLOB.as_bytes(), &KEY), Ok(PLAINTEXT.to_owned()));
    assert_eq!(decrypt(format!("{BLOB}\r\n").as_bytes(), &KEY), Ok(PLAINTEXT.to_owned()));
    assert!(decrypt(BLOB.as_bytes(), &[0x52; 32]).is_err());
    let modified = BLOB.replace("h4Dr", "i4Dr");
    assert!(decrypt(modified.as_bytes(), &KEY).is_err());
    assert!(decrypt(BLOB.replace("v1", "v2").as_bytes(), &KEY).is_err());
    assert!(decrypt(format!("{BLOB}=").as_bytes(), &KEY).is_err());
    assert!(decrypt(format!("{BLOB}\n\n").as_bytes(), &KEY).is_err());
}

#[test]
fn rejects_plaintext_over_16_kib() {
    let cipher = Aes256Gcm::new((&KEY).into());
    let nonce = Nonce::from([0x17; NONCE_LEN]);
    for len in [MAX_PLAINTEXT_LEN, MAX_PLAINTEXT_LEN + 1] {
        let mut ciphertext = vec![b'a'; len];
        let tag = cipher.encrypt_in_place_detached(&nonce, AAD, &mut ciphertext).unwrap();
        let mut blob = String::from_utf8(PREFIX.to_vec()).unwrap();
        URL_SAFE_NO_PAD.encode_string(nonce, &mut blob);
        ciphertext.extend_from_slice(&tag);
        URL_SAFE_NO_PAD.encode_string(ciphertext, &mut blob);
        if len == MAX_PLAINTEXT_LEN {
            assert_eq!(decrypt(blob.as_bytes(), &KEY).unwrap(), "a".repeat(len));
        } else {
            assert_eq!(decrypt(blob.as_bytes(), &KEY), Err(RESPONSE_TOO_LARGE));
        }
    }
}

fn tls_config() -> (reqwest::Certificate, TlsAcceptor) {
    let mut root_params = CertificateParams::default();
    root_params.distinguished_name.push(rcgen::DnType::CommonName, "cat4igp enrollment test CA");
    root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root_key = KeyPair::generate().unwrap();
    let root = root_params.self_signed(&root_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &root, &root_key)
        .unwrap();
    let server = rustls::ServerConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into())
        .unwrap();
    (reqwest::Certificate::from_der(root.der()).unwrap(), TlsAcceptor::from(std::sync::Arc::new(server)))
}

type Request = (String, Vec<u8>);

async fn serve(acceptor: &TlsAcceptor, response: String) -> (String, JoinHandle<Option<Request>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let acceptor = acceptor.clone();
    let task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.ok()?;
        // Drop the listener before responding so any unintended redirect cannot reach this fixture.
        drop(listener);
        let mut tls = BufReader::new(tls);
        let mut headers = String::new();
        loop {
            let start = headers.len();
            assert_ne!(tls.read_line(&mut headers).await.unwrap(), 0);
            if &headers[start..] == "\r\n" {
                break;
            }
        }
        let len = headers.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("Content-Length").then(|| value.trim().parse().unwrap())
        }).unwrap_or(0);
        let mut body = vec![0; len];
        tls.read_exact(&mut body).await.unwrap();
        tls.write_all(response.as_bytes()).await.unwrap();
        let _ = tls.shutdown().await;
        Some((headers, body))
    });
    (origin, task)
}

fn bundle_response() -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{BLOB}", BLOB.len())
}

#[tokio::test]
async fn https_sends_only_the_redeem_token_or_paste_address() {
    let (ca, acceptor) = tls_config();
    let client = client_builder().tls_certs_only([ca]).build().unwrap();
    let key = URL_SAFE_NO_PAD.encode(KEY);
    let token = URL_SAFE_NO_PAD.encode([0x52; 32]);
    let (origin, request) = serve(&acceptor, bundle_response()).await;
    let link = Link::parse(&format!("{origin}{REDEEM_PATH}#{key}.{token}")).unwrap();
    assert_eq!(fetch(&client, link).await, Ok(PLAINTEXT.to_owned()));
    let (headers, body) = request.await.unwrap().unwrap();
    assert_eq!(headers.lines().next().unwrap(), format!("POST {REDEEM_PATH} HTTP/1.1"));
    assert!(!headers.contains(&token));
    assert!(!headers.contains(&key));
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), serde_json::json!({"token": token}));

    let (origin, request) = serve(&acceptor, bundle_response()).await;
    let link = Link::parse(&format!("{origin}/raw?id=123#{key}")).unwrap();
    assert_eq!(fetch(&client, link).await, Ok(PLAINTEXT.to_owned()));
    let (headers, body) = request.await.unwrap().unwrap();
    assert_eq!(headers.lines().next().unwrap(), "GET /raw?id=123 HTTP/1.1");
    assert!(!headers.contains(&key));
    assert!(body.is_empty());
    for name in ["authorization:", "proxy-authorization:", "cookie:", "referer:"] {
        assert!(!headers.to_ascii_lowercase().contains(name));
    }
}

#[tokio::test]
async fn https_rejects_untrusted_cert_redirect_and_oversize() {
    let (ca, acceptor) = tls_config();
    let client = client_builder().tls_certs_only([ca]).build().unwrap();
    let key = URL_SAFE_NO_PAD.encode(KEY);
    let (origin, request) = serve(&acceptor, bundle_response()).await;
    assert_eq!(retrieve(format!("{origin}/private?secret=never-in-errors#{key}").into()).await, Err(FETCH_FAILED));
    assert!(request.await.unwrap().is_none());

    let redirect = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /follow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (origin, request) = serve(&acceptor, redirect.to_owned()).await;
    let token = URL_SAFE_NO_PAD.encode([0x52; 32]);
    let link = Link::parse(&format!("{origin}{REDEEM_PATH}#{key}.{token}")).unwrap();
    assert_eq!(fetch(&client, link).await, Err("enrollment link redirects are not allowed"));
    request.await.unwrap().unwrap();

    let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", MAX_RESPONSE_LEN + 1);
    let (origin, request) = serve(&acceptor, response).await;
    let link = Link::parse(&format!("{origin}/raw#{key}")).unwrap();
    assert_eq!(fetch(&client, link).await, Err(RESPONSE_TOO_LARGE));
    request.await.unwrap().unwrap();

    let body = "a".repeat(MAX_RESPONSE_LEN + 1);
    let response = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n{body}\r\n0\r\n\r\n", body.len());
    let (origin, request) = serve(&acceptor, response).await;
    let link = Link::parse(&format!("{origin}/raw#{key}")).unwrap();
    assert_eq!(fetch(&client, link).await, Err(RESPONSE_TOO_LARGE));
    request.await.unwrap().unwrap();
}
