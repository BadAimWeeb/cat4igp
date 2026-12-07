use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag, aead::AeadInPlace};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Client, ClientBuilder, StatusCode, Url};
use std::{
    ffi::OsString,
    io::{self, BufRead, Read},
    time::Duration,
};

const REDEEM_PATH: &str = "/admin/enrollment-link/redeem";
const AAD: &[u8] = b"cat4igp-bundle-v1";
const PREFIX: &[u8] = b"cat4igp-bundle-v1.";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_PLAINTEXT_LEN: usize = 16 * 1024;
const MAX_ENVELOPE_LEN: usize = PREFIX.len() + ((NONCE_LEN + MAX_PLAINTEXT_LEN + TAG_LEN) * 4).div_ceil(3);
const MAX_RESPONSE_LEN: usize = MAX_ENVELOPE_LEN + 2; // Optional trailing LF or CRLF.
const MAX_LINK_LEN: usize = 8 * 1024;
const INVALID_LINK: &str = "invalid enrollment link: expected an HTTPS URL with an enrollment key and, for hosted links, a token";
const INVALID_BLOB: &str = "invalid encrypted enrollment bundle";
const RESPONSE_TOO_LARGE: &str = "encrypted enrollment bundle exceeds the size limit";
const FETCH_FAILED: &str = "could not retrieve encrypted enrollment bundle over HTTPS";

struct Link {
    url: Url,
    key: [u8; 32],
    token: Option<String>,
}

fn decode_secret(text: &str) -> Result<[u8; 32], &'static str> {
    // The encoded size of 32 bytes is 43 characters without padding.
    if text.len() != 43 {
        return Err(INVALID_LINK);
    }
    let mut bytes = [0; 32];
    URL_SAFE_NO_PAD.decode_slice(text, &mut bytes).map_err(|_| INVALID_LINK)?;
    Ok(bytes)
}

impl Link {
    fn parse(input: &str) -> Result<Self, &'static str> {
        if input.len() > MAX_LINK_LEN
            || input.chars().any(|ch| ch.is_whitespace() || ch.is_control() || ch == '\\')
        {
            return Err(INVALID_LINK);
        }
        let (address, fragment) = input.split_once('#').ok_or(INVALID_LINK)?;
        let (scheme, target) = address.split_once("://").ok_or(INVALID_LINK)?;
        let authority_end = target.find(['/', '?']).unwrap_or(target.len());
        let (authority, path_and_query) = target.split_at(authority_end);
        if !scheme.eq_ignore_ascii_case("https") || authority.is_empty() || authority.contains('@') {
            return Err(INVALID_LINK);
        }
        // Parse only the transport address. A URL containing the key is never passed to reqwest.
        let url = Url::parse(address).map_err(|_| INVALID_LINK)?;
        let (key, token) = if url.path() == REDEEM_PATH {
            if path_and_query != REDEEM_PATH {
                return Err(INVALID_LINK);
            }
            let (key, token) = fragment.split_once('.').ok_or(INVALID_LINK)?;
            decode_secret(token)?;
            (decode_secret(key)?, Some(token.to_owned()))
        } else {
            (decode_secret(fragment)?, None)
        };
        Ok(Self { url, key, token })
    }
}

fn client_builder() -> ClientBuilder {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
}

pub(crate) async fn retrieve(input: OsString) -> Result<String, &'static str> {
    let link = if input == "-" {
        let mut line = String::new();
        io::stdin()
            .lock()
            .take((MAX_LINK_LEN + 2) as u64)
            .read_line(&mut line)
            .map_err(|_| "could not read an enrollment link from stdin")?;
        let line = line.strip_suffix("\r\n").or_else(|| line.strip_suffix('\n')).unwrap_or(&line);
        Link::parse(line)?
    } else {
        Link::parse(input.to_str().ok_or(INVALID_LINK)?)?
    };
    drop(input);
    let client = client_builder().build().map_err(|_| FETCH_FAILED)?;
    fetch(&client, link).await
}

async fn fetch(client: &Client, link: Link) -> Result<String, &'static str> {
    #[derive(serde::Serialize)]
    struct Redeem<'a> {
        token: &'a str,
    }

    let Link { url, key, token } = link;
    let request = match token {
        Some(token) => client.post(url).json(&Redeem { token: &token }),
        None => client.get(url),
    };
    // Do not propagate reqwest errors, since they can include a sensitive paste URL.
    let mut response = request.send().await.map_err(|_| FETCH_FAILED)?;
    match response.status() {
        StatusCode::OK => {}
        status if status.is_redirection() => return Err("enrollment link redirects are not allowed"),
        StatusCode::NOT_FOUND => return Err("enrollment link was not found or has expired or been used"),
        _ => return Err(FETCH_FAILED),
    }
    if response.content_length().is_some_and(|len| len > MAX_RESPONSE_LEN as u64) {
        return Err(RESPONSE_TOO_LARGE);
    }
    let mut blob = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| FETCH_FAILED)? {
        if chunk.len() > MAX_RESPONSE_LEN - blob.len() {
            return Err(RESPONSE_TOO_LARGE);
        }
        blob.extend_from_slice(&chunk);
    }
    decrypt(&blob, &key)
}

fn decrypt(blob: &[u8], key: &[u8; 32]) -> Result<String, &'static str> {
    let blob = blob.strip_suffix(b"\r\n").or_else(|| blob.strip_suffix(b"\n")).unwrap_or(blob);
    if blob.len() > MAX_ENVELOPE_LEN {
        return Err(RESPONSE_TOO_LARGE);
    }
    let encoded = blob.strip_prefix(PREFIX).ok_or(INVALID_BLOB)?;
    // The 12-byte nonce occupies exactly 16 characters, with no shared base64 bits.
    let (nonce, encoded) = encoded.split_at_checked(NONCE_LEN * 4 / 3).ok_or(INVALID_BLOB)?;
    let mut nonce_bytes = [0; NONCE_LEN];
    URL_SAFE_NO_PAD.decode_slice(nonce, &mut nonce_bytes).map_err(|_| INVALID_BLOB)?;
    let mut bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| INVALID_BLOB)?;
    let tag_at = bytes.len().checked_sub(TAG_LEN).ok_or(INVALID_BLOB)?;
    let (ciphertext, tag) = bytes.split_at_mut(tag_at);
    Aes256Gcm::new(key.into())
        .decrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), AAD, ciphertext, Tag::from_slice(tag))
        .map_err(|_| "encrypted enrollment bundle authentication failed")?;
    bytes.truncate(tag_at);
    String::from_utf8(bytes).map_err(|_| INVALID_BLOB)
}

#[cfg(test)]
#[path = "enrollment_link_test.rs"]
mod tests;
