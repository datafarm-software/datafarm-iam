use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::Rng;

/// `n` random bytes, base64url encoded. Used for session ids, CSRF tokens,
/// OIDC state, nonce and PKCE verifiers.
pub fn random_token(n: usize) -> String {
    let mut buf = vec![0u8; n];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Percent-encodes everything but unreserved characters, so a value stays a
/// single URL path segment.
pub fn path_segment(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Accept only local paths, so `return_to` can't become an open redirect.
pub fn safe_return_to(p: &str) -> Option<String> {
    let ok = p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && !p.contains('\n') && !p.contains('\r');
    ok.then(|| p.to_string())
}
