use crate::common_config::BasicAuthConfig;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// Encodes `BasicAuthConfig` into a `Proxy-Authorization` header value (`Basic <base64>`).
pub fn encode_basic_auth(auth: &BasicAuthConfig) -> String {
    let raw = format!("{}:{}", auth.username, auth.password);
    format!("Basic {}", STANDARD.encode(raw.as_bytes()))
}

/// Decodes a `Proxy-Authorization: Basic <base64>` header value into `(username, password)`.
pub fn decode_basic_auth(header_val: &str) -> Option<(String, String)> {
    let trimmed = header_val.trim();
    let (scheme, encoded) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = STANDARD.decode(encoded.trim()).ok()?;
    let decoded = String::from_utf8(bytes).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_basic_auth() {
        let cfg = BasicAuthConfig {
            username: "alice".into(),
            password: "s3cr3t:with:colons".into(),
        };
        let encoded = encode_basic_auth(&cfg);
        assert!(encoded.starts_with("Basic "));
        let (u, p) = decode_basic_auth(&encoded).unwrap();
        assert_eq!(u, "alice");
        assert_eq!(p, "s3cr3t:with:colons");
    }
}
