//! Helpers for identifying high-entropy payload data.
/// Compute Shannon entropy in bits per byte.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in data {
        counts[*b as usize] += 1
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}
/// Return whether a string resembles padded or unpadded base64.
pub fn looks_like_base64(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}
/// Return whether a string resembles a long hexadecimal payload.
pub fn looks_like_hex(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 64 && t.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Detect the same base64, hex, and entropy shapes without building a whitespace-stripped copy.
pub fn looks_like_payload(s: &str) -> bool {
    let mut counts = [0usize; 256];
    let mut longest_token = 0usize;
    let mut token_len = 0usize;
    let mut base64 = true;
    let mut hex = true;
    for (offset, ch) in s.char_indices() {
        for byte in &s.as_bytes()[offset..offset + ch.len_utf8()] {
            counts[*byte as usize] += 1;
        }
        if ch.is_whitespace() {
            longest_token = longest_token.max(token_len);
            token_len = 0;
            continue;
        }
        token_len += ch.len_utf8();
        if ch.is_ascii() {
            let byte = ch as u8;
            base64 &=
                byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=' | b'-' | b'_');
            hex &= byte.is_ascii_hexdigit();
        } else {
            base64 = false;
            hex = false;
        }
    }
    longest_token = longest_token.max(token_len);
    if longest_token < 32 || s.starts_with("cargo:") || s.starts_with("cargo::") {
        return false;
    }
    let words = s
        .split_ascii_whitespace()
        .filter(|w| w.bytes().any(|b| b.is_ascii_alphabetic()))
        .count();
    let whitespace = s.chars().filter(|c| c.is_whitespace()).count();
    if s.is_empty() || whitespace * 10 >= s.chars().count() || words >= 3 {
        return false;
    }
    if base64 || hex {
        return true;
    }
    let size = s.len() as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let probability = *count as f64 / size;
            -probability * probability.log2()
        })
        .sum::<f64>()
        >= 4.2
}

#[cfg(test)]
mod tests {
    use super::looks_like_payload;

    #[test]
    fn accepts_long_base64_payload() {
        assert!(looks_like_payload(
            "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3ODkwQUJDREVGR0hJSktMTU5PUFFS"
        ));
    }
    #[test]
    fn accepts_long_hex_payload() {
        assert!(looks_like_payload(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
    }
    #[test]
    fn accepts_unpadded_base64_payload() {
        assert!(looks_like_payload(
            "aGVsbG9Xb3JsZEF0dGFja2VyUGF5bG9hZEJhc2U2NEV4YW1wbGUxMjM0NTY3ODkw"
        ));
    }
    #[test]
    fn ignores_short_tokens() {
        assert!(!looks_like_payload("abcdef0123456789"));
    }
    #[test]
    fn ignores_cargo_directives() {
        assert!(!looks_like_payload(
            "cargo:rustc-check-cfg=cfg(example_feature_name)"
        ));
    }
    #[test]
    fn ignores_double_colon_cargo_directives() {
        assert!(!looks_like_payload("cargo::rustc-env=KEY=value"));
    }
    #[test]
    fn ignores_long_english_prose() {
        assert!(!looks_like_payload(
            "This is a long English explanation intended for users to understand the build behavior."
        ));
    }
    #[test]
    fn ignores_multiline_prose() {
        assert!(!looks_like_payload(
            "This text explains why the program reports an error.\nPlease read the documentation for further details."
        ));
    }
    #[test]
    fn ignores_whitespace_separated_words() {
        assert!(!looks_like_payload(
            "compiler checks version output before using this value"
        ));
    }
    #[test]
    fn detects_high_entropy_non_base64_token() {
        assert!(looks_like_payload(
            "~!$%^&*()_+=[]{}:;,.?/~!$%^&*()_+=[]{}:;,.?/"
        ));
    }
}
